import express from 'express'; import dotenv from 'dotenv'; dotenv.config();
import helmet from 'helmet'; import morgan from 'morgan'; import cookieParser from 'cookie-parser'; import cors from 'cors';
import bcrypt from 'bcryptjs'; import jwt from 'jsonwebtoken'; import nodemailer from 'nodemailer'; import rateLimit from 'express-rate-limit';
import fetch from 'node-fetch'; import Stripe from 'stripe'; import db from './db.js';
const app = express(); app.set('trust proxy',1);
app.use(helmet({ crossOriginResourcePolicy:false })); app.use(express.json()); app.use(cookieParser()); app.use(morgan('tiny'));
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || '*'; app.use(cors({ origin: FRONTEND_ORIGIN==='*'?true:FRONTEND_ORIGIN, credentials:true }));
const authLimiter = rateLimit({ windowMs: 15*60*1000, max: 100 }); const contactLimiter = rateLimit({ windowMs: 15*60*1000, max: 50 });
app.use('/api/auth/', authLimiter); app.use('/api/contact', contactLimiter);
const JWT_SECRET=process.env.JWT_SECRET||'devsecret'; const COOKIE_SECURE=String(process.env.COOKIE_SECURE||'false')==='true';
function setSession(res,user){ const token=jwt.sign({id:user.id,email:user.email},JWT_SECRET,{expiresIn:'7d'});
  res.cookie('sid',token,{httpOnly:true,secure:COOKIE_SECURE,sameSite:'lax',maxAge:7*24*60*60*1000}); }
function requireAuth(req,res,next){ const t=req.cookies.sid; if(!t) return res.status(401).json({error:'unauthenticated'});
  try{ req.user=jwt.verify(t,JWT_SECRET); next(); }catch(e){ return res.status(401).json({error:'invalid session'}); } }
let mailer=null; if(process.env.SMTP_HOST){ mailer=nodemailer.createTransport({ host:process.env.SMTP_HOST, port:Number(process.env.SMTP_PORT||587), secure:false, auth:{user:process.env.SMTP_USER,pass:process.env.SMTP_PASS} }); }
async function verifyCaptcha(token){ if(!process.env.RECAPTCHA_SECRET) return true; if(!token) return false;
  try{ const r=await fetch('https://www.google.com/recaptcha/api/siteverify',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({secret:process.env.RECAPTCHA_SECRET,response:token})}); const d=await r.json(); return !!d.success; }catch(_){ return false; } }
app.post('/api/auth/register',(req,res)=>{ const {name,email,password,biz,city}=req.body||{}; if(!name||!email||!password) return res.status(400).json({error:'missing fields'});
  const hash=bcrypt.hashSync(password,10); try{ const r=db.prepare('INSERT INTO users(name,email,password_hash,biz,city) VALUES(?,?,?,?,?)').run(name,email.toLowerCase(),hash,biz||'',city||'');
    const user={id:r.lastInsertRowid,name,email:email.toLowerCase(),biz,city}; setSession(res,user); res.json({ok:true,user}); }
  catch(e){ if(String(e).includes('UNIQUE')) return res.status(409).json({error:'email exists'}); res.status(500).json({error:'server error'}); } });
app.post('/api/auth/login',(req,res)=>{ const {email,password}=req.body||{}; if(!email||!password) return res.status(400).json({error:'missing fields'});
  const row=db.prepare('SELECT * FROM users WHERE email=?').get(email.toLowerCase()); if(!row) return res.status(401).json({error:'invalid'});
  const ok=bcrypt.compareSync(password,row.password_hash); if(!ok) return res.status(401).json({error:'invalid'}); setSession(res,row); res.json({ok:true}); });
app.post('/api/auth/logout',(req,res)=>{ res.clearCookie('sid'); res.json({ok:true}); });
app.get('/api/auth/me',(req,res)=>{ const t=req.cookies.sid; if(!t) return res.json(null); try{ const p=jwt.verify(t,JWT_SECRET);
  const row=db.prepare('SELECT id,name,email,biz,city,created_at FROM users WHERE id=?').get(p.id); res.json(row||null); }catch(_){ res.json(null); } });
app.post('/api/contact', async (req,res)=>{ const {name,contact,message,captcha}=req.body||{}; if(!name||!contact) return res.status(400).json({error:'missing fields'});
  if(!(await verifyCaptcha(captcha))) return res.status(400).json({error:'captcha failed'}); db.prepare('INSERT INTO leads(name,contact,message) VALUES(?,?,?)').run(name,contact,message||'');
  if(mailer){ mailer.sendMail({to:process.env.SMTP_FROM||'no-reply@example.com',from:process.env.SMTP_FROM||'no-reply@example.com',subject:'New lead via Stride',text:`Name: ${name}
Contact: ${contact}
Message: ${message||''}`}).catch(()=>{}); } res.json({ok:true}); });
app.get('/api/leads', requireAuth, (req,res)=>{ const rows=db.prepare('SELECT * FROM leads ORDER BY id DESC LIMIT 100').all(); res.json(rows); });
app.post('/api/checkout', async (req,res)=>{ try{ if(!process.env.STRIPE_SECRET_KEY) return res.status(503).json({error:'stripe disabled'}); const stripe=new (await import('stripe')).default(process.env.STRIPE_SECRET_KEY);
  const plan=(req.body||{}).plan||'starter'; const prices={starter:process.env.STRIPE_PRICE_STARTER,pro:process.env.STRIPE_PRICE_PRO,proplus:process.env.STRIPE_PRICE_PROPLUS}; const price=prices[plan]; if(!price) return res.status(400).json({error:'bad plan'});
  const origin=req.headers.origin || (process.env.FRONTEND_ORIGIN||'').replace(/\/$/,''); const session=await stripe.checkout.sessions.create({mode:'payment',line_items:[{price,quantity:1}],success_url:origin+'/register.html?plan='+plan,cancel_url:origin+'/billing.html?plan='+plan}); res.json({url:session.url}); }catch(e){ res.status(500).json({error:'stripe error'}); } });
const PORT=process.env.PORT||3000; app.listen(PORT,()=>console.log('Stride API on',PORT));
