import Database from 'better-sqlite3'; import fs from 'fs';
const DB_PATH = process.env.DB_PATH || './data.sqlite';
const dir = DB_PATH.includes('/') ? DB_PATH.split('/').slice(0,-1).join('/') : '.';
if(!fs.existsSync(dir)) fs.mkdirSync(dir,{recursive:true});
const db = new Database(DB_PATH);
db.prepare(`CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,biz TEXT,city TEXT,created_at TEXT DEFAULT (datetime('now')) )`).run();
db.prepare(`CREATE TABLE IF NOT EXISTS leads(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,contact TEXT NOT NULL,message TEXT,created_at TEXT DEFAULT (datetime('now')),user_id INTEGER )`).run();
export default db;