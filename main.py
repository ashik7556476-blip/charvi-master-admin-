import os, sqlite3, secrets, hashlib, hmac, json, urllib.request, urllib.error, time, uuid
from datetime import datetime, timezone, timedelta
from contextlib import contextmanager
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

DB=os.getenv('DB_PATH','charvi.db')
SECRET=os.getenv('APP_SECRET','')
GEMINI_API_KEY=os.getenv('GEMINI_API_KEY','')
GEMINI_MODEL=os.getenv('GEMINI_MODEL','gemini-2.5-flash')
BOOT_USER=os.getenv('ADMIN_USERNAME','owner')
BOOT_PASS=os.getenv('ADMIN_PASSWORD','')
SESSION_HOURS=int(os.getenv('ADMIN_SESSION_HOURS','12'))
app=FastAPI(title='CHARVI Master Admin + Gemini + Cloud Memory', version='1.0.0')
origins=[x.strip() for x in os.getenv('CORS_ORIGINS','*').split(',') if x.strip()]
app.add_middleware(CORSMiddleware,allow_origins=origins,allow_methods=['GET','POST','PATCH','DELETE','OPTIONS'],allow_headers=['Content-Type','Authorization'])

def now(): return datetime.now(timezone.utc).isoformat()
def keyed(value):
    if not SECRET: raise HTTPException(503,'APP_SECRET is not configured')
    return hmac.new(SECRET.encode(),value.encode(),hashlib.sha256).hexdigest()
def password_hash(password,salt=None):
    salt=salt or secrets.token_hex(16)
    digest=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),310000).hex()
    return salt+'$'+digest
def password_ok(password,stored):
    try:
        salt,digest=stored.split('$',1)
        return hmac.compare_digest(password_hash(password,salt).split('$',1)[1],digest)
    except Exception: return False

@contextmanager
def db(immediate=False):
    c=sqlite3.connect(DB,timeout=20,isolation_level=None)
    c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA journal_mode=WAL')
    if immediate: c.execute('BEGIN IMMEDIATE')
    try:
        yield c
        if immediate: c.commit()
    except Exception:
        if immediate: c.rollback()
        raise
    finally: c.close()

def init_db():
    with db(True) as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS admins(id TEXT PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'admin',active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS admin_sessions(token_hash TEXT PRIMARY KEY,admin_id TEXT NOT NULL,expires_at TEXT NOT NULL,created_at TEXT NOT NULL,FOREIGN KEY(admin_id) REFERENCES admins(id));
        CREATE TABLE IF NOT EXISTS codes(id TEXT PRIMARY KEY,code_hash TEXT UNIQUE NOT NULL,created_at TEXT NOT NULL,used_at TEXT,device_hash TEXT,label TEXT NOT NULL DEFAULT '',revoked INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS devices(device_hash TEXT PRIMARY KEY,device_name TEXT NOT NULL DEFAULT 'Android device',created_at TEXT NOT NULL,last_active TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'active',first_code_id TEXT,FOREIGN KEY(first_code_id) REFERENCES codes(id));
        CREATE TABLE IF NOT EXISTS device_tokens(token_hash TEXT PRIMARY KEY,device_hash TEXT NOT NULL,created_at TEXT NOT NULL,revoked INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(device_hash) REFERENCES devices(device_hash));
        CREATE TABLE IF NOT EXISTS memories(device_hash TEXT PRIMARY KEY,data TEXT NOT NULL DEFAULT '[]',updated_at TEXT NOT NULL,FOREIGN KEY(device_hash) REFERENCES devices(device_hash));
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,admin_id TEXT,action TEXT NOT NULL,target TEXT,created_at TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS idx_codes_used ON codes(used_at);
        CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
        ''')
        if BOOT_PASS and not c.execute('SELECT 1 FROM admins LIMIT 1').fetchone():
            c.execute('INSERT INTO admins VALUES(?,?,?,?,?,?)',(str(uuid.uuid4()),BOOT_USER,password_hash(BOOT_PASS),'owner',1,now()))
init_db()

class Login(BaseModel): username:str=Field(min_length=2,max_length=64); password:str=Field(min_length=8,max_length=200)
class AdminCreate(BaseModel): username:str=Field(min_length=2,max_length=64); password:str=Field(min_length=12,max_length=200); role:str=Field(default='admin')
class CreateCodes(BaseModel): count:int=Field(default=1,ge=1,le=100); label:str=Field(default='device',max_length=80)
class Activate(BaseModel): device_id:str=Field(min_length=6,max_length=200); code:str=Field(min_length=8,max_length=100); device_name:str=Field(default='Android device',max_length=100)
class MemoryBody(BaseModel): items:list[dict]=Field(default_factory=list,max_length=100)
class ChatBody(BaseModel): message:str=Field(min_length=1,max_length=6000); history:list[dict]=Field(default_factory=list,max_length=20)

def admin_identity(authorization):
    token=(authorization or '').removeprefix('Bearer ').strip()
    if not token: raise HTTPException(401,'Admin login required')
    th=keyed('admin-session:'+token)
    with db() as c:
        row=c.execute('SELECT a.* FROM admin_sessions s JOIN admins a ON a.id=s.admin_id WHERE s.token_hash=? AND s.expires_at>? AND a.active=1',(th,now())).fetchone()
    if not row: raise HTTPException(401,'Admin session expired')
    return row

def owner_required(row):
    if row['role']!='owner': raise HTTPException(403,'শুধু Master Owner এই কাজ করতে পারবেন')

def device_identity(authorization):
    token=(authorization or '').removeprefix('Bearer ').strip()
    if not token: raise HTTPException(401,'Activation required')
    th=keyed('device-token:'+token)
    with db() as c:
        row=c.execute('SELECT d.device_hash,d.status FROM device_tokens t JOIN devices d ON d.device_hash=t.device_hash WHERE t.token_hash=? AND t.revoked=0',(th,)).fetchone()
        if row and row['status']=='active': c.execute('UPDATE devices SET last_active=? WHERE device_hash=?',(now(),row['device_hash']))
    if not row: raise HTTPException(401,'Invalid device token')
    if row['status']!='active': raise HTTPException(403,'এই ডিভাইসটি Admin দ্বারা Block করা হয়েছে')
    return row['device_hash']

def audit(admin_id,action,target=''):
    with db(True) as c: c.execute('INSERT INTO audit(admin_id,action,target,created_at) VALUES(?,?,?,?)',(admin_id,action,target,now()))

@app.get('/',response_class=HTMLResponse)
def home(): return open('templates/index.html',encoding='utf-8').read()
@app.get('/health')
def health(): return {'ok':True,'service':'CHARVI API','gemini_configured':bool(GEMINI_API_KEY)}

@app.post('/api/admin/login')
def admin_login(body:Login):
    with db() as c: row=c.execute('SELECT * FROM admins WHERE username=? AND active=1',(body.username,)).fetchone()
    if not row or not password_ok(body.password,row['password_hash']): raise HTTPException(401,'ভুল Admin Username অথবা Password')
    token=secrets.token_urlsafe(40); th=keyed('admin-session:'+token)
    with db(True) as c: c.execute('INSERT INTO admin_sessions VALUES(?,?,?,?)',(th,row['id'],(datetime.now(timezone.utc)+timedelta(hours=SESSION_HOURS)).isoformat(),now()))
    return {'access_token':token,'role':row['role'],'username':row['username'],'expires_in_hours':SESSION_HOURS}

@app.get('/api/admin/me')
def admin_me(authorization:str=Header(default='')):
    a=admin_identity(authorization); return {'username':a['username'],'role':a['role']}

@app.post('/api/admin/admins')
def create_admin(body:AdminCreate,authorization:str=Header(default='')):
    a=admin_identity(authorization); owner_required(a)
    if body.role not in ('admin','owner'): raise HTTPException(400,'Invalid role')
    if body.role=='owner': raise HTTPException(400,'নতুন Owner সরাসরি তৈরি করা যাবে না')
    aid=str(uuid.uuid4())
    try:
        with db(True) as c: c.execute('INSERT INTO admins VALUES(?,?,?,?,?,?)',(aid,body.username,password_hash(body.password),'admin',1,now()))
    except sqlite3.IntegrityError: raise HTTPException(409,'এই Username আগে থেকেই আছে')
    audit(a['id'],'admin_created',body.username); return {'ok':True,'username':body.username}

@app.get('/api/admin/admins')
def list_admins(authorization:str=Header(default='')):
    a=admin_identity(authorization); owner_required(a)
    with db() as c: rows=c.execute('SELECT id,username,role,active,created_at FROM admins ORDER BY created_at').fetchall()
    return {'items':[dict(x) for x in rows]}

@app.patch('/api/admin/admins/{admin_id}')
def change_admin(admin_id:str,body:dict,authorization:str=Header(default='')):
    a=admin_identity(authorization); owner_required(a)
    active=1 if body.get('active') is True else 0 if body.get('active') is False else None
    if active is None: raise HTTPException(400,'active true/false দিন')
    if admin_id==a['id'] and active==0: raise HTTPException(400,'নিজের Owner account বন্ধ করা যাবে না')
    with db(True) as c:
        cur=c.execute("UPDATE admins SET active=? WHERE id=? AND role='admin'",(active,admin_id))
        if cur.rowcount==0: raise HTTPException(404,'Admin পাওয়া যায়নি')
        if active==0: c.execute('DELETE FROM admin_sessions WHERE admin_id=?',(admin_id,))
    audit(a['id'],'admin_active_changed',admin_id); return {'ok':True}

@app.post('/api/admin/codes')
def create_codes(body:CreateCodes,authorization:str=Header(default='')):
    a=admin_identity(authorization); issued=[]
    with db(True) as c:
        for _ in range(body.count):
            raw=secrets.token_urlsafe(24); cid=str(uuid.uuid4())
            c.execute('INSERT INTO codes(id,code_hash,created_at,label) VALUES(?,?,?,?)',(cid,keyed('activation:'+raw),now(),body.label))
            issued.append({'code':raw,'id':cid})
    audit(a['id'],'codes_created',str(body.count)); return {'codes':issued,'expiry':'never','single_use':True}

@app.post('/api/activate')
def activate(body:Activate):
    device=keyed('device-id:'+body.device_id); code_hash=keyed('activation:'+body.code)
    with db(True) as c:
        row=c.execute('SELECT * FROM codes WHERE code_hash=? AND revoked=0',(code_hash,)).fetchone()
        if not row: raise HTTPException(401,'ভুল অথবা বাতিল Activation Password')
        if row['used_at'] and not hmac.compare_digest(row['device_hash'] or '',device): raise HTTPException(409,'এই Password অন্য ডিভাইসে ইতিমধ্যে ব্যবহার হয়েছে')
        existing=c.execute('SELECT status FROM devices WHERE device_hash=?',(device,)).fetchone()
        if existing and existing['status']!='active': raise HTTPException(403,'এই ডিভাইসটি Block করা হয়েছে')
        if not row['used_at']:
            c.execute('UPDATE codes SET used_at=?,device_hash=? WHERE id=? AND used_at IS NULL',(now(),device,row['id']))
            c.execute('INSERT OR IGNORE INTO devices(device_hash,device_name,created_at,last_active,status,first_code_id) VALUES(?,?,?,?,?,?)',(device,body.device_name,now(),now(),'active',row['id']))
        else: c.execute('UPDATE devices SET last_active=?,device_name=? WHERE device_hash=?',(now(),body.device_name,device))
        token=secrets.token_urlsafe(40); c.execute('INSERT INTO device_tokens VALUES(?,?,?,0)',(keyed('device-token:'+token),device,now()))
    return {'ok':True,'message':'ডিভাইস সক্রিয় হয়েছে','access_token':token}

@app.get('/api/admin/overview')
def overview(authorization:str=Header(default='')):
    a=admin_identity(authorization)
    with db() as c:
        total=c.execute('SELECT COUNT(*) n FROM devices').fetchone()['n']; active=c.execute("SELECT COUNT(*) n FROM devices WHERE status='active'").fetchone()['n']; blocked=c.execute("SELECT COUNT(*) n FROM devices WHERE status='blocked'").fetchone()['n']; unused=c.execute('SELECT COUNT(*) n FROM codes WHERE used_at IS NULL AND revoked=0').fetchone()['n']; used=c.execute('SELECT COUNT(*) n FROM codes WHERE used_at IS NOT NULL').fetchone()['n']
    return {'total_devices':total,'active_devices':active,'blocked_devices':blocked,'unused_codes':unused,'used_codes':used,'admin_role':a['role']}

@app.get('/api/admin/devices')
def list_devices(authorization:str=Header(default='')):
    admin_identity(authorization)
    with db() as c: rows=c.execute('SELECT device_hash,device_name,created_at,last_active,status FROM devices ORDER BY created_at DESC').fetchall()
    return {'items':[dict(x) for x in rows]}

@app.patch('/api/admin/devices/{device_hash}')
def device_action(device_hash:str,body:dict,authorization:str=Header(default='')):
    a=admin_identity(authorization); action=body.get('action')
    if action=='reset': owner_required(a)
    if action not in ('block','unblock','remove','reset'): raise HTTPException(400,'Invalid action')
    with db(True) as c:
        row=c.execute('SELECT device_hash FROM devices WHERE device_hash=?',(device_hash,)).fetchone()
        if not row: raise HTTPException(404,'Device পাওয়া যায়নি')
        if action=='block': c.execute("UPDATE devices SET status='blocked' WHERE device_hash=?",(device_hash,))
        elif action=='unblock': c.execute("UPDATE devices SET status='active' WHERE device_hash=?",(device_hash,))
        elif action=='remove':
            c.execute('DELETE FROM device_tokens WHERE device_hash=?',(device_hash,)); c.execute('DELETE FROM memories WHERE device_hash=?',(device_hash,)); c.execute('DELETE FROM devices WHERE device_hash=?',(device_hash,))
        elif action=='reset':
            c.execute('DELETE FROM device_tokens WHERE device_hash=?',(device_hash,)); c.execute('DELETE FROM memories WHERE device_hash=?',(device_hash,)); c.execute('DELETE FROM devices WHERE device_hash=?',(device_hash,)); c.execute('UPDATE codes SET used_at=NULL,device_hash=NULL WHERE device_hash=? AND revoked=0',(device_hash,))
    audit(a['id'],'device_'+action,device_hash); return {'ok':True,'action':action}

@app.get('/api/admin/codes')
def list_codes(authorization:str=Header(default='')):
    admin_identity(authorization)
    with db() as c: rows=c.execute('SELECT id,label,created_at,used_at,revoked,device_hash FROM codes ORDER BY created_at DESC LIMIT 500').fetchall()
    return {'items':[dict(x) for x in rows]}

@app.patch('/api/admin/codes/{code_id}')
def code_action(code_id:str,body:dict,authorization:str=Header(default='')):
    a=admin_identity(authorization); action=body.get('action')
    if action not in ('revoke','restore'): raise HTTPException(400,'Invalid action')
    with db(True) as c:
        cur=c.execute('UPDATE codes SET revoked=? WHERE id=?',(1 if action=='revoke' else 0,code_id))
        if not cur.rowcount: raise HTTPException(404,'Code পাওয়া যায়নি')
    audit(a['id'],'code_'+action,code_id); return {'ok':True}

@app.get('/api/admin/audit')
def get_audit(authorization:str=Header(default='')):
    a=admin_identity(authorization)
    with db() as c: rows=c.execute('SELECT username,action,target,a.created_at FROM audit a LEFT JOIN admins u ON u.id=a.admin_id ORDER BY a.id DESC LIMIT 200').fetchall()
    return {'items':[dict(x) for x in rows]}

@app.get('/api/memory')
def get_memory(authorization:str=Header(default='')):
    device=device_identity(authorization)
    with db() as c: row=c.execute('SELECT data,updated_at FROM memories WHERE device_hash=?',(device,)).fetchone()
    return {'items':json.loads(row['data']) if row else [],'updated_at':row['updated_at'] if row else None}

@app.post('/api/memory')
def save_memory(body:MemoryBody,authorization:str=Header(default='')):
    device=device_identity(authorization)
    with db(True) as c:
        row=c.execute('SELECT data FROM memories WHERE device_hash=?',(device,)).fetchone()
        old=json.loads(row['data']) if row else []
        merged=[]; seen=set()
        for item in old+body.items:
            if not isinstance(item,dict): continue
            key=json.dumps(item,sort_keys=True,ensure_ascii=False)
            if key not in seen: seen.add(key); merged.append(item)
        merged=merged[-100:]; data=json.dumps(merged,ensure_ascii=False)
        if len(data)>50000: raise HTTPException(413,'Memory limit is 50 KB')
        c.execute('INSERT INTO memories VALUES(?,?,?) ON CONFLICT(device_hash) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at',(device,data,now()))
    return {'ok':True,'saved_items':len(merged)}

@app.delete('/api/memory')
def clear_memory(authorization:str=Header(default='')):
    device=device_identity(authorization)
    with db(True) as c: c.execute('DELETE FROM memories WHERE device_hash=?',(device,))
    return {'ok':True,'message':'Cloud memory cleared'}

@app.post('/api/ai/chat')
def ai_chat(body:ChatBody,authorization:str=Header(default='')):
    device_identity(authorization)
    if not GEMINI_API_KEY: raise HTTPException(503,'GEMINI_API_KEY is not configured on server')
    contents=[]
    for item in body.history[-12:]:
        role='model' if item.get('role')=='model' else 'user'; txt=str(item.get('text',''))[:6000]
        if txt: contents.append({'role':role,'parts':[{'text':txt}]})
    contents.append({'role':'user','parts':[{'text':body.message}]})
    payload={'system_instruction':{'parts':[{'text':'তুমি CHARVI, একজন সহায়ক বাংলা AI assistant। পরিষ্কার, সংক্ষিপ্ত ও নিরাপদভাবে উত্তর দাও। Android permission বা system restriction বাইপাস করার দাবি করবে না।'}]},'contents':contents,'generationConfig':{'temperature':0.6,'maxOutputTokens':1200}}
    url=f'https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent?key={GEMINI_API_KEY}'
    req=urllib.request.Request(url,data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'},method='POST')
    try:
        with urllib.request.urlopen(req,timeout=35) as res: data=json.loads(res.read().decode())
        return {'reply':data['candidates'][0]['content']['parts'][0]['text']}
    except urllib.error.HTTPError as e: raise HTTPException(502,'Gemini API error: '+e.read().decode(errors='replace')[:500])
    except Exception: raise HTTPException(502,'Gemini connection failed')
