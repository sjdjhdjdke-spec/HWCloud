const express=require('express'),session=require('express-session'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),bcrypt=require('bcryptjs'),Database=require('better-sqlite3'),crypto=require('crypto'),path=require('path');
const app=express(),db=new Database(process.env.DATABASE_PATH||'./keys.sqlite');
db.pragma('journal_mode = WAL');
db.exec(`CREATE TABLE IF NOT EXISTS admins(id INTEGER PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS license_keys(id INTEGER PRIMARY KEY,key_value TEXT UNIQUE NOT NULL,duration_days INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'ACTIVE',created_at TEXT NOT NULL,expires_at TEXT,device_id TEXT,note TEXT DEFAULT '');`);
const username=process.env.ADMIN_USERNAME||'admin',password=process.env.ADMIN_PASSWORD;
if(!password){console.error('ADMIN_PASSWORD is required');process.exit(1)}
const existingAdmin=db.prepare('SELECT id FROM admins ORDER BY id LIMIT 1').get();
if(existingAdmin){db.prepare('UPDATE admins SET username=?,password_hash=? WHERE id=?').run(username,bcrypt.hashSync(password,12),existingAdmin.id)}else{db.prepare('INSERT INTO admins(username,password_hash) VALUES(?,?)').run(username,bcrypt.hashSync(password,12))}
app.set('trust proxy',1); // Render terminates HTTPS at its proxy; trust it so secure session cookies are issued.
app.use(helmet({contentSecurityPolicy:false}));app.use(express.json({limit:'20kb'}));
app.use(session({secret:process.env.SESSION_SECRET||'dev-secret-change-this',resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'lax',secure:process.env.NODE_ENV==='production',maxAge:28800000}}));
app.use('/api/login',rateLimit({windowMs:900000,limit:8}));
const auth=(q,s,n)=>q.session.admin?n():s.status(401).json({error:'Please log in again'});
app.post('/api/login',(q,s)=>{const a=db.prepare('SELECT * FROM admins WHERE username=?').get(q.body.username||'');if(!a||!bcrypt.compareSync(q.body.password||'',a.password_hash))return s.status(401).json({error:'Wrong username or password'});q.session.regenerate(e=>{if(e)return s.status(500).json({error:'Login failed'});q.session.admin={id:a.id,username:a.username};s.json({username:a.username})})});
app.post('/api/logout',auth,(q,s)=>q.session.destroy(()=>s.json({ok:true})));
app.get('/api/me',auth,(q,s)=>s.json(q.session.admin));
app.get('/api/stats',auth,(q,s)=>s.json({total:db.prepare('SELECT count(*) n FROM license_keys').get().n,active:db.prepare("SELECT count(*) n FROM license_keys WHERE status='ACTIVE'").get().n,blocked:db.prepare("SELECT count(*) n FROM license_keys WHERE status='BLOCKED'").get().n,expired:db.prepare("SELECT count(*) n FROM license_keys WHERE status='ACTIVE' AND expires_at IS NOT NULL AND expires_at<?").get(new Date().toISOString()).n}));
app.get('/api/keys',auth,(q,s)=>{const x='%'+String(q.query.q||'').slice(0,100)+'%';s.json(db.prepare('SELECT * FROM license_keys WHERE key_value LIKE ? OR note LIKE ? ORDER BY id DESC LIMIT 500').all(x,x))});
app.post('/api/keys',auth,(q,s)=>{const d=Number(q.body.duration),c=Math.max(1,Math.min(100,Number(q.body.count)||1));if(![1,3,7,15,30,60,90,140,200,365,0].includes(d))return s.status(400).json({error:'Invalid duration'});const out=[],ins=db.prepare('INSERT INTO license_keys(key_value,duration_days,status,created_at,expires_at,note) VALUES(?,?,\'ACTIVE\',?,?,?)');db.transaction(()=>{for(let i=0;i<c;i++){let k;do{k='KC-'+(d?d+'D':'LIFE')+'-'+crypto.randomBytes(5).toString('hex').toUpperCase()}while(db.prepare('SELECT id FROM license_keys WHERE key_value=?').get(k));const now=new Date(),ex=d?new Date(now.getTime()+d*86400000).toISOString():null;const r=ins.run(k,d,now.toISOString(),ex,String(q.body.note||'').slice(0,120));out.push({id:r.lastInsertRowid,key_value:k,duration_days:d,status:'ACTIVE',created_at:now.toISOString(),expires_at:ex,note:q.body.note||''})}})();s.json(out)});
app.patch('/api/keys/:id/status',auth,(q,s)=>{if(!['ACTIVE','BLOCKED'].includes(q.body.status))return s.status(400).json({error:'Invalid status'});const r=db.prepare('UPDATE license_keys SET status=? WHERE id=?').run(q.body.status,Number(q.params.id));s.status(r.changes?200:404).json(r.changes?{ok:true}:{error:'Not found'})});
app.delete('/api/keys/:id',auth,(q,s)=>{const r=db.prepare('DELETE FROM license_keys WHERE id=?').run(Number(q.params.id));s.status(r.changes?200:404).json(r.changes?{ok:true}:{error:'Not found'})});
app.get('/api/export',auth,(q,s)=>{const rows=db.prepare('SELECT key_value,duration_days,status,created_at,expires_at,device_id,note FROM license_keys').all(),e=v=>'"'+String(v??'').replace(/"/g,'""')+'"';s.setHeader('Content-Disposition','attachment; filename="keys.csv"');s.type('text/csv').send(['key,duration,status,created,expires,device,note',...rows.map(r=>Object.values(r).map(e).join(','))].join('
'))});
app.use(express.static(path.join(__dirname,'public')));app.get('*',(q,s)=>s.sendFile(path.join(__dirname,'public','index.html')));
app.listen(process.env.PORT||3000,()=>console.log('Key Control admin started'));
