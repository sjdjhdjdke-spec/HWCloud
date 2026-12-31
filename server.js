const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const app = express();
const db = new Database(process.env.DATABASE_PATH || './keys.sqlite');
db.pragma('journal_mode = WAL');
db.exec("CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL);");
db.exec("CREATE TABLE IF NOT EXISTS license_keys (id INTEGER PRIMARY KEY, key_value TEXT UNIQUE NOT NULL, duration_days INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'ACTIVE', created_at TEXT NOT NULL, expires_at TEXT, device_id TEXT, device_name TEXT, device_bound_at TEXT, note TEXT DEFAULT '');");
const licenseColumns = db.prepare("PRAGMA table_info(license_keys)").all().map(column => column.name);
if (!licenseColumns.includes('device_name')) db.exec("ALTER TABLE license_keys ADD COLUMN device_name TEXT");
if (!licenseColumns.includes('device_bound_at')) db.exec("ALTER TABLE license_keys ADD COLUMN device_bound_at TEXT");

const username = process.env.ADMIN_USERNAME || 'admin';
const password = process.env.ADMIN_PASSWORD;
if (!password) {
  console.error('ADMIN_PASSWORD is required');
  process.exit(1);
}
const admin = db.prepare('SELECT id FROM admins ORDER BY id LIMIT 1').get();
const passwordHash = bcrypt.hashSync(password, 12);
if (admin) {
  db.prepare('UPDATE admins SET username = ?, password_hash = ? WHERE id = ?').run(username, passwordHash, admin.id);
} else {
  db.prepare('INSERT INTO admins (username, password_hash) VALUES (?, ?)').run(username, passwordHash);
}

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use(session({
  secret: process.env.SESSION_SECRET || 'dev-secret-change-this',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 60 * 60 * 1000 }
}));
app.use('/api/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 8 }));

const auth = (req, res, next) => {
  if (req.session && req.session.admin) return next();
  return res.status(401).json({ error: 'Please log in again' });
};

app.post('/api/login', (req, res) => {
  const account = db.prepare('SELECT * FROM admins WHERE username = ?').get(String(req.body.username || ''));
  if (!account || !bcrypt.compareSync(String(req.body.password || ''), account.password_hash)) {
    return res.status(401).json({ error: 'Wrong username or password' });
  }
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Login failed' });
    req.session.admin = { id: account.id, username: account.username };
    req.session.save((saveErr) => {
      if (saveErr) return res.status(500).json({ error: 'Could not save login session' });
      return res.json({ username: account.username });
    });
  });
});

app.post('/api/logout', auth, (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.get('/api/me', auth, (req, res) => res.json(req.session.admin));

app.get('/api/stats', auth, (req, res) => {
  const count = (sql, ...args) => db.prepare(sql).get(...args).n;
  res.json({
    total: count('SELECT count(*) AS n FROM license_keys'),
    active: count("SELECT count(*) AS n FROM license_keys WHERE status = 'ACTIVE'"),
    blocked: count("SELECT count(*) AS n FROM license_keys WHERE status = 'BLOCKED'"),
    expired: count("SELECT count(*) AS n FROM license_keys WHERE status = 'ACTIVE' AND expires_at IS NOT NULL AND expires_at < ?", new Date().toISOString()),
    active_devices: count("SELECT count(DISTINCT device_id) AS n FROM license_keys WHERE status = 'ACTIVE' AND device_id IS NOT NULL AND (expires_at IS NULL OR expires_at >= ?)", new Date().toISOString())
  });
});

app.get('/api/devices', auth, (req, res) => {
  const rows = db.prepare("SELECT key_value, device_id, device_name, device_bound_at, expires_at, status FROM license_keys WHERE device_id IS NOT NULL ORDER BY device_bound_at DESC").all();
  res.json(rows);
});

app.post('/api/activate', (req, res) => {
  const key = String(req.body.key || '').trim().toUpperCase();
  const deviceId = String(req.body.device_id || '').trim().slice(0, 160);
  const deviceName = String(req.body.device_name || 'Unknown device').trim().slice(0, 120);
  if (!key || !deviceId) return res.status(400).json({ error: 'Key and device_id are required' });
  const row = db.prepare('SELECT * FROM license_keys WHERE key_value = ?').get(key);
  if (!row || row.status !== 'ACTIVE') return res.status(403).json({ error: 'Invalid or blocked key' });
  if (row.expires_at && new Date(row.expires_at).getTime() < Date.now()) return res.status(403).json({ error: 'Key expired' });
  if (row.device_id && row.device_id !== deviceId) return res.status(409).json({ error: 'Key is already activated on another device' });
  if (!row.device_id) db.prepare('UPDATE license_keys SET device_id = ?, device_name = ?, device_bound_at = ? WHERE id = ?').run(deviceId, deviceName, new Date().toISOString(), row.id);
  return res.json({ ok: true, expires_at: row.expires_at, device_name: row.device_name || deviceName });
});

app.get('/api/keys', auth, (req, res) => {
  const search = '%' + String(req.query.q || '').slice(0, 100) + '%';
  res.json(db.prepare('SELECT * FROM license_keys WHERE key_value LIKE ? OR note LIKE ? OR device_name LIKE ? ORDER BY id DESC LIMIT 500').all(search, search, search));
});

app.post('/api/keys', auth, (req, res) => {
  const duration = Number(req.body.duration);
  const quantity = Math.max(1, Math.min(100, Number(req.body.count) || 1));
  if (![1, 3, 7, 15, 30, 60, 90, 140, 200, 365, 0].includes(duration)) {
    return res.status(400).json({ error: 'Invalid duration' });
  }
  const insert = db.prepare("INSERT INTO license_keys (key_value, duration_days, status, created_at, expires_at, note) VALUES (?, ?, 'ACTIVE', ?, ?, ?)");
  const created = [];
  const makeKeys = db.transaction(() => {
    for (let i = 0; i < quantity; i += 1) {
      let key;
      do {
        key = crypto.randomBytes(9).toString('hex').toUpperCase().match(/.{1,4}/g).join('-');
      } while (db.prepare('SELECT id FROM license_keys WHERE key_value = ?').get(key));
      const now = new Date();
      const expires = duration ? new Date(now.getTime() + duration * 86400000).toISOString() : null;
      const note = String(req.body.note || '').slice(0, 120);
      const result = insert.run(key, duration, now.toISOString(), expires, note);
      created.push({ id: result.lastInsertRowid, key_value: key, duration_days: duration, status: 'ACTIVE', created_at: now.toISOString(), expires_at: expires, note });
    }
  });
  makeKeys();
  res.json(created);
});

app.patch('/api/keys/:id/status', auth, (req, res) => {
  if (!['ACTIVE', 'BLOCKED'].includes(req.body.status)) return res.status(400).json({ error: 'Invalid status' });
  const result = db.prepare('UPDATE license_keys SET status = ? WHERE id = ?').run(req.body.status, Number(req.params.id));
  return res.status(result.changes ? 200 : 404).json(result.changes ? { ok: true } : { error: 'Not found' });
});

app.delete('/api/keys/:id', auth, (req, res) => {
  const result = db.prepare('DELETE FROM license_keys WHERE id = ?').run(Number(req.params.id));
  return res.status(result.changes ? 200 : 404).json(result.changes ? { ok: true } : { error: 'Not found' });
});

app.get('/api/export', auth, (req, res) => {
  const rows = db.prepare('SELECT key_value, duration_days, status, created_at, expires_at, device_id, device_name, device_bound_at, note FROM license_keys ORDER BY id DESC').all();
  const escapeCsv = (value) => '"' + String(value == null ? '' : value).replace(/"/g, '""') + '"';
  const lines = ['key,duration,status,created,expires,device,note'];
  for (const row of rows) lines.push(Object.values(row).map(escapeCsv).join(','));
  res.setHeader('Content-Disposition', 'attachment; filename="keys.csv"');
  res.type('text/csv').send(lines.join(String.fromCharCode(10)));
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
const port = Number(process.env.PORT) || 3000;
app.listen(port, () => console.log('KOS admin started on port ' + port));
