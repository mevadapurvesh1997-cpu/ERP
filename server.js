// Nexmora ERP - server (Express + SQLite)
const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const PORT = process.env.PORT || 3000;
const db = new Database(process.env.DB_FILE || path.join(__dirname, 'erp.db'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, name TEXT, hash TEXT, salt TEXT);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, user_id INTEGER, created INTEGER);
CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS customers (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS docs (id TEXT PRIMARY KEY, type TEXT, data TEXT);
CREATE TABLE IF NOT EXISTS payments (id TEXT PRIMARY KEY, data TEXT);
CREATE TABLE IF NOT EXISTS expenses (id TEXT PRIMARY KEY, data TEXT);
`);

const ENT = ['customers', 'items', 'docs', 'payments', 'expenses'];
const DEFAULT_SETTINGS = {
  company: { name: 'Nexmora Engineering', addr: '', gstin: '', phone: '', email: '', bank: '', signatory: 'Authorised Signatory' },
  tax: { defaultGst: 18 },
  template: {
    accent: '#0a5ad4',
    titles: { QT: 'QUOTATION', INV: 'TAX INVOICE', PI: 'PROFORMA INVOICE' },
    showBank: true, showSign: true,
    footer: 'Thank you for your business.',
    terms: 'Payment due within 15 days.'
  },
  numbering: { QT: 'QT-', INV: 'INV-', PI: 'PI-' },
  customFields: { docs: [] },
  expenseCats: ['Rent', 'Salary', 'Materials', 'Travel', 'Utilities', 'Software', 'Marketing', 'Other']
};

// ---------- helpers ----------
const round = n => Math.round(n * 100) / 100;
const today = () => new Date().toISOString().slice(0, 10);
const all = t => db.prepare(`SELECT data FROM ${t} ORDER BY rowid`).all().map(r => JSON.parse(r.data));
const kvGet = (k, def) => { const r = db.prepare('SELECT value FROM kv WHERE key=?').get(k); return r ? JSON.parse(r.value) : def; };
const kvSet = (k, v) => db.prepare('INSERT INTO kv (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(k, JSON.stringify(v));
const hashPw = (pw, salt) => crypto.pbkdf2Sync(pw, salt, 100000, 32, 'sha256').toString('hex');
const tokenOf = req => (req.headers.cookie || '').match(/(?:^|;\s*)sid=([a-f0-9]+)/)?.[1];

function calcDoc(d) {
  let sub = 0, tax = 0;
  (d.lines || []).forEach(l => {
    const b = (+l.qty || 0) * (+l.rate || 0) * (1 - (+l.disc || 0) / 100);
    sub += b; tax += b * (+l.tax || 0) / 100;
  });
  return { sub: round(sub), tax: round(tax), total: round(sub + tax) };
}

const auth = (req, res, next) => {
  const t = tokenOf(req);
  if (!t || !db.prepare('SELECT 1 FROM sessions WHERE token=?').get(t)) return res.status(401).json({ error: 'Login required' });
  next();
};

function startSession(res, uid) {
  const t = crypto.randomBytes(24).toString('hex');
  db.prepare('INSERT INTO sessions (token,user_id,created) VALUES (?,?,?)').run(t, uid, Date.now());
  res.setHeader('Set-Cookie', `sid=${t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${process.env.NODE_ENV === 'production' ? '; Secure' : ''}`);
}

const app = express();
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ---------- auth ----------
const userCount = () => db.prepare('SELECT COUNT(*) AS n FROM users').get().n;

app.get('/api/status', (req, res) => {
  const t = tokenOf(req);
  res.json({ setup: userCount() === 0, loggedIn: !!(t && db.prepare('SELECT 1 FROM sessions WHERE token=?').get(t)) });
});

app.post('/api/setup', (req, res) => {
  if (userCount() > 0) return res.status(403).json({ error: 'Already set up' });
  const { name, email, password } = req.body;
  if (!email || !password || password.length < 6) return res.status(400).json({ error: 'Email aur 6+ character ka password dein' });
  const salt = crypto.randomBytes(16).toString('hex');
  const id = db.prepare('INSERT INTO users (email,name,hash,salt) VALUES (?,?,?,?)')
    .run(email.toLowerCase(), name || 'Admin', hashPw(password, salt), salt).lastInsertRowid;
  startSession(res, id);
  res.json({ ok: 1 });
});

app.post('/api/login', (req, res) => {
  const { email = '', password = '' } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email.toLowerCase());
  if (!u || hashPw(password, u.salt) !== u.hash) return res.status(401).json({ error: 'Email ya password galat hai' });
  startSession(res, u.id);
  res.json({ ok: 1 });
});

app.post('/api/logout', (req, res) => {
  const t = tokenOf(req);
  if (t) db.prepare('DELETE FROM sessions WHERE token=?').run(t);
  res.setHeader('Set-Cookie', 'sid=; Path=/; Max-Age=0');
  res.json({ ok: 1 });
});

// ---------- settings ----------
app.get('/api/settings', auth, (req, res) => res.json({ ...DEFAULT_SETTINGS, ...kvGet('settings', {}) }));
app.put('/api/settings', auth, (req, res) => { kvSet('settings', req.body); res.json(req.body); });

// ---------- reports (P&L, status, monthly series) ----------
app.get('/api/reports', auth, (req, res) => {
  const from = req.query.from || '0000-00-00', to = req.query.to || '9999-12-31', t = today();
  const inR = d => d >= from && d <= to;
  const docs = all('docs'), pays = all('payments'), exps = all('expenses');
  const months = {};
  const M = k => (months[k] = months[k] || { month: k, sales: 0, expenses: 0, cash: 0 });
  let sales = 0, gst = 0, outstanding = 0;
  const status = { Paid: 0, Partial: 0, Unpaid: 0, Overdue: 0 };

  docs.filter(d => d.type === 'INV').forEach(d => {
    const c = calcDoc(d);
    const paid = pays.filter(p => p.inv === d.id).reduce((a, p) => a + p.amt, 0);
    const st = paid >= c.total - 0.01 ? 'Paid' : d.due < t ? 'Overdue' : paid > 0 ? 'Partial' : 'Unpaid';
    status[st]++;
    if (st !== 'Paid') outstanding += c.total - paid;
    if (inR(d.date)) { sales += c.sub; gst += c.tax; M(d.date.slice(0, 7)).sales += c.sub; }
  });

  const cats = {}; let expTotal = 0;
  exps.filter(e => inR(e.date)).forEach(e => {
    cats[e.cat] = (cats[e.cat] || 0) + e.amt; expTotal += e.amt;
    M(e.date.slice(0, 7)).expenses += e.amt;
  });

  let cash = 0;
  pays.filter(p => inR(p.date)).forEach(p => { cash += p.amt; M(p.date.slice(0, 7)).cash += p.amt; });

  res.json({
    sales: round(sales), gst: round(gst), cash: round(cash), expTotal: round(expTotal),
    net: round(sales - expTotal), outstanding: round(outstanding), cats, status,
    monthly: Object.values(months).sort((a, b) => a.month.localeCompare(b.month))
      .map(m => ({ ...m, sales: round(m.sales), expenses: round(m.expenses), cash: round(m.cash) }))
  });
});

// ---------- records (generic CRUD) ----------
app.get('/api/:e', auth, (req, res) => ENT.includes(req.params.e) ? res.json(all(req.params.e)) : res.sendStatus(404));

app.post('/api/:e', auth, (req, res) => {
  const e = req.params.e;
  if (!ENT.includes(e)) return res.sendStatus(404);
  const r = { ...req.body, id: req.body.id || crypto.randomUUID() };
  if (e === 'docs') {
    if (!['QT', 'INV', 'PI'].includes(r.type)) return res.status(400).json({ error: 'Invalid document type' });
    if (!r.no) {
      const n = kvGet('counter:' + r.type, 0) + 1;
      kvSet('counter:' + r.type, n);
      const prefix = kvGet('settings', DEFAULT_SETTINGS).numbering?.[r.type] ?? r.type + '-';
      r.no = prefix + String(n).padStart(4, '0');
    }
    r.totals = calcDoc(r);
    db.prepare('INSERT INTO docs (id,type,data) VALUES (?,?,?) ON CONFLICT(id) DO UPDATE SET type=excluded.type, data=excluded.data')
      .run(r.id, r.type, JSON.stringify(r));
  } else {
    if (e === 'payments' || e === 'expenses') r.amt = +r.amt || 0;
    db.prepare(`INSERT INTO ${e} (id,data) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data`).run(r.id, JSON.stringify(r));
  }
  res.json(r);
});

app.delete('/api/:e/:id', auth, (req, res) => {
  const { e, id } = req.params;
  if (!ENT.includes(e)) return res.sendStatus(404);
  db.prepare(`DELETE FROM ${e} WHERE id=?`).run(id);
  if (e === 'docs') db.prepare("DELETE FROM payments WHERE json_extract(data,'$.inv')=?").run(id);
  res.json({ ok: 1 });
});

app.use((err, req, res, next) => res.status(500).json({ error: err.message }));

app.listen(PORT, () => console.log(`Nexmora ERP running on http://localhost:${PORT}`));
