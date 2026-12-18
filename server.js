'use strict';
/* MS City — online server (HTTP API + WebSocket rooms + persistence) */
const http = require('http'), fs = require('fs'), path = require('path'), zlib = require('zlib'), crypto = require('crypto');
const { WebSocketServer } = require('ws');

/* ================= CONFIG ================= */
const PORT = +process.env.PORT || 3000;
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString('hex');
const DATABASE_URL = process.env.DATABASE_URL || '';
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const VIPS = (process.env.VIP_EMAILS || 'vipfriends@gmail.com,misaghseifoddin92@gmail.com').toLowerCase().split(',').map(s => s.trim()).filter(Boolean);
const NSRV = 6, MAXP = 30, VIEW_R2 = 300 * 300;
let ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
if (!ADMIN_PASSWORD) { ADMIN_PASSWORD = crypto.randomBytes(6).toString('hex'); console.log('[WARN] ADMIN_PASSWORD not set. Temporary admin password:', ADMIN_PASSWORD); }

const ITEMS = { flour: 'آرد', veg: 'سبزیجات', water: 'آب', bread: 'نان', meal: 'غذا', fabric: 'پارچه', clothes: 'لباس', wgoods: 'کالای عمده', goods: 'کالا', oil: 'نفت', fuel: 'سوخت' };
const PACKS = [{ id: 'k1', coins: 5000, code: 'mc5000sfd' }, { id: 'k2', coins: 30000, code: 'mc30000sfd' }, { id: 'k3', coins: 150000, code: 'mc150000sfd' },
  { id: 'g1', gems: 50, code: 'mcgem50sfd' }, { id: 'g2', gems: 300, code: 'mcgem300sfd' }, { id: 'g3', gems: 1500, code: 'mcgem1500sfd' }];
const SEATS = { bike: 2, minibus: 8, bus: 14, heli: 4, boat: 4, peykanv: 2, taxi: 4, lc: 5, benz: 5 }; // total seats incl. driver
const seatsOf = v => SEATS[v] || 4;

/* ================= STORAGE (Postgres or JSON file, write-behind cache) ================= */
class Store {
  constructor() { this.m = new Map(); this.dirty = new Set(); this.gone = new Set(); this.pool = null; this.file = null; }
  async init() {
    if (DATABASE_URL) {
      const { Pool } = require('pg');
      const local = /@(localhost|127\.0\.0\.1)/.test(DATABASE_URL) || /sslmode=disable/.test(DATABASE_URL);
      this.pool = new Pool({ connectionString: DATABASE_URL, ssl: local ? false : { rejectUnauthorized: false }, max: 4 });
      await this.pool.query('create table if not exists kv(k text primary key, v jsonb not null)');
      const r = await this.pool.query('select k,v from kv');
      for (const x of r.rows) this.m.set(x.k, x.v);
      console.log('[db] postgres, keys:', this.m.size);
    } else {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      this.file = path.join(DATA_DIR, 'db.json');
      try { const o = JSON.parse(fs.readFileSync(this.file, 'utf8')); for (const k in o) this.m.set(k, o[k]); } catch (e) { }
      console.log('[db] file', this.file, 'keys:', this.m.size, '(روی Render بدون Disk/Postgres این فایل با هر ری‌استارت پاک می‌شود!)');
    }
  }
  get(k) { return this.m.get(k); }
  set(k, v) { this.m.set(k, v); this.dirty.add(k); this.gone.delete(k); }
  mark(k) { this.dirty.add(k); }
  del(k) { this.m.delete(k); this.dirty.delete(k); this.gone.add(k); }
  async flush() {
    if (!this.dirty.size && !this.gone.size) return;
    const keys = [...this.dirty], dels = [...this.gone]; this.dirty.clear(); this.gone.clear();
    try {
      if (this.pool) {
        for (const k of keys) await this.pool.query('insert into kv(k,v) values($1,$2::jsonb) on conflict(k) do update set v=excluded.v', [k, JSON.stringify(this.m.get(k))]);
        for (const k of dels) await this.pool.query('delete from kv where k=$1', [k]);
      } else {
        const o = {}; for (const [k, v] of this.m) o[k] = v;
        const tmp = this.file + '.tmp'; fs.writeFileSync(tmp, JSON.stringify(o)); fs.renameSync(tmp, this.file);
      }
    } catch (e) { console.error('[db] flush failed', e.message); keys.forEach(k => this.dirty.add(k)); dels.forEach(k => this.gone.add(k)); }
  }
}
const store = new Store();
const emailIdx = new Map();
const acctById = id => store.get('a:' + id);
const touch = a => store.mark('a:' + a.id);
const isVip = e => VIPS.includes(String(e).toLowerCase());

/* ================= HELPERS ================= */
const fmt = n => Math.round(n).toLocaleString('en-US');
const cleanName = n => String(n || '').replace(/[<>&"'`\\]/g, '').replace(/\s+/g, ' ').trim().slice(0, 20);
const num = (v, d = 0) => (Number.isFinite(+v) ? +v : d);
const b64u = b => Buffer.from(b).toString('base64url');
function sign(payload, ttlMs) {
  const body = b64u(JSON.stringify(Object.assign({ exp: Date.now() + ttlMs }, payload)));
  return body + '.' + crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
}
function verify(tok) {
  try {
    const [body, sig] = String(tok || '').split('.'); if (!body || !sig) return null;
    const exp = crypto.createHmac('sha256', SECRET).update(body).digest('base64url');
    if (sig.length !== exp.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(exp))) return null;
    const p = JSON.parse(Buffer.from(body, 'base64url').toString()); return p.exp > Date.now() ? p : null;
  } catch (e) { return null; }
}
const scrypt = (pw, salt) => new Promise((res, rej) => crypto.scrypt(pw, salt, 32, (e, k) => e ? rej(e) : res(k)));
async function hashPw(pw) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + (await scrypt(pw, salt)).toString('hex'); }
async function checkPw(pw, stored) {
  try { const [s, h] = String(stored).split(':'); const k = await scrypt(pw, Buffer.from(s, 'hex')); const hb = Buffer.from(h, 'hex'); return hb.length === k.length && crypto.timingSafeEqual(hb, k); } catch (e) { return false; }
}
const lvlOf = a => 1 + Math.floor(Math.sqrt((a.xp || 0) / 60));
function pubAcct(a) { const o = Object.assign({}, a); delete o.pwh; delete o.pending; delete o.cmdSeq; delete o._ls; delete o.flags; return o; }
class HttpErr extends Error { constructor(c, m) { super(m); this.c = c; } }
const E = (c, m) => new HttpErr(c, m);

/* simple in-memory rate limiter */
const buckets = new Map();
function rate(key, max, winMs) {
  if (process.env.NO_RATE_LIMIT === '1') return; // فقط برای تست خودکار
  const now = Date.now(); let b = buckets.get(key);
  if (!b || now > b.r) { b = { n: 0, r: now + winMs }; buckets.set(key, b); }
  if (++b.n > max) throw E(429, 'تعداد درخواست زیاد است؛ کمی صبر کن');
}
setInterval(() => { const n = Date.now(); for (const [k, b] of buckets) if (n > b.r) buckets.delete(k); }, 60000).unref();

/* ================= ONLINE STATE ================= */
const rooms = Array.from({ length: NSRV }, () => new Map()); // uid -> P
const conns = new Map(); // uid -> P
let announce = null;

function sendWS(ws, o) { try { if (ws.readyState === 1) ws.send(JSON.stringify(o)); } catch (e) { } }

/* Queue a command for the player (applied by the client; confirmed through cmdAck on save). */
function grant(a, cmd) {
  a.pending = a.pending || [];
  const c = Object.assign({ id: (a.cmdSeq = (a.cmdSeq || 0) + 1) }, cmd);
  a.pending.push(c); if (a.pending.length > 300) a.pending.splice(0, a.pending.length - 300);
  touch(a);
  const P = conns.get(a.id); if (P) sendWS(P.ws, { t: 'cmd', cmd: c });
  return c;
}

/* ================= ACCOUNTS ================= */
function newAccount(email, name, tpl) {
  const id = 'u' + Date.now().toString(36) + crypto.randomBytes(3).toString('hex');
  let a = {};
  try { a = JSON.parse(JSON.stringify(tpl && typeof tpl === 'object' ? tpl : {})); } catch (e) { }
  delete a.ph; delete a.vip;
  Object.assign(a, { id, email, name, coins: 3000, gems: 20, bank: 0, xp: 0, banned: false, created: Date.now(), seen: Date.now(), inbox: [], redeemed: [], packUses: {}, pending: [], cmdSeq: 0, _ls: Date.now() });
  a.cmdAck = 0; a.hp = 100; a.hunger = 90; a.energy = 90; a.sick = false; a.jailUntil = 0;
  return a;
}
function addAccount(a) { store.set('a:' + a.id, a); emailIdx.set(a.email, a.id); }

function mergeSave(a, inc, now) {
  if (!inc || typeof inc !== 'object' || Array.isArray(inc)) throw E(400, 'داده نامعتبر');
  const vip = isVip(a.email);
  const dt = Math.max(1, Math.min(3600, (now - (a._ls || now)) / 1000));
  const pend = a.pending || [];
  const bC = pend.reduce((s, c) => s + (c.coins > 0 ? c.coins : 0), 0), bG = pend.reduce((s, c) => s + (c.gems > 0 ? c.gems : 0), 0);
  const free = pend.some(c => c.setCoins != null || c.setGems != null);
  const n = JSON.parse(JSON.stringify(inc));
  for (const k of ['coins', 'gems', 'bank', 'xp']) n[k] = Math.max(0, num(n[k], a[k] || 0));
  if (!vip && !free) { // sanity limits against tampered clients
    const capC = (a.coins || 0) + (a.bank || 0) + 3e6 + 5000 * dt + bC;
    if (n.coins + n.bank > capC) { a.flags = (a.flags || 0) + 1; console.log('[flag] coins', a.email, n.coins + n.bank, '>', Math.round(capC)); n.bank = Math.min(n.bank, capC); n.coins = Math.max(0, capC - n.bank); }
    const capG = (a.gems || 0) + 2000 + 2 * dt + bG;
    if (n.gems > capG) { a.flags = (a.flags || 0) + 1; console.log('[flag] gems', a.email, n.gems, '>', Math.round(capG)); n.gems = capG; }
  }
  const ack = Math.max(0, num(inc.cmdAck, 0));
  const keep = { id: a.id, email: a.email, banned: a.banned, created: a.created, pwh: a.pwh, cmdSeq: a.cmdSeq, packUses: a.packUses, redeemed: a.redeemed, flags: a.flags };
  const nm = cleanName(n.name); n.name = nm.length >= 3 ? nm : a.name;
  Object.assign(n, keep);
  n.pending = pend.filter(c => c.id > ack); n.cmdAck = ack; n._ls = now; n.seen = now;
  delete n.ph;
  store.set('a:' + a.id, n);
  const P = conns.get(a.id); if (P) P.n = n.name;
  return n;
}

/* ================= HTTP API ================= */
const routes = {};
const route = (m, p, fn) => { routes[m + ' ' + p] = fn; };
const authAcct = (req) => {
  const h = req.headers.authorization || ''; const p = verify(h.startsWith('Bearer ') ? h.slice(7) : '');
  const a = p && p.u && acctById(p.u); if (!a) throw E(401, 'نشست منقضی شده؛ دوباره وارد شو'); return a;
};
const authAdmin = req => { const p = verify(req.headers['x-admin']); if (!p || !p.adm) throw E(401, 'دسترسی مدیریت لازم است'); };
const ipOf = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();

route('GET', '/api/ping', async () => ({ ok: true, google: GOOGLE_CLIENT_ID, online: conns.size }));
route('GET', '/api/servers', async () => rooms.map((r, i) => ({ i, count: r.size })));

route('POST', '/api/register', async (req, b) => {
  rate('reg:' + ipOf(req), 10, 600000);
  const email = String(b.email || '').trim().toLowerCase(), pw = String(b.password || ''), name = cleanName(b.name);
  if (!/^[^@\s]+@gmail\.com$/.test(email)) throw E(400, 'ایمیل باید جیمیل باشد');
  if (pw.length < 6 || pw.length > 100) throw E(400, 'رمز حداقل ۶ کاراکتر باشد');
  if (name.length < 3) throw E(400, 'نام بازیکن حداقل ۳ حرف');
  if (emailIdx.has(email)) throw E(409, 'این ایمیل قبلاً ثبت شده؛ وارد شوید');
  const a = newAccount(email, name, b.acct); a.pwh = await hashPw(pw); addAccount(a);
  return { token: sign({ u: a.id }, 30 * 864e5), acct: pubAcct(a) };
});
route('POST', '/api/login', async (req, b) => {
  rate('login:' + ipOf(req), 20, 600000);
  const email = String(b.email || '').trim().toLowerCase(); const id = emailIdx.get(email), a = id && acctById(id);
  if (!a) throw E(404, 'حسابی با این ایمیل نیست');
  rate('loginacct:' + id, 10, 600000);
  if (!a.pwh || !(await checkPw(String(b.password || ''), a.pwh))) throw E(401, 'رمز اشتباه است');
  return { token: sign({ u: a.id }, 30 * 864e5), acct: pubAcct(a) };
});
route('POST', '/api/google', async (req, b) => {
  rate('g:' + ipOf(req), 20, 600000);
  if (!GOOGLE_CLIENT_ID) throw E(400, 'ورود با گوگل فعال نیست');
  const r = await fetch('https://oauth2.googleapis.com/tokeninfo?id_token=' + encodeURIComponent(String(b.idToken || '')));
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.aud !== GOOGLE_CLIENT_ID || String(j.email_verified) !== 'true') throw E(401, 'ورود گوگل نامعتبر');
  const email = String(j.email || '').toLowerCase(); if (!/@gmail\.com$/.test(email)) throw E(400, 'ایمیل باید جیمیل باشد');
  let a = acctById(emailIdx.get(email));
  if (!a) { a = newAccount(email, cleanName(j.given_name || j.name || 'بازیکن').padEnd(3, '_'), b.acct); a.pwh = ''; addAccount(a); }
  return { token: sign({ u: a.id }, 30 * 864e5), acct: pubAcct(a) };
});
route('PUT', '/api/save', async (req, b) => {
  const a = authAcct(req); if (a.banned) throw E(403, 'حساب مسدود است');
  mergeSave(a, b.acct, Date.now()); return { ok: true };
});
route('POST', '/api/save', async (req, b) => routes['PUT /api/save'](req, b));

/* money / gems transfer between accounts */
route('POST', '/api/transfer', async (req, b) => {
  const s = authAcct(req); rate('tr:' + s.id, 6, 10000);
  const cur = b.cur === 'gems' ? 'gems' : 'coins', amt = Math.floor(num(b.amount));
  if (!(amt > 0) || amt > 1e12) throw E(400, 'مقدار نامعتبر');
  let r = null;
  if (b.email) { const id = emailIdx.get(String(b.email).trim().toLowerCase()); r = id && acctById(id); if (!r) throw E(404, 'حسابی با این جیمیل نیست'); }
  else { r = acctById(String(b.to || '')); if (!r) throw E(404, 'گیرنده پیدا نشد'); }
  if (r.id === s.id) throw E(400, 'نمی‌توانی به خودت بفرستی');
  if (r.banned) throw E(400, 'حساب گیرنده مسدود است');
  if ((s[cur] || 0) < amt) throw E(400, cur === 'gems' ? 'جم کافی نیست' : 'سکه کافی نیست');
  s[cur] -= amt; touch(s);
  grant(r, { [cur]: amt, msg: '💸 ' + s.name + ' برایت ' + fmt(amt) + (cur === 'gems' ? ' جم' : ' سکه') + ' فرستاد' });
  console.log('[transfer]', s.email, '->', r.email, amt, cur);
  return { ok: true, coins: s.coins, gems: s.gems };
});

route('POST', '/api/packcode', async (req, b) => {
  const a = authAcct(req); rate('pc:' + a.id, 10, 60000);
  const v = String(b.code || '').trim().toLowerCase(); a.packUses = a.packUses || {};
  for (const p of PACKS) {
    const n = a.packUses[p.id] || 0; if (n > 10) continue;
    if (v === p.code + (n ? 'addsfd' + n : '')) {
      a.packUses[p.id] = n + 1; a.coins = (a.coins || 0) + (p.coins || 0); a.gems = (a.gems || 0) + (p.gems || 0); touch(a);
      return { coins: p.coins || 0, gems: p.gems || 0, packUses: a.packUses };
    }
  }
  throw E(400, 'کد نامعتبر یا قبلاً استفاده شده');
});
const defaultCodes = () => ({ WELCOME: { coins: 1000, gems: 10, max: 0, used: 0 }, MSCITY: { coins: 500, gems: 0, max: 0, used: 0 } });
route('POST', '/api/redeem', async (req, b) => {
  const a = authAcct(req); rate('rd:' + a.id, 10, 60000);
  const code = String(b.code || '').trim().toUpperCase(), codes = store.get('codes') || defaultCodes(), c = codes[code];
  if (!c) throw E(400, 'کد نامعتبر'); a.redeemed = a.redeemed || [];
  if (a.redeemed.includes(code)) throw E(400, 'قبلاً استفاده کرده‌ای');
  if (c.max && (c.used || 0) >= c.max) throw E(400, 'ظرفیت کد تمام شده');
  if (c.exp && Date.now() > c.exp) throw E(400, 'کد منقضی شده');
  c.used = (c.used || 0) + 1; a.redeemed.push(code); a.coins = (a.coins || 0) + (c.coins || 0); a.gems = (a.gems || 0) + (c.gems || 0);
  store.set('codes', codes); touch(a);
  return { coins: c.coins || 0, gems: c.gems || 0 };
});

/* player market */
const offers = () => { let o = store.get('offers'); if (!o) { o = {}; store.set('offers', o); } return o; };
route('GET', '/api/offers', async (req, b, q) => {
  authAcct(req); const srv = +q.get('srv') | 0, all = offers();
  const list = Object.entries(all).filter(([id, o]) => o.srv === srv && o.qty > 0).map(([id, o]) => ({ id, u: o.u, n: o.n, item: o.item, qty: o.qty, price: o.price }));
  list.sort((x, y) => x.price - y.price); return { offers: list.slice(0, 60) };
});
route('POST', '/api/offer', async (req, b) => {
  const a = authAcct(req); rate('of:' + a.id, 20, 60000);
  const srv = Math.floor(num(b.srv, -1)), item = String(b.item || ''), qty = Math.floor(num(b.qty)), price = Math.floor(num(b.price));
  if (!(srv >= 0 && srv < NSRV) || !ITEMS[item] || !(qty > 0 && qty <= 1e5) || !(price > 0 && price <= 1e7)) throw E(400, 'آگهی نامعتبر');
  const all = offers(), id = 'S' + srv + ':' + a.id + ':' + item, o = all[id];
  all[id] = { srv, u: a.id, n: a.name, item, qty: qty + (o && o.qty > 0 ? o.qty : 0), price }; store.mark('offers');
  return { ok: true, id };
});
route('POST', '/api/offerbuy', async (req, b) => {
  const a = authAcct(req); rate('ob:' + a.id, 30, 60000);
  const all = offers(), o = all[String(b.id || '')]; if (!o || o.qty <= 0) throw E(400, 'تمام شد');
  if (o.u === a.id) throw E(400, 'آگهی خودت است');
  const q = b.q === 'all' ? o.qty : 1, total = o.price * q;
  if ((a.coins || 0) < total) throw E(400, 'سکه کافی نیست');
  a.coins -= total; touch(a); o.qty -= q; if (o.qty <= 0) delete all[b.id]; store.mark('offers');
  const s = acctById(o.u); if (s) grant(s, { coins: total, msg: '💰 ' + a.name + ' ' + q + ' ' + ITEMS[o.item] + ' از تو خرید' });
  return { total, item: o.item, qty: q };
});

/* ---- admin ---- */
route('POST', '/api/admin/login', async (req, b) => {
  rate('adm:' + ipOf(req), 6, 600000);
  const st = store.get('admin'); const pw = String(b.password || '');
  const ok = st && st.pwh ? await checkPw(pw, st.pwh) : (pw.length === ADMIN_PASSWORD.length && crypto.timingSafeEqual(Buffer.from(pw), Buffer.from(ADMIN_PASSWORD)));
  if (!ok) throw E(401, 'رمز اشتباه');
  return { token: sign({ adm: 1 }, 12 * 3600e3) };
});
route('GET', '/api/admin/players', async (req, b, q) => {
  authAdmin(req); const s = (q.get('q') || '').toLowerCase().trim(); const out = [];
  for (const [k, a] of store.m) {
    if (!k.startsWith('a:')) continue;
    if (s && !(String(a.name).toLowerCase().includes(s) || a.email.includes(s))) continue;
    out.push({ id: a.id, name: a.name, email: a.email, lvl: lvlOf(a), coins: a.coins || 0, gems: a.gems || 0, bank: a.bank || 0, xp: a.xp || 0, banned: !!a.banned, seen: a.seen || 0,
      chars: Object.fromEntries(Object.keys(a.chars || {}).map(x => [x, 1])), cars: Object.fromEntries(Object.keys(a.cars || {}).map(x => [x, 1])), online: conns.has(a.id), flags: a.flags || 0 });
  }
  out.sort((x, y) => (y.online - x.online) || (y.seen - x.seen)); return { players: out.slice(0, 300), total: out.length };
});
route('GET', '/api/admin/codes', async (req) => { authAdmin(req); return { codes: store.get('codes') || (store.set('codes', defaultCodes()), store.get('codes')) }; });
route('POST', '/api/admin/codes', async (req, b) => {
  authAdmin(req); const codes = store.get('codes') || defaultCodes(), k = String(b.code || '').trim().toUpperCase().slice(0, 40);
  if (!/^[A-Z0-9_\-]{2,40}$/.test(k)) throw E(400, 'کد باید انگلیسی/عدد باشد');
  if (b.del) delete codes[k]; else codes[k] = { coins: Math.max(0, num(b.coins)), gems: Math.max(0, num(b.gems)), max: Math.max(0, num(b.max)), used: (codes[k] && codes[k].used) || 0 };
  store.set('codes', codes); return { ok: true };
});
route('POST', '/api/admin/announce', async (req, b) => {
  authAdmin(req); const msg = String(b.msg || '').trim().slice(0, 200); if (!msg) throw E(400, 'پیام خالی است');
  announce = { t: Date.now(), msg }; store.set('ann', announce);
  for (const P of conns.values()) sendWS(P.ws, { t: 'ann', msg }); return { ok: true, sent: conns.size };
});
route('POST', '/api/admin/password', async (req, b) => {
  authAdmin(req); rate('admpw', 5, 600000);
  const st = store.get('admin'); const old = String(b.old || '');
  const ok = st && st.pwh ? await checkPw(old, st.pwh) : (old.length === ADMIN_PASSWORD.length && crypto.timingSafeEqual(Buffer.from(old), Buffer.from(ADMIN_PASSWORD)));
  if (!ok) throw E(400, 'رمز فعلی اشتباه'); const nw = String(b.new || ''); if (nw.length < 8) throw E(400, 'رمز کوتاه است');
  store.set('admin', { pwh: await hashPw(nw) }); return { ok: true };
});
const CMD_NUM = ['coins', 'gems', 'xp', 'heal', 'jail', 'setCoins', 'setGems'];
route('POST', '/api/admin/cmd', async (req, b) => {
  authAdmin(req); const a = acctById(String(b.uid || '')); if (!a) throw E(404, 'بازیکن پیدا نشد');
  const c = b.cmd || {}, cmd = {};
  for (const k of CMD_NUM) if (c[k] != null) { const v = num(c[k], NaN); if (!Number.isFinite(v) || Math.abs(v) > 1e12) throw E(400, 'مقدار نامعتبر'); cmd[k] = v; }
  if (c.cure) cmd.cure = 1; if (c.unjail) cmd.unjail = 1; if (c.kick) cmd.kick = 1;
  if (c.msg) cmd.msg = String(c.msg).slice(0, 200);
  if (c.ban != null) { a.banned = !!c.ban; cmd.ban = a.banned ? 1 : 0; touch(a); }
  if (!Object.keys(cmd).length) throw E(400, 'دستوری نیست');
  const live = conns.get(a.id);
  if (a.banned && cmd.ban) { // banned players don't need queued economy changes
    if (live) { sendWS(live.ws, { t: 'cmd', cmd: { ban: 1 } }); setTimeout(() => live.ws.close(4002, 'banned'), 300); }
    console.log('[admin] ban', a.email); return { ok: true };
  }
  if (cmd.ban === 0 && Object.keys(cmd).length === 1) { console.log('[admin] unban', a.email); return { ok: true }; }
  delete cmd.ban;
  if (cmd.kick && !live) delete cmd.kick;
  if (Object.keys(cmd).length) grant(a, cmd);
  if (cmd.kick && live) setTimeout(() => live.ws.close(4003, 'kicked'), 500);
  console.log('[admin] cmd', a.email, JSON.stringify(cmd)); return { ok: true };
});
route('POST', '/api/admin/resetpw', async (req, b) => {
  authAdmin(req); const a = acctById(String(b.uid || '')); if (!a) throw E(404, 'بازیکن پیدا نشد');
  const pw = String(b.password || ''); if (pw.length < 6) throw E(400, 'رمز حداقل ۶ کاراکتر');
  a.pwh = await hashPw(pw); touch(a); return { ok: true };
});

/* ================= STATIC (pre-compressed single-page game) ================= */
const INDEX = path.join(__dirname, 'public', 'index.html');
let page = null;
function loadPage() {
  const raw = fs.readFileSync(INDEX);
  page = { raw, etag: '"' + crypto.createHash('sha1').update(raw).digest('hex').slice(0, 20) + '"', gz: zlib.gzipSync(raw, { level: 6 }), br: zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5, [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length } }) };
  console.log('[static] index.html', (raw.length / 1e6).toFixed(1) + 'MB, br', (page.br.length / 1e6).toFixed(1) + 'MB');
}
function servePage(req, res) {
  const ae = String(req.headers['accept-encoding'] || ''); const h = { 'Content-Type': 'text/html; charset=utf-8', 'ETag': page.etag, 'Cache-Control': 'no-cache', 'Vary': 'Accept-Encoding', 'X-Content-Type-Options': 'nosniff' };
  if (req.headers['if-none-match'] === page.etag) { res.writeHead(304, h); return res.end(); }
  let body = page.raw; if (/\bbr\b/.test(ae)) { h['Content-Encoding'] = 'br'; body = page.br; } else if (/\bgzip\b/.test(ae)) { h['Content-Encoding'] = 'gzip'; body = page.gz; }
  h['Content-Length'] = body.length; res.writeHead(200, h); res.end(req.method === 'HEAD' ? undefined : body);
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x'); const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Admin', 'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS' };
  if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
  if (u.pathname === '/healthz') { res.writeHead(200); return res.end('ok'); }
  if ((u.pathname === '/' || u.pathname === '/index.html') && (req.method === 'GET' || req.method === 'HEAD')) return servePage(req, res);
  const fn = routes[req.method + ' ' + u.pathname];
  const reply = (code, obj) => { const s = JSON.stringify(obj); res.writeHead(code, Object.assign({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }, cors)); res.end(s); };
  if (!fn) return reply(404, { error: 'پیدا نشد' });
  try {
    let body = {};
    if (req.method === 'POST' || req.method === 'PUT') {
      const lim = u.pathname === '/api/save' ? 600000 : 30000; let size = 0; const chunks = [];
      for await (const c of req) { size += c.length; if (size > lim) throw E(413, 'حجم داده زیاد است'); chunks.push(c); }
      try { body = JSON.parse(Buffer.concat(chunks).toString() || '{}'); } catch (e) { throw E(400, 'JSON نامعتبر'); }
    }
    reply(200, await fn(req, body, u.searchParams));
  } catch (e) {
    if (e instanceof HttpErr) reply(e.c, { error: e.message }); else { console.error('[err]', req.url, e); reply(500, { error: 'خطای سرور' }); }
  }
});

/* ================= WEBSOCKET: rooms, movement, vehicles, passengers ================= */
const wss = new WebSocketServer({ noServer: true, maxPayload: 4096, perMessageDeflate: false });
server.on('upgrade', (req, sock, head) => {
  const u = new URL(req.url, 'http://x'); if (u.pathname !== '/ws') return sock.destroy();
  wss.handleUpgrade(req, sock, head, ws => onConn(ws, u));
});
const dist2 = (p, q) => (p.x - q.x) ** 2 + (p.z - q.z) ** 2;
const ridersOf = (room, D) => { const r = []; for (const q of room.values()) if (q.r === D.u) r.push(q); return r; };
function ejectRiders(room, D) { for (const q of ridersOf(room, D)) { q.r = null; q.s = 0; sendWS(q.ws, { t: 'eject', x: D.x, z: D.z, h: D.h }); } }

function onConn(ws, u) {
  const p = verify(u.searchParams.get('token')), a = p && acctById(p.u), srv = +u.searchParams.get('srv');
  if (!a) return ws.close(4003, 'auth');
  if (a.banned) return ws.close(4002, 'banned');
  if (!(srv >= 0 && srv < NSRV)) return ws.close(4003, 'srv');
  const room = rooms[srv];
  const old = conns.get(a.id); if (old) { old.replaced = true; old.ws.close(4003, 'dup'); dropPlayer(old); }
  if (room.size >= MAXP) return ws.close(4001, 'full');
  const P = { u: a.id, n: a.name, ws, srv, x: 0, z: 0, y: 0, h: 0, c: [0, 0], v: 0, vc: 0, w: 0, j: '', r: null, s: 0, alive: true, last: Date.now(), chatT: 0, pcT: 0, js: '' };
  room.set(a.id, P); conns.set(a.id, P);
  ws.on('pong', () => { P.alive = true; });
  ws.on('message', d => { P.last = Date.now(); P.alive = true; let m; try { m = JSON.parse(d); } catch (e) { return; } try { onMsg(P, room, m); } catch (e) { console.error('[ws]', e.message); } });
  ws.on('close', () => { if (!P.replaced) dropPlayer(P); });
  ws.on('error', () => { });
  sendWS(ws, { t: 'hello', cmds: a.pending || [], ann: announce });
  sendRoster(room);
}
function dropPlayer(P) {
  const room = rooms[P.srv]; if (room.get(P.u) !== P) return;
  ejectRiders(room, P);
  if (P.r) { const D = room.get(P.r); if (D) sendWS(D.ws, { t: 'pax', on: 0, n: P.n, k: ridersOf(room, D).length - 1 }); }
  room.delete(P.u); if (conns.get(P.u) === P) conns.delete(P.u);
  { const a = acctById(P.u); if (a) { a.seen = Date.now(); touch(a); } }
}
const okId = s => typeof s === 'string' && /^[A-Za-z0-9_]{1,24}$/.test(s);
function onMsg(P, room, m) {
  switch (m.t) {
    case 'pos': {
      const x = num(m.x, NaN), z = num(m.z, NaN); if (!Number.isFinite(x) || !Number.isFinite(z)) return;
      const prevV = P.v;
      if (!P.r) {
        P.x = Math.max(-6000, Math.min(6000, x)); P.z = Math.max(-6000, Math.min(6000, z)); P.y = Math.max(-60, Math.min(500, num(m.y)));
        P.h = num(m.h); const v = okId(m.v) ? m.v : 0; P.v = v; P.vc = v ? (num(m.vc) | 0) & 0xffffff : 0;
        if (prevV !== v) ejectRiders(room, P);
      }
      if (Array.isArray(m.c)) P.c = [num(m.c[0]) | 0, num(m.c[1]) | 0];
      P.w = m.w ? 1 : 0; P.j = typeof m.j === 'string' ? m.j.slice(0, 8) : ''; break;
    }
    case 'chat': {
      const t = String(m.m || '').replace(/[\u0000-\u001f]/g, ' ').trim().slice(0, 120); const now = Date.now();
      if (!t || now - P.chatT < 600) return; P.chatT = now;
      const s = JSON.stringify({ t: 'chat', n: P.n, m: t }); for (const q of room.values()) try { q.ws.send(s); } catch (e) { } break;
    }
    case 'board': {
      const fail = msg => sendWS(P.ws, { t: 'boardfail', msg });
      const D = room.get(String(m.to)); if (!D || D === P) return fail('راننده پیدا نشد');
      if (P.r) return fail('همین الان مسافر هستی'); if (P.v) return fail('اول از وسیله‌ات پیاده شو');
      if (!D.v || D.r) return fail('راننده‌ای پشت فرمان نیست');
      if (dist2(P, D) > 14 * 14) return fail('خیلی از خودرو دوری');
      const riders = ridersOf(room, D); if (riders.length >= seatsOf(D.v) - 1) return fail('ظرفیت خودرو پر است');
      const taken = new Set(riders.map(q => q.s)); let s = 1; while (taken.has(s)) s++;
      P.r = D.u; P.s = s; P.x = D.x; P.z = D.z; P.y = D.y; P.h = D.h; P.v = 0;
      sendWS(P.ws, { t: 'boarded', to: D.u, seat: s, v: D.v, vc: D.vc }); sendWS(D.ws, { t: 'pax', on: 1, n: P.n, k: riders.length + 1 }); break;
    }
    case 'unboard': {
      if (!P.r) return; const D = room.get(P.r); P.r = null; P.s = 0;
      if (D) { sendWS(P.ws, { t: 'unboarded', x: D.x, z: D.z, h: D.h }); sendWS(D.ws, { t: 'pax', on: 0, n: P.n, k: ridersOf(room, D).length }); } break;
    }
    case 'pcmd': { // police arrest / doctor heal between players, strictly validated
      const T = room.get(String(m.to)), now = Date.now(); if (!T || T === P || now - P.pcT < 2500) return;
      const c = m.cmd || {}, near = dist2(P, T);
      if (c.jail && P.j === '🚓' && T.w === 1 && near < 22 * 22) { P.pcT = now; grant(acctById(T.u), { jail: 60, msg: 'پلیس تو را دستگیر کرد!' }); }
      else if (c.heal && P.j === '🩺' && near < 16 * 16) { P.pcT = now; grant(acctById(T.u), { heal: 40, cure: 1 }); }
      break;
    }
  }
}

/* snapshots: ~10 Hz, nearby players only */
function tickRoom(room) {
  const t = Date.now();
  for (const P of room.values()) {
    if (P.r) { const D = room.get(P.r); if (!D || !D.v || D.r) { P.r = null; P.s = 0; sendWS(P.ws, { t: 'eject', x: P.x, z: P.z, h: P.h }); } else { P.x = D.x; P.z = D.z; P.y = D.y; P.h = D.h; } }
  }
  const np = new Map(); for (const P of room.values()) if (P.r) np.set(P.r, (np.get(P.r) || 0) + 1);
  const arr = [];
  for (const P of room.values()) {
    const e = { u: P.u, n: P.n, x: +P.x.toFixed(1), z: +P.z.toFixed(1), y: +P.y.toFixed(1), h: +P.h.toFixed(2), c: P.c, v: P.r ? 0 : P.v, vc: P.vc, w: P.w, j: P.j };
    if (P.r) e.r = P.r; const k = np.get(P.u); if (k) e.np = k; arr.push({ P, js: JSON.stringify(e) });
  }
  for (const R of room.values()) {
    if (R.ws.readyState !== 1 || R.ws.bufferedAmount > 65536) continue;
    const out = []; for (const o of arr) if (o.P !== R && (R.r === o.P.u || o.P.r === R.u || dist2(R, o.P) < VIEW_R2)) out.push(o.js);
    R.ws.send('{"t":"snap","p":[' + out.join(',') + ']}');
  }
}
setInterval(() => { for (const room of rooms) if (room.size) tickRoom(room); }, 100);
function sendRoster(room) { const s = JSON.stringify({ t: 'roster', p: [...room.values()].map(P => [P.u, P.n]) }); for (const q of room.values()) try { q.ws.send(s); } catch (e) { } }
setInterval(() => { for (const room of rooms) if (room.size) sendRoster(room); }, 5000);
setInterval(() => { // heartbeat + drop silent connections
  const now = Date.now();
  for (const P of conns.values()) { if (!P.alive || now - P.last > 60000) { P.ws.terminate(); continue; } P.alive = false; try { P.ws.ping(); } catch (e) { } }
}, 20000);

/* ================= BOOT ================= */
(async () => {
  await store.init();
  for (const [k, a] of store.m) if (k.startsWith('a:')) emailIdx.set(a.email, a.id);
  announce = store.get('ann') || null; if (!store.get('codes')) store.set('codes', defaultCodes());
  loadPage();
  setInterval(() => store.flush(), 5000);
  server.listen(PORT, () => console.log('[ms-city] listening on', PORT, '| accounts:', emailIdx.size));
  let closing = false;
  const bye = async () => { if (closing) return; closing = true; console.log('[ms-city] shutting down, saving...'); for (const P of conns.values()) try { P.ws.close(1001, 'restart'); } catch (e) { } await store.flush(); process.exit(0); };
  process.on('SIGTERM', bye); process.on('SIGINT', bye);
})().catch(e => { console.error('fatal', e); process.exit(1); });
