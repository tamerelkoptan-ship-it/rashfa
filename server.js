import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { config } from './lib/config.js';
import { openStore } from './lib/store.js';
import { deriveKey, seal, open, hashPassword, verifyPassword, hmac, randomId, safeEqual } from './lib/crypto.js';
import {
  securityHeaders, clientIp, RateLimiter, createSession, readSession, csrfFor, parseCookies,
  setSessionCookie, clearSessionCookie, sessionCookieName, originAllowed
} from './lib/security.js';
import { extract, summarize } from './lib/summarizer.js';
import { FetchError } from './lib/safe-fetch.js';

const store = openStore(config.dataDir, deriveKey(config.masterKey, 'rashfa-db-v1'));
const emailIndexKey = deriveKey(config.masterKey, 'rashfa-email-index-v1');
const limiter = new RateLimiter();
const PUBLIC = path.join(config.root, 'public');
const MAX_BODY = 200_000;
let dummyHash;

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8'
};

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

const userKey = (user) => deriveKey(config.masterKey, `rashfa-user-${user.id}`);
const emailId = (email) => hmac(emailIndexKey, email);

function json(res, status, body) {
  securityHeaders(res, { api: true });
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

async function readJson(req) {
  if (!/^application\/json\b/i.test(req.headers['content-type'] || '')) throw new HttpError(415, 'نوع المحتوى غير مدعوم');
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw new HttpError(413, 'الطلب كبير جداً');
    chunks.push(c);
  }
  try {
    const v = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
    if (v === null || typeof v !== 'object' || Array.isArray(v)) throw 0;
    return v;
  } catch {
    throw new HttpError(400, 'JSON غير صالح');
  }
}

function auth(req) {
  const token = parseCookies(req.headers.cookie)[sessionCookieName];
  return readSession(token, store);
}

function requireAuthedMutation(req) {
  if (!originAllowed(req)) throw new HttpError(403, 'أصل الطلب غير مسموح');
  const s = auth(req);
  if (!s) throw new HttpError(401, 'سجّل الدخول أولاً');
  if (!safeEqual(req.headers['x-csrf-token'] || '', csrfFor(s.token))) throw new HttpError(403, 'رمز CSRF غير صالح');
  return s;
}

const emailOk = (e) => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
const today = () => new Date().toISOString().slice(0, 10);

function publicItem(user, it) {
  const key = userKey(user);
  const aad = `item:${it.id}`;
  return {
    id: it.id, kind: it.kind, createdAt: it.createdAt,
    title: open(key, it.title, aad), summary: open(key, it.summary, aad),
    points: JSON.parse(open(key, it.points, aad)), engine: it.engine
  };
}

const routes = {
  'GET /api/me': async (req, res) => {
    const s = auth(req);
    if (!s) return json(res, 200, { user: null, registration: config.allowRegistration });
    json(res, 200, {
      user: { email: open(userKey(s.user), s.user.emailEnc, 'email'), quota: config.dailyQuota, used: store.data.usage[`${s.user.id}:${today()}`] || 0 },
      csrf: csrfFor(s.token), ai: Boolean(config.anthropicKey)
    });
  },

  'POST /api/register': async (req, res) => {
    if (!config.allowRegistration) throw new HttpError(403, 'التسجيل مغلق حالياً');
    if (!originAllowed(req)) throw new HttpError(403, 'أصل الطلب غير مسموح');
    const ip = clientIp(req);
    if (limiter.limited(`reg:${ip}`, 5, 3_600_000)) throw new HttpError(429, 'محاولات كثيرة، حاول لاحقاً');
    const { email: rawEmail, password } = await readJson(req);
    const email = String(rawEmail || '').trim().toLowerCase();
    if (!emailOk(email)) throw new HttpError(400, 'بريد إلكتروني غير صالح');
    if (typeof password !== 'string' || password.length < 10 || password.length > 200) throw new HttpError(400, 'كلمة المرور يجب أن تكون 10 أحرف على الأقل');
    const passwordHash = await hashPassword(password);
    const idx = emailId(email);
    const user = await store.mutate((d) => {
      if (d.emails[idx]) return null;
      const u = { id: randomId(), passwordHash, sessionVersion: 1, createdAt: new Date().toISOString() };
      u.emailEnc = seal(userKey(u), email, 'email');
      d.users[u.id] = u;
      d.emails[idx] = u.id;
      return u;
    });
    // رد موحد لا يكشف وجود الحساب
    if (!user) throw new HttpError(400, 'تعذر إنشاء الحساب بهذه البيانات');
    const token = createSession(user);
    setSessionCookie(res, token);
    json(res, 201, { ok: true });
  },

  'POST /api/login': async (req, res) => {
    if (!originAllowed(req)) throw new HttpError(403, 'أصل الطلب غير مسموح');
    const ip = clientIp(req);
    const { email: rawEmail, password } = await readJson(req);
    const email = String(rawEmail || '').trim().toLowerCase();
    if (limiter.limited(`login-ip:${ip}`, 20, 900_000) || limiter.limited(`login-em:${emailId(email)}`, 8, 900_000))
      throw new HttpError(429, 'محاولات كثيرة، حاول بعد 15 دقيقة');
    dummyHash ||= await hashPassword('dummy-password-for-timing');
    const uid = store.data.emails[emailId(email)];
    const user = uid ? store.data.users[uid] : null;
    const ok = await verifyPassword(String(password || '').slice(0, 200), user ? user.passwordHash : dummyHash);
    if (!user || !ok) throw new HttpError(401, 'البريد أو كلمة المرور غير صحيحة');
    setSessionCookie(res, createSession(user));
    json(res, 200, { ok: true });
  },

  'POST /api/logout': async (req, res) => {
    const s = requireAuthedMutation(req);
    await store.mutate((d) => { d.users[s.user.id].sessionVersion += 1; }); // يبطل كل الجلسات
    clearSessionCookie(res);
    json(res, 200, { ok: true });
  },

  'POST /api/summarize': async (req, res) => {
    const s = requireAuthedMutation(req);
    if (limiter.limited(`sum:${s.user.id}`, 10, 60_000)) throw new HttpError(429, 'أبطئ قليلاً');
    const body = await readJson(req);
    const url = typeof body.url === 'string' ? body.url.trim() : '';
    const text = typeof body.text === 'string' ? body.text.trim() : '';
    if (!url && text.length < 100) throw new HttpError(400, 'ضع رابطاً أو نصاً من 100 حرف على الأقل');
    if (url.length > 2000 || text.length > 100_000) throw new HttpError(400, 'المدخل أطول من المسموح');

    const qKey = `${s.user.id}:${today()}`;
    const used = store.data.usage[qKey] || 0;
    if (used >= config.dailyQuota) throw new HttpError(429, 'استهلكت حد اليوم');

    let source, result;
    try {
      source = await extract({ url: url || undefined, text: url ? undefined : text });
      result = await summarize(source.text);
    } catch (e) {
      if (e instanceof FetchError) throw new HttpError(422, e.message);
      console.error('summarize failed:', e.message);
      throw new HttpError(502, 'تعذر إكمال التلخيص الآن');
    }

    const id = randomId();
    const key = userKey(s.user);
    const aad = `item:${id}`;
    const item = {
      id, userId: s.user.id, kind: source.kind, engine: result.engine, createdAt: new Date().toISOString(),
      title: seal(key, source.title.slice(0, 300), aad),
      summary: seal(key, result.summary, aad),
      points: seal(key, JSON.stringify(result.points), aad)
    };
    await store.mutate((d) => {
      d.items[id] = item;
      d.usage[qKey] = (d.usage[qKey] || 0) + 1;
    });
    json(res, 201, { item: publicItem(s.user, item), transcript: source.text.slice(0, 1500) });
  },

  'GET /api/items': async (req, res) => {
    const s = auth(req);
    if (!s) throw new HttpError(401, 'سجّل الدخول أولاً');
    const items = Object.values(store.data.items)
      .filter((i) => i.userId === s.user.id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, 100)
      .map((i) => publicItem(s.user, i));
    json(res, 200, { items });
  },

  'DELETE /api/items': async (req, res, id) => {
    const s = requireAuthedMutation(req);
    const ok = await store.mutate((d) => {
      const it = d.items[id];
      if (!it || it.userId !== s.user.id) return false;
      delete d.items[id];
      return true;
    });
    if (!ok) throw new HttpError(404, 'غير موجود');
    json(res, 200, { ok: true });
  },

  'DELETE /api/account': async (req, res) => {
    const s = requireAuthedMutation(req);
    const { password } = await readJson(req);
    if (!(await verifyPassword(String(password || '').slice(0, 200), s.user.passwordHash))) throw new HttpError(401, 'كلمة المرور غير صحيحة');
    await store.mutate((d) => {
      for (const [id, it] of Object.entries(d.items)) if (it.userId === s.user.id) delete d.items[id];
      for (const [h, uid] of Object.entries(d.emails)) if (uid === s.user.id) delete d.emails[h];
      delete d.users[s.user.id];
    });
    clearSessionCookie(res);
    json(res, 200, { ok: true });
  }
};

function serveStatic(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') throw new HttpError(405, 'الطريقة غير مسموحة');
  let rel = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  if (rel === '/') rel = '/index.html';
  const file = path.resolve(PUBLIC, '.' + rel);
  if (!file.startsWith(PUBLIC + path.sep) || rel.includes('\0')) throw new HttpError(404, 'غير موجود');
  let stat;
  try { stat = fs.statSync(file); } catch { throw new HttpError(404, 'غير موجود'); }
  if (!stat.isFile()) throw new HttpError(404, 'غير موجود');
  securityHeaders(res);
  res.writeHead(200, {
    'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
    'Cache-Control': 'no-cache'
  });
  if (req.method === 'HEAD') return res.end();
  fs.createReadStream(file).pipe(res);
}

export async function handler(req, res) {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname.startsWith('/api/')) {
      let key = `${req.method} ${url.pathname}`;
      let arg;
      const m = url.pathname.match(/^\/api\/items\/([\w-]{10,40})$/);
      if (m && req.method === 'DELETE') { key = 'DELETE /api/items'; arg = m[1]; }
      const route = routes[key];
      if (!route) throw new HttpError(404, 'غير موجود');
      if (limiter.limited(`all:${clientIp(req)}`, 300, 60_000)) throw new HttpError(429, 'طلبات كثيرة');
      return await route(req, res, arg);
    }
    serveStatic(req, res);
  } catch (e) {
    if (e instanceof HttpError) {
      if (res.headersSent) return res.end();
      if (e.status === 404 && !req.url.startsWith('/api/')) {
        securityHeaders(res);
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        return res.end('404');
      }
      return json(res, e.status, { error: e.message });
    }
    console.error('unhandled:', e);
    if (!res.headersSent) json(res, 500, { error: 'خطأ داخلي' });
  }
}

export function createServer() {
  const server = config.tls ? https.createServer(config.tls, handler) : http.createServer(handler);
  server.headersTimeout = 15_000;
  server.requestTimeout = 90_000;
  server.maxHeadersCount = 50;
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  createServer().listen(config.port, config.host, () => {
    console.log(`رشفة تعمل على ${config.tls ? 'https' : 'http'}://${config.host}:${config.port}`);
    if (!config.tls && config.prod && !config.trustProxy) console.warn('تحذير: لا يوجد TLS. ضع الموقع خلف وكيل HTTPS وفعّل TRUST_PROXY=1');
    if (!config.anthropicKey) console.warn('ANTHROPIC_API_KEY غير مضبوط: سيُستخدم تلخيص استخراجي بسيط.');
  });
}
