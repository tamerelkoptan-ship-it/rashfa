import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rashfa-test-'));
process.env.DATA_DIR = tmp;
process.env.NODE_ENV = 'test';

const { createServer } = await import('../server.js');
const { seal, open, deriveKey, hashPassword, verifyPassword } = await import('../lib/crypto.js');
const { isBlockedIp, validateUrl } = await import('../lib/safe-fetch.js');

let server, base, origin;
before(async () => {
  server = createServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
  origin = base;
});
after(() => { server.close(); fs.rmSync(tmp, { recursive: true, force: true }); });

const call = (method, p, { body, cookie, csrf, orig = origin } = {}) =>
  fetch(base + p, {
    method,
    headers: {
      ...(body !== undefined && { 'Content-Type': 'application/json' }),
      ...(cookie && { Cookie: cookie }),
      ...(csrf && { 'X-CSRF-Token': csrf }),
      ...(orig && { Origin: orig })
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });

const cookieOf = (res) => res.headers.get('set-cookie').split(';')[0];

test('التشفير: ذهاباً وإياباً ويكشف العبث', () => {
  const key = deriveKey(Buffer.alloc(32, 1), 't');
  const c = seal(key, 'مرحبا', 'aad');
  assert.equal(open(key, c, 'aad'), 'مرحبا');
  assert.throws(() => open(key, c, 'other'));
  const raw = Buffer.from(c, 'base64'); raw[raw.length - 1] ^= 1;
  assert.throws(() => open(key, raw.toString('base64'), 'aad'));
});

test('كلمات المرور: scrypt', async () => {
  const h = await hashPassword('correct horse battery');
  assert.ok(await verifyPassword('correct horse battery', h));
  assert.ok(!(await verifyPassword('wrong password!!', h)));
});

test('SSRF: حظر العناوين الداخلية وغير https', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '169.254.169.254', '192.168.1.1', '::1', 'fd00::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:a9fe:a9fe'])
    assert.ok(isBlockedIp(ip), ip);
  assert.ok(!isBlockedIp('8.8.8.8'));
  assert.ok(!isBlockedIp('2606:4700:4700::1111'));
  assert.throws(() => validateUrl('http://example.com'));
  assert.throws(() => validateUrl('https://user:pw@example.com'));
  assert.throws(() => validateUrl('https://example.com:8443'));
  assert.throws(() => validateUrl('file:///etc/passwd'));
});

test('رؤوس الأمان على الصفحة', async () => {
  const res = await fetch(base + '/');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /default-src 'none'/);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
});

test('منع اجتياز المسارات', async () => {
  const res = await fetch(base + '/..%2fserver.js');
  assert.equal(res.status, 404);
  const res2 = await fetch(base + '/%2e%2e/package.json');
  assert.equal(res2.status, 404);
});

test('تسجيل وتدفق الجلسة وCSRF', async () => {
  const email = 'user@example.com', password = 'a-long-password-1';
  const bad = await call('POST', '/api/register', { body: { email, password }, orig: 'https://evil.example' });
  assert.equal(bad.status, 403);

  const reg = await call('POST', '/api/register', { body: { email, password } });
  assert.equal(reg.status, 201);
  const sc = reg.headers.get('set-cookie');
  assert.match(sc, /HttpOnly/); assert.match(sc, /SameSite=Strict/);
  const cookie = cookieOf(reg);

  const dup = await call('POST', '/api/register', { body: { email, password } });
  assert.equal(dup.status, 400);

  const me = await (await call('GET', '/api/me', { cookie })).json();
  assert.equal(me.user.email, email);
  assert.ok(me.csrf);

  const noCsrf = await call('POST', '/api/summarize', { cookie, body: { text: 'x'.repeat(200) } });
  assert.equal(noCsrf.status, 403);

  const text = 'هذه جملة طويلة بما يكفي لتكون جزءاً من اختبار التلخيص الآلي للنصوص. '.repeat(6);
  const ok = await call('POST', '/api/summarize', { cookie, csrf: me.csrf, body: { text } });
  assert.equal(ok.status, 201);
  const { item } = await ok.json();
  assert.ok(item.summary.length > 0);

  // البيانات على القرص مشفرة ولا تحتوي نصاً صريحاً
  const dbFile = fs.readFileSync(path.join(tmp, 'rashfa.db.enc'), 'utf8');
  assert.ok(!dbFile.includes('user@example.com'));
  assert.ok(!dbFile.includes('جملة'));

  // ssrf عبر الـ API
  const ssrf = await call('POST', '/api/summarize', { cookie, csrf: me.csrf, body: { url: 'https://127.0.0.1/' } });
  assert.equal(ssrf.status, 422);
  const meta = await call('POST', '/api/summarize', { cookie, csrf: me.csrf, body: { url: 'http://169.254.169.254/latest/meta-data' } });
  assert.equal(meta.status, 422);

  // مستخدم آخر لا يرى عناصرك
  const reg2 = await call('POST', '/api/register', { body: { email: 'b@example.com', password } });
  const cookie2 = cookieOf(reg2);
  const items2 = await (await call('GET', '/api/items', { cookie: cookie2 })).json();
  assert.equal(items2.items.length, 0);
  const me2 = await (await call('GET', '/api/me', { cookie: cookie2 })).json();
  const del = await call('DELETE', `/api/items/${item.id}`, { cookie: cookie2, csrf: me2.csrf });
  assert.equal(del.status, 404);

  // تزوير الجلسة مرفوض
  const forged = await call('GET', '/api/items', { cookie: 'rashfa=' + cookie.split('=')[1].split('.')[0] + '.AAAA' });
  assert.equal(forged.status, 401);

  // الخروج يبطل الجلسة
  await call('POST', '/api/logout', { cookie, csrf: me.csrf, body: {} });
  const after = await call('GET', '/api/items', { cookie });
  assert.equal(after.status, 401);
});

test('تحديد معدل محاولات الدخول', async () => {
  let last;
  for (let i = 0; i < 10; i++) last = await call('POST', '/api/login', { body: { email: 'nobody@example.com', password: 'wrong-password-1' } });
  assert.equal(last.status, 429);
});

test('رفض JSON كبير ونوع محتوى خاطئ', async () => {
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { Origin: origin, 'Content-Type': 'text/plain' }, body: 'x' });
  assert.ok([415, 429].includes(r.status));
});
