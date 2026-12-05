import { hmac, safeEqual, deriveKey } from './crypto.js';
import { config } from './config.js';

const sessionKey = deriveKey(config.masterKey, 'rashfa-session-v1');
const COOKIE = config.secureCookies ? '__Host-rashfa' : 'rashfa';

export function securityHeaders(res, { api = false } = {}) {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (config.secureCookies || config.tls) {
    res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  }
  if (api) res.setHeader('Cache-Control', 'no-store');
}

export function clientIp(req) {
  if (config.trustProxy) {
    const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
    if (xff.length) return xff[xff.length - 1];
  }
  return req.socket.remoteAddress || 'unknown';
}

/** محدد معدل بنافذة زمنية في الذاكرة */
export class RateLimiter {
  constructor() {
    this.hits = new Map();
    setInterval(() => this.sweep(), 60_000).unref();
  }
  /** يعيد true إذا تجاوز الحد */
  limited(key, max, windowMs) {
    const now = Date.now();
    const arr = (this.hits.get(key) || []).filter((t) => now - t < windowMs);
    arr.push(now);
    this.hits.set(key, arr);
    this.windowMs = Math.max(this.windowMs || 0, windowMs);
    return arr.length > max;
  }
  sweep() {
    const now = Date.now();
    for (const [k, arr] of this.hits) {
      const fresh = arr.filter((t) => now - t < (this.windowMs || 900_000));
      if (fresh.length) this.hits.set(k, fresh);
      else this.hits.delete(k);
    }
  }
}

/** جلسة موقعة HMAC بلا حالة، مع رقم إصدار للإبطال عند الخروج */
export function createSession(user) {
  const payload = Buffer.from(
    JSON.stringify({ u: user.id, v: user.sessionVersion, e: Date.now() + config.sessionDays * 86_400_000 })
  ).toString('base64url');
  return `${payload}.${hmac(sessionKey, payload)}`;
}

export function readSession(token, store) {
  if (!token || typeof token !== 'string' || token.length > 512) return null;
  const [payload, sig] = token.split('.');
  if (!payload || !sig || !safeEqual(sig, hmac(sessionKey, payload))) return null;
  try {
    const { u, v, e } = JSON.parse(Buffer.from(payload, 'base64url').toString());
    const user = store.data.users[u];
    if (!user || user.sessionVersion !== v || e < Date.now()) return null;
    return { user, token };
  } catch {
    return null;
  }
}

export const csrfFor = (token) => hmac(sessionKey, 'csrf:' + token);

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

export function setSessionCookie(res, token) {
  const attrs = ['HttpOnly', 'SameSite=Strict', 'Path=/', `Max-Age=${config.sessionDays * 86400}`];
  if (config.secureCookies) attrs.push('Secure');
  res.setHeader('Set-Cookie', `${COOKIE}=${token}; ${attrs.join('; ')}`);
}

export function clearSessionCookie(res) {
  const attrs = ['HttpOnly', 'SameSite=Strict', 'Path=/', 'Max-Age=0'];
  if (config.secureCookies) attrs.push('Secure');
  res.setHeader('Set-Cookie', `${COOKIE}=; ${attrs.join('; ')}`);
}

export const sessionCookieName = COOKIE;

/** التحقق من الأصل لمنع CSRF والطلبات من مواقع أخرى */
export function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return false;
  const allowed = config.publicOrigin || `${config.tls || config.secureCookies ? 'https' : 'http'}://${req.headers.host}`;
  return origin === allowed;
}
