import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const root = path.resolve(import.meta.dirname, '..');

function loadDotEnv() {
  const file = path.join(root, '.env');
  if (!fs.existsSync(file)) return;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
    if (!m || line.trim().startsWith('#')) continue;
    if (process.env[m[1]] === undefined) process.env[m[1]] = m[2].replace(/^["']|["']$/g, '');
  }
}
loadDotEnv();

const prod = process.env.NODE_ENV === 'production';
const dataDir = path.resolve(process.env.DATA_DIR || path.join(root, '.data'));
fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });

let keyB64 = process.env.DATA_KEY;
if (!keyB64) {
  if (prod) throw new Error('DATA_KEY مطلوب في وضع الإنتاج. أنشئه بالأمر: npm run keygen');
  const devKeyFile = path.join(dataDir, 'dev.key');
  if (!fs.existsSync(devKeyFile)) {
    fs.writeFileSync(devKeyFile, crypto.randomBytes(32).toString('base64'), { mode: 0o600 });
  }
  keyB64 = fs.readFileSync(devKeyFile, 'utf8').trim();
}
const masterKey = Buffer.from(keyB64, 'base64');
if (masterKey.length !== 32) throw new Error('DATA_KEY يجب أن يكون 32 بايت بترميز base64');

const tlsCert = process.env.TLS_CERT;
const tlsKey = process.env.TLS_KEY;

export const config = {
  root,
  prod,
  port: Number(process.env.PORT || 3000),
  host: process.env.HOST || '127.0.0.1',
  dataDir,
  masterKey,
  tls: tlsCert && tlsKey ? { cert: fs.readFileSync(tlsCert), key: fs.readFileSync(tlsKey) } : null,
  // خلف وكيل عكسي (Caddy/Nginx) يضيف X-Forwarded-For
  trustProxy: process.env.TRUST_PROXY === '1',
  // اضبطه على https://your-domain عند النشر
  publicOrigin: process.env.PUBLIC_ORIGIN || '',
  secureCookies: prod || process.env.SECURE_COOKIES === '1',
  anthropicKey: process.env.ANTHROPIC_API_KEY || '',
  anthropicModel: process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5',
  dailyQuota: Number(process.env.DAILY_QUOTA || 10),
  sessionDays: 7,
  allowRegistration: process.env.ALLOW_REGISTRATION !== '0'
};
