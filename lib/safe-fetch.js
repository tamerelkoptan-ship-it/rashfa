import dns from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';

/** حظر عناوين الشبكات الداخلية لمنع SSRF */
const blocked = new net.BlockList();
for (const [a, p] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
]) blocked.addSubnet(a, p, 'ipv4');
for (const [a, p] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8], ['64:ff9b::', 96], ['2001:db8::', 32]])
  blocked.addSubnet(a, p, 'ipv6');

function mappedV4(ip) {
  const dotted = ip.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i);
  if (dotted) return dotted[1];
  const hex = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (hex) {
    const a = parseInt(hex[1], 16), b = parseInt(hex[2], 16);
    return `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`;
  }
  return null;
}

export function isBlockedIp(ip) {
  if (!net.isIP(ip)) return true;
  const v4 = net.isIPv6(ip) ? mappedV4(ip) : null;
  if (v4) return blocked.check(v4, 'ipv4');
  return blocked.check(ip, net.isIPv6(ip) ? 'ipv6' : 'ipv4');
}

export class FetchError extends Error {}

async function resolveSafe(rawHost) {
  const hostname = rawHost.replace(/^\[|\]$/g, '');
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) throw new FetchError('عنوان غير مسموح');
    return { address: hostname, family: net.isIPv6(hostname) ? 6 : 4 };
  }
  const addrs = await dns.lookup(hostname, { all: true });
  if (!addrs.length) throw new FetchError('تعذر تحديد العنوان');
  for (const a of addrs) if (isBlockedIp(a.address)) throw new FetchError('عنوان غير مسموح');
  return addrs[0];
}

export function validateUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new FetchError('رابط غير صالح'); }
  if (u.protocol !== 'https:') throw new FetchError('يُسمح بروابط https فقط');
  if (u.username || u.password) throw new FetchError('رابط غير صالح');
  if (u.port && u.port !== '443') throw new FetchError('منفذ غير مسموح');
  return u;
}

/** جلب آمن: https فقط، فحص DNS قبل الاتصال وتثبيت العنوان، حد للحجم والمهلة وإعادة التوجيه */
export async function safeFetch(rawUrl, { maxBytes = 2_000_000, timeoutMs = 10_000, maxRedirects = 3, accept = 'text/html,text/plain,application/xml,text/xml' } = {}) {
  let url = validateUrl(rawUrl);
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const target = await resolveSafe(url.hostname);
    const res = await new Promise((resolve, reject) => {
      const req = https.request(
        url,
        {
          method: 'GET',
          timeout: timeoutMs,
          headers: { 'User-Agent': 'RashfaBot/1.0', Accept: accept, 'Accept-Language': 'ar,en;q=0.8' },
          lookup: (_h, _o, cb) => cb(null, target.address, target.family)
        },
        resolve
      );
      req.on('timeout', () => req.destroy(new FetchError('انتهت المهلة')));
      req.on('error', reject);
      req.end();
    });
    if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
      res.resume();
      url = validateUrl(new URL(res.headers.location, url).toString());
      continue;
    }
    if (res.statusCode !== 200) { res.resume(); throw new FetchError(`فشل الجلب (${res.statusCode})`); }
    const type = String(res.headers['content-type'] || '');
    if (!/^(text\/|application\/(xml|xhtml\+xml|json))/i.test(type)) { res.resume(); throw new FetchError('نوع المحتوى غير مدعوم'); }
    const chunks = [];
    let size = 0;
    for await (const c of res) {
      size += c.length;
      if (size > maxBytes) { res.destroy(); throw new FetchError('المحتوى أكبر من الحد المسموح'); }
      chunks.push(c);
    }
    return { text: Buffer.concat(chunks).toString('utf8'), url: url.toString() };
  }
  throw new FetchError('تحويلات كثيرة');
}
