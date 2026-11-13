// Trustworthy client IP for Vercel serverless functions.
//
// Why this exists: these endpoints can report the IP to AbuseIPDB, OTX,
// DShield and Blocklist.de. Trusting a client-supplied header would let anyone
// run
//   curl -H 'X-Forwarded-For: 8.8.8.8' https://<blog>/api/trap
// and get an innocent IP reported to four public blocklists under our account.
//
// protocols/http.js already refuses to trust x-forwarded-for for exactly this
// reason; these functions have to hold the same line.
//
// Order of trust:
//   1. x-vercel-forwarded-for — set by Vercel's edge, overwritten on every
//      request, so a client cannot forge it.
//   2. x-real-ip — likewise set by the platform.
//   3. x-forwarded-for — ONLY when the request also carries the shared secret
//      of a proxy we run (TRUSTED_PROXY_SECRET, header x-proxy-secret), and
//      then its LAST entry. Without the secret it is ignored.
//   4. the socket peer address.

import crypto from 'node:crypto';

function normalize(ip) {
  if (!ip) return '';
  return String(ip).trim().replace(/^::ffff:/i, '').replace(/^\[|\]$/g, '');
}

function fromTrustedProxy(h) {
  const expected = process.env.TRUSTED_PROXY_SECRET;
  if (!expected) return false;
  const a = Buffer.from(String(h['x-proxy-secret'] || ''));
  const b = Buffer.from(String(expected));
  // timingSafeEqual throws on length mismatch, so compare lengths first
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function clientIp(req) {
  const h = req.headers || {};

  const vercel = normalize(h['x-vercel-forwarded-for']);
  if (vercel) return vercel.split(',').pop().trim();

  const real = normalize(h['x-real-ip']);
  if (real) return real;

  const xff = String(h['x-forwarded-for'] || '');
  if (xff && fromTrustedProxy(h)) {
    const hops = xff.split(',').map(normalize).filter(Boolean);
    if (hops.length) return hops[hops.length - 1];
  }

  return normalize(req.socket && req.socket.remoteAddress) || 'unknown';
}

// Reject anything that is not a routable public address before reporting it.
export function isReportableIp(ip) {
  if (!ip || ip === 'unknown') return false;

  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if ([a, b, Number(v4[3]), Number(v4[4])].some(n => n > 255)) return false;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    return true;
  }

  if (ip.includes(':')) {
    const low = ip.toLowerCase();
    if (low === '::1' || low === '::') return false;
    if (/^f[cd]/.test(low)) return false;        // fc00::/7 unique-local
    if (low.startsWith('fe80')) return false;    // link-local
    return true;
  }

  return false;
}

// Where a browser says this request comes from:
//   'same'    — one of our own pages (Sec-Fetch-Site: same-origin, or an
//               Origin/Referer on our host)
//   'cross'   — another site. A hidden form or <img> planted elsewhere makes an
//               innocent visitor's browser hit our traps; never report those.
//   'unknown' — no browser metadata at all (curl, scanners).
export function requestSite(req) {
  const h = req.headers || {};
  const fetchSite = String(h['sec-fetch-site'] || '').toLowerCase();
  if (fetchSite === 'same-origin') return 'same';
  if (fetchSite === 'cross-site' || fetchSite === 'same-site') return 'cross';

  const source = h.origin || h.referer;
  if (!source) return 'unknown';
  const host = String(h.host || '').toLowerCase();
  try {
    return host && new URL(source).host.toLowerCase() === host ? 'same' : 'cross';
  } catch {
    return 'cross'; // "null" origin (sandboxed iframe, data: URL) or garbage
  }
}
