// Vercel Serverless Function — Galah LLM Honeypot Proxy
// Cualquier path no estático en honey-ai.dev llega aquí
// y se reenvía a Galah en el Pi 5 → respuesta HTML fake generada por LLM
// Reports to ALL 4 platforms via shared helper — only for non-GET tarpit hits
// that are not cross-site; everything else is just logged + Telegram.

import { reportToAllPlatforms, alertTelegram } from './_lib/report-all.js';
import { clientIp, isReportableIp, requestSite } from './_lib/client-ip.js';
//
// Flujo: Scanner → honey-ai.dev/wp-login.php
//        → vercel.json catch-all → /api/galah-proxy
//        → Pi 5 localhost:8080 (Galah LLM)
//        → HTML fake → devuelve al scanner
//        → Loggea en event_log.json del Pi 5

const GALAH_URL = process.env.GALAH_URL || 'http://localhost:8080';

// Paths del blog legítimo — no proxear a Galah (son páginas reales)
const BLOG_PREFIXES = ['/reports', '/about', '/assets', '/favicon', '/_astro', '/api/', '/blog', '/rss.xml', '/stats', '/comedy', '/subscribe', '/admin', '/login', '/wp-admin', '/phpmyadmin', '/cpanel', '/og-default', '/robots.txt', '/sitemap'];

// Crawlers internos de Vercel — NO alertar (falsos positivos)
const INTERNAL_UA = ['vercel-favicon', 'vercel-og', 'Vercel Edge', 'Vercel Monitoring'];

// Paths que activan el tarpit — scanner queda atrapado ~30s
const TARPIT_PATTERNS = ['.env', '.git', 'wp-login', 'wp-includes', 'wp-content', 'xmlrpc', 'wp-config', '.htaccess', '.htpasswd', 'server-status', 'phpinfo', 'shell', 'cmd', 'eval-stdin', 'vendor', 'telescope', 'debug', 'actuator', 'console', '.DS_Store', 'thumbs.db'];

// Helper: sleep ms
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// Cap on what is read back from the honeypot (compressed replies inflate inside
// this function, so it is also the cap on inflated size).
const MAX_BODY = 1024 * 1024;

// Host the visitor used (Vercel sets Host). Only host-ish characters are kept.
function publicHost(req) {
  const h = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
  return /^[A-Za-z0-9.\-]+(:\d+)?$/.test(h) ? h : 'honey-ai.dev';
}

// Galah's own error pages echo the Host they were reached by. Never let the
// real GALAH_URL host (host:port first, then bare host) reach the visitor.
function scrubber(host) {
  let u;
  try { u = new URL(GALAH_URL); } catch { return (t) => t; }
  const esc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const names = [u.host, u.hostname].filter((x, i, a) => x && a.indexOf(x) === i);
  const re = new RegExp(names.map(esc).join('|'), 'gi');
  return (t) => String(t).replace(re, host);
}

// Read at most MAX_BODY bytes of the response, then drop the rest.
async function readCapped(r) {
  if (!r.body) return '';
  const reader = r.body.getReader();
  const chunks = [];
  let size = 0;
  while (size < MAX_BODY) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.length;
  }
  reader.cancel().catch(() => {});
  return new TextDecoder().decode(Buffer.concat(chunks).subarray(0, MAX_BODY));
}

// Telegram alert for external, non-Vercel-crawler hits. Escaping and the
// per-IP cooldown live in the shared helper.
function alertDecoy(emoji, path, ip, ua, extra = '') {
  if (INTERNAL_UA.some(u => ua.includes(u))) return;
  alertTelegram(ip, path, ua, { emoji, title: 'HoneyAI Web Decoy', extra });
}

// Blocked abusive IPs — instant 403, no tarpit, no alerts
const BLOCKED_IPS = ['192.3.53.186', '45.88.138.44', '18.141.228.177'];

// Static Apache-looking 500 (Galah down, or no proxy secret configured)
function sendError500(res) {
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Server', 'Apache/2.4.57 (Debian)');
  return res.status(500).send(
    '<!DOCTYPE html><html><head><title>500 Internal Server Error</title></head>' +
    '<body><h1>Internal Server Error</h1>' +
    '<p>The server encountered an internal error and was unable to complete your request.</p>' +
    '<hr><address>Apache/2.4.57 (Debian) Server at honey-ai.dev Port 80</address>' +
    '</body></html>'
  );
}

export default async function handler(req, res) {
  const rawPath = req.url || '/';

  // Si es una ruta del blog real, devolver 404 limpio (no honeypot)
  const isBlogPath = BLOG_PREFIXES.some(p => rawPath.startsWith(p));
  if (isBlogPath) {
    return res.status(404).json({ error: 'Not found' });
  }

  // Fail closed: without the shared secret the honeypot cannot tell this function from direct
  // traffic and would report the Vercel egress IP. Contact nothing.
  if (!process.env.HONEYAI_PROXY_SECRET) return sendError500(res);

  // Trusted source only — see _lib/client-ip.js. This IP feeds BLOCKED_IPS and
  // the AbuseIPDB report, so a spoofable one both bypasses the blocklist and
  // gets innocent addresses reported.
  const ip = clientIp(req);

  // Return 403 instantly for blocked abusive IPs to save CPU/bandwidth
  if (BLOCKED_IPS.includes(ip)) {
    return res.status(403).send('Forbidden');
  }

  const isPrivate = !isReportableIp(ip);
  const ua = req.headers['user-agent'] || 'unknown';

  // Sanitize path: strip null bytes, double dots, and control chars
  const safePath = rawPath.replace(/\0/g, '').replace(/\.\.\//g, '').replace(/[\x00-\x1f]/g, '');

  // ── TARPIT: slow-drip response for known scanner paths ──
  const isTarpitPath = TARPIT_PATTERNS.some(p => safePath.toLowerCase().includes(p));
  if (isTarpitPath && !isPrivate) {
    // Never report a plain GET/HEAD: any web page can make a visitor's browser
    // load https://<blog>/.env (an <img>, a link prefetch) and get that innocent
    // IP blocklisted. Only report other methods, and never cross-site ones.
    const isRead = ['GET', 'HEAD', 'OPTIONS'].includes(req.method);
    if (!isRead && requestSite(req) !== 'cross') {
      reportToAllPlatforms(ip, '19,21');
    }
    alertDecoy('🐌', rawPath, ip, ua, '⏱️ <b>TARPIT ACTIVADO</b> — scanner atrapado ~30s');

    // Fake Apache-looking response, dripped byte by byte
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Server', 'Apache/2.4.57 (Debian)');
    res.setHeader('X-Powered-By', 'PHP/8.1.27');
    res.writeHead(200);

    const fakeBody = '<!DOCTYPE html><html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1><p>You don\'t have permission to access this resource.</p><hr><address>Apache/2.4.57 (Debian) Server at honey-ai.dev Port 443</address></body></html>';
    // Drip response: ~800ms per character, max 8 chars = ~6.4s total (Vercel Hobby timeout is 10s)
    const chars = fakeBody.substring(0, 8);
    for (const char of chars) {
      res.write(char);
      await sleep(800);
    }
    res.end(fakeBody.substring(8));

    // Also ping Galah for blog event stats (path counts)
    fetch(`${GALAH_URL}${safePath}`, {
      method: 'GET',
      headers: { 'User-Agent': ua, 'X-Forwarded-For': ip, 'X-Real-IP': ip, 'X-HoneyAI-Host': publicHost(req), 'Accept-Encoding': 'identity', 'X-HoneyAI-Secret': process.env.HONEYAI_PROXY_SECRET },
      redirect: 'manual',
      signal: AbortSignal.timeout(5000),
    }).catch(() => {});
    return;
  }

  // ── Normal path: forward to Galah LLM ──
  const galahTarget = `${GALAH_URL}${safePath}`;
  const host = publicHost(req);
  const scrub = scrubber(host);

  try {
    // Reenviar la petición a Galah en el Pi 5
    const galahRes = await fetch(galahTarget, {
      method: req.method,
      headers: {
        'User-Agent': ua,
        'X-Forwarded-For': ip,          // Galah loggea esta IP real del scanner
        'X-Real-IP': ip,
        'X-HoneyAI-Secret': process.env.HONEYAI_PROXY_SECRET,
        'X-HoneyAI-Host': host,         // public host for the honeypot's error pages (Caddy leaves it alone)
        'Accept-Encoding': 'identity',  // no compressed reply to inflate here
        'Accept': req.headers['accept'] || 'text/html',
      },
      // Pasar body si es POST
      ...(req.method !== 'GET' && req.method !== 'HEAD'
        ? { body: JSON.stringify(req.body) }
        : {}),
      redirect: 'manual', // return 3xx as is: the secret never travels to a redirect target
      signal: AbortSignal.timeout(15000), // 15s max (Galah necesita LLM time)
    });

    const rawBody = await readCapped(galahRes);

    // Alerta Telegram solo para IPs externas (sin spam de bots privados)
    if (!isPrivate) {
      const emoji =
        rawPath.includes('.env') || rawPath.includes('config') ? '🔑' :
        rawPath.includes('wp-') || rawPath.includes('admin')   ? '🚨' :
        rawPath.includes('.php')                               ? '⚠️' :
        rawPath.includes('backup') || rawPath.includes('.sql') ? '💾' : '🕷️';
      alertDecoy(emoji, `${req.method} ${rawPath}`, ip, ua, `📦 HoneyAI status: ${galahRes.status}`);
    }

    // Devolver la respuesta de Galah tal cual al scanner
    const contentType = scrub(galahRes.headers.get('content-type') || 'text/html; charset=utf-8');
    const body = /^(text\/|application\/(json|xml|javascript|xhtml))|\+(json|xml)/i.test(contentType) ? scrub(rawBody) : rawBody;
    for (const name of ['location', 'content-location', 'refresh']) {
      const v = galahRes.headers.get(name);
      if (v) res.setHeader(name, scrub(v));
    }
    res.setHeader('Content-Type', contentType);
    res.setHeader('Server', 'Apache/2.4.57 (Debian)'); // Camuflar Caddy/Galah
    res.setHeader('X-Powered-By', 'PHP/8.1.27');
    return res.status(galahRes.status).send(body);

  } catch (err) {
    // Si Galah no responde (Pi apagado, timeout LLM) → respuesta genérica creíble
    const isTimeout = err.name === 'TimeoutError' || err.message?.includes('timeout');
    console.error('Galah proxy error:', isTimeout ? 'timeout' : err.message);

    // Fallback: respuesta 500 de servidor Apache (creíble para scanners)
    return sendError500(res);
  }
}
