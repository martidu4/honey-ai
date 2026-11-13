// Shared reporting helper — sends attacker IP to ALL 4 platforms
// Used by trap.js, galah-proxy.js and canary-webhook.js
//
// Platforms: AbuseIPDB, Blocklist.de, DShield/SANS, AlienVault OTX

import { isReportableIp } from './client-ip.js';

// Telegram is called with parse_mode HTML and the path/UA come from the
// attacker, so they have to be escaped or a crafted User-Agent can inject
// markup (or links) into our own alerts — and break delivery with a 400.
export function esc(str) {
  return String(str == null ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

// Public report text is fixed per category set. Never put the path, the
// User-Agent or the request body here: they are attacker-controlled and would
// end up published under our account (links, slurs, other people's data).
const REPORT_TEXT = {
  '18,21': 'Web honeypot: credentials submitted to a decoy login form.',
  '15,19,21': 'Web honeypot: canarytoken triggered with decoy credentials.',
  '19,21': 'Web honeypot: automated probe for exposed files or admin paths.',
};
const DEFAULT_REPORT_TEXT = REPORT_TEXT['19,21'];

// One report per IP per window. AbuseIPDB rejects repeats within 15 min anyway,
// and a burst of hits must not turn into a burst of outbound requests.
const _reportCooldown = new Map(); // ip → last report timestamp
const REPORT_COOLDOWN_MS = 15 * 60 * 1000;

// Per-IP Telegram rate limit, counting the hits it suppresses.
const _telegramCooldown = new Map(); // ip → { lastSent, hitCount }
const TELEGRAM_COOLDOWN_MS = 5 * 60 * 1000; // 5 min per IP

// Cooldown key: IPv6 collapses to its /64, since one host usually owns the whole
// prefix and rotating addresses inside it must not bypass the limits.
function cooldownKey(ip) {
  if (!ip.includes(':')) return ip;
  const [head, tail = ''] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = ip.includes('::') ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill('0'), ...t] : h;
  return groups.slice(0, 4).map(g => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

// Evict the oldest entry so the maps cannot grow without bound
// (Vercel serverless = short lived, but just in case).
function trim(map) {
  if (map.size > 5000) map.delete(map.keys().next().value);
}

/**
 * Report an IP to all threat intelligence platforms
 * @param {string} ip - Attacker IP address (from clientIp(), never the body)
 * @param {string} categories - AbuseIPDB categories, picks the fixed text
 */
export async function reportToAllPlatforms(ip, categories = '19,21') {
  // Last line of defence: never report anything that is not a routable public
  // address, whatever the caller passed in.
  if (!isReportableIp(ip)) return;

  const now = Date.now();
  const key = cooldownKey(ip);
  const last = _reportCooldown.get(key);
  if (last && now - last < REPORT_COOLDOWN_MS) return;
  _reportCooldown.set(key, now);
  trim(_reportCooldown);

  const comment = REPORT_TEXT[categories] || DEFAULT_REPORT_TEXT;

  const promises = [];

  // ── 1. AbuseIPDB ──
  const ABUSEIPDB_KEY = process.env.ABUSEIPDB_KEY;
  if (ABUSEIPDB_KEY) {
    promises.push(
      fetch('https://api.abuseipdb.com/api/v2/report', {
        method: 'POST',
        headers: {
          'Key': ABUSEIPDB_KEY,
          'Accept': 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: new URLSearchParams({ ip, categories, comment }).toString(),
      }).catch(() => {})
    );
  }

  // ── 2. Blocklist.de ──
  const BLOCKLIST_EMAIL = process.env.BLOCKLIST_DE_EMAIL;
  if (BLOCKLIST_EMAIL) {
    promises.push(
      fetch('https://www.blocklist.de/en/httpreports.html', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          server: BLOCKLIST_EMAIL,
          ip_address: ip,
          attack_type: 'web',
          logs: `${comment} Source: ${ip}`,
        }).toString(),
      }).catch(() => {})
    );
  }

  // ── 3. DShield/SANS ──
  const DSHIELD_USER = process.env.DSHIELD_USER_ID;
  const DSHIELD_KEY  = process.env.DSHIELD_API_KEY;
  if (DSHIELD_USER && DSHIELD_KEY) {
    const ts = new Date().toISOString().replace('T', ' ').replace('Z', '');
    const logLine = `${ts}\t${DSHIELD_USER}\t1\t${ip}\t80\t0.0.0.0\t443\tTCP\t${comment.substring(0, 60)}`;
    const authStr = Buffer.from(`${DSHIELD_USER}:${DSHIELD_KEY}`).toString('base64');
    promises.push(
      fetch('https://www.dshield.org/submitapi/', {
        method: 'POST',
        headers: {
          'Content-Type': 'text/plain',
          'Authorization': `Basic ${authStr}`,
        },
        body: logLine,
      }).catch(() => {})
    );
  }

  // ── 4. AlienVault OTX ──
  const OTX_KEY   = process.env.OTX_API_KEY;
  const OTX_PULSE = process.env.OTX_PULSE_ID;
  if (OTX_KEY && OTX_PULSE) {
    const indicator = {
      indicator: ip,
      type: ip.includes(':') ? 'IPv6' : 'IPv4',
      title: 'Web honeypot trap',
      description: comment,
    };
    promises.push(
      fetch(`https://otx.alienvault.com/api/v1/pulses/${OTX_PULSE}`, {
        method: 'PATCH',
        headers: {
          'X-OTX-API-KEY': OTX_KEY,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ indicators: { add: [indicator] } }),
      }).catch(() => {})
    );
  }

  // Fire all in parallel, don't wait for completion
  await Promise.allSettled(promises);
}

/**
 * Log the hit and send a Telegram alert (rate-limited per IP).
 * opts.extra is inserted as HTML: callers must esc() anything attacker-controlled in it.
 */
export async function alertTelegram(ip, path, ua, opts = {}) {
  path = String(path == null ? '' : path);
  console.log('[trap]', JSON.stringify({ ip, path: path.substring(0, 200) }));

  const TELEGRAM_TOKEN = process.env.TELEGRAM_TOKEN;
  const TELEGRAM_CHAT  = process.env.TELEGRAM_CHAT_ID;
  if (!TELEGRAM_TOKEN || !TELEGRAM_CHAT) return;

  if (!isReportableIp(ip)) return;

  // Per-IP rate limit: 1 alert per 5 minutes, count suppressed hits
  const now = Date.now();
  const tgKey = cooldownKey(ip);
  const entry = _telegramCooldown.get(tgKey);
  if (entry && (now - entry.lastSent) < TELEGRAM_COOLDOWN_MS) {
    entry.hitCount++;
    return; // suppress — already alerted recently
  }
  const hitInfo = entry?.hitCount > 0 ? `\n🔁 <b>${entry.hitCount} hits suppressed</b> since last alert` : '';
  _telegramCooldown.set(tgKey, { lastSent: now, hitCount: 0 });
  trim(_telegramCooldown);

  const emoji = opts.emoji ||
    (path.includes('env') || path.includes('config') ? '🔑' :
     path.includes('admin') || path.includes('wp')   ? '🚨' :
     path.includes('backup') || path.includes('sql') ? '💾' :
     path.includes('login_attempt')                  ? '🔐' :
     path.includes('dashboard')                      ? '🎭' :
     path.includes('api/v1')                         ? '🎣' : '🕵️');

  const title = opts.title || 'Web Honeypot Hit';
  const extra = opts.extra || '';
  const msg =
    `${emoji} <b>${esc(title)}</b>\n` +
    `📍 Path: <code>${esc(path)}</code>\n` +
    `🌍 IP: <code>${esc(ip)}</code>\n` +
    `🖥️ UA: <code>${esc(String(ua).substring(0, 80))}</code>` +
    (extra ? `\n${extra}` : '') +
    hitInfo;

  await fetch(`https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: TELEGRAM_CHAT, text: msg, parse_mode: 'HTML' }),
  }).catch(() => {});
}
