// Vercel Serverless Function — Web Honeypot Trap
// Called by the decoy pages (/admin, /admin/dashboard) from the visitor's browser.
// Reports to AbuseIPDB, Blocklist.de, DShield/SANS and AlienVault OTX ONLY when
// credentials were actually submitted; any other beacon is just logged + Telegram.
// Plus: Galah Pi5 event logging
// Deployed at: /api/trap (Vercel native, works with static Astro site)

import { reportToAllPlatforms, alertTelegram, esc } from './_lib/report-all.js';
import { clientIp, isReportableIp, requestSite } from './_lib/client-ip.js';

const field = (v, max) => (typeof v === 'string' ? v.substring(0, max) : '');

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  // Only our own pages may call this. A form or fetch planted on another site
  // would make an innocent visitor's browser "attack" us under their own IP.
  if (requestSite(req) !== 'same') {
    return res.status(403).json({ error: 'Forbidden' });
  }

  try {
    // Trusted source only — see _lib/client-ip.js
    const ip = clientIp(req);

    const ua   = req.headers['user-agent'] || 'unknown';
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const path   = field(body.path, 120) || 'unknown';
    const user   = field(body.user, 80);
    const pass   = field(body.pass, 80);
    const action = field(body.action, 80);

    if (isReportableIp(ip)) {
      const hasCredentials = user.trim() !== '' && pass.trim() !== '';

      // Public report: only for a real login attempt, with fixed text
      if (hasCredentials) {
        await reportToAllPlatforms(ip, '18,21'); // Brute-Force + Web App Attack
      }

      // Telegram instant alert (all attacker data escaped)
      const extra =
        hasCredentials ? `📝 <code>user=${esc(user)} pass=${esc(pass)}</code>` :
        action         ? `📝 <code>${esc(action)}</code>` : '';
      await alertTelegram(ip, path, ua, { extra });

      // Also fire event to Galah Pi5 for blog stats (event count/paths)
      const GALAH_URL = process.env.GALAH_URL || 'http://localhost:8080';
      const trapPath = `/trap-beacon/${encodeURIComponent(path)}`;
      fetch(`${GALAH_URL}${trapPath}`, {
        method: 'GET',
        headers: { 'User-Agent': ua, 'X-Forwarded-For': ip, 'X-Real-IP': ip, ...(process.env.HONEYAI_PROXY_SECRET ? { 'X-HoneyAI-Secret': process.env.HONEYAI_PROXY_SECRET } : {}) },
        signal: AbortSignal.timeout(5000),
      }).catch(() => {});
    }

    return res.status(200).json({ ok: true });
  } catch (err) {
    return res.status(500).json({ ok: false });
  }
}
