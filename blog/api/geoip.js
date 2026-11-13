// Vercel serverless proxy for ip-api.com batch geolocation
// Solves mixed-content issue: client HTTPS page can't call http://ip-api.com
// This function runs server-side (HTTP allowed), returns over HTTPS to client

import { isIP } from 'node:net';

// Same-origin only, so the endpoint is not an open proxy to ip-api for other sites.
function isSameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  if (site) return site === 'same-origin';
  const src = req.headers.origin || req.headers.referer;
  try {
    const host = new URL(src).hostname;
    return host === 'honey-ai.dev' || host.endsWith('.honey-ai.dev');
  } catch {
    return false;
  }
}

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();
  if (!isSameOrigin(req)) return res.status(403).json({ error: 'Forbidden' });

  try {
    const ips = req.body;
    if (!Array.isArray(ips) || ips.length === 0 || ips.length > 100) {
      return res.status(400).json({ error: 'Invalid input: expected 1-100 IPs' });
    }
    // Validate each entry is a real IP address
    if (!ips.every(ip => typeof ip === 'string' && isIP(ip) !== 0)) {
      return res.status(400).json({ error: 'Invalid IP format' });
    }

    // ip-api.com free tier: HTTP only, max 100 IPs per batch
    const r = await fetch('http://ip-api.com/batch?fields=query,countryCode,country', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(ips.slice(0, 100).map(ip => ({ query: ip }))),
      signal: AbortSignal.timeout(5000),
    });

    if (!r.ok) return res.status(200).json([]);
    const data = await r.json();

    res.setHeader('Cache-Control', 's-maxage=3600, stale-while-revalidate');
    return res.status(200).json(data);
  } catch {
    return res.status(200).json([]);
  }
}
