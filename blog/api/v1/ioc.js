// IoC Feed API — /api/v1/ioc
// Public endpoint for community threat intelligence.
// honeypot-publish.sh copies the feed to public/ioc-data.json every night;
// vercel.json (includeFiles) bundles that file with this function.
import { readFileSync } from 'fs';
import { join } from 'path';

const FEED = {
  feed: 'HoneyAI Threat Intelligence',
  source: 'honey-ai.dev',
  license: 'CC-BY-SA-4.0',
};

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 's-maxage=1800, stale-while-revalidate=900');

  try {
    // "dashboard" is a LAN-only address in the source file: not for the public feed
    const { dashboard, ...data } = JSON.parse(readFileSync(join(process.cwd(), 'public', 'ioc-data.json'), 'utf8'));
    if (Array.isArray(data.indicators)) return res.status(200).json({ ...data, ...FEED });
  } catch {
    // no file or not valid JSON: answer with the empty feed below
  }

  return res.status(200).json({
    ...FEED,
    generated: null,
    indicators: [],
    note: 'No indicator data is available right now.',
  });
}
