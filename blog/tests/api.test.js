// Regression tests for api/*.js (run: node --test tests/). No real network:
// a local http server plays the honeypot and global fetch is stubbed for
// everything that is not that server.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import zlib from 'node:zlib';

const PORT = 24410;
const GALAH_HOST = `galah-home.example:${PORT}`;
const seen = [];
let server;
let proxy;

before(async () => {
  server = http.createServer((req, res) => {
    seen.push(req.headers);
    if (req.url === '/big') {
      const gz = zlib.gzipSync(Buffer.alloc(20 * 1024 * 1024, 'a'));
      res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Encoding': 'gzip' });
      return res.end(gz);
    }
    if (req.url === '/3xx') {
      res.writeHead(302, { Location: `http://${GALAH_HOST}/next` });
      return res.end('moved');
    }
    if (req.url === '/redir') {
      res.writeHead(200, { 'Content-Type': 'text/html', Location: `http://${GALAH_HOST}/x` });
      return res.end('ok');
    }
    res.writeHead(404, { 'Content-Type': 'text/html' });
    res.end(`<h1>Not Found</h1><address>Server at ${GALAH_HOST} / galah-home.example</address>`);
  });
  await new Promise((r) => server.listen(PORT, '127.0.0.1', r));
  // the app sees its target as galah-home.example:PORT; fetch is rewritten to the local server
  process.env.HONEYAI_PROXY_SECRET = 'test-proxy-secret';
  process.env.GALAH_URL = `http://galah-home.example:${PORT}`;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (url, opts) => {
    const u = new URL(String(url));
    if (u.hostname === 'galah-home.example') return realFetch(`http://127.0.0.1:${PORT}${u.pathname}${u.search}`, opts);
    throw new Error('network blocked in tests: ' + u.hostname);
  };
  proxy = (await import('../api/galah-proxy.js')).default;
});
after(() => server.close());

function mockRes() {
  const r = { code: 200, headers: {}, body: '' };
  r.setHeader = (k, v) => { r.headers[k.toLowerCase()] = v; };
  r.status = (c) => { r.code = c; return r; };
  r.send = (b) => { r.body = String(b); return r; };
  r.json = (o) => { r.obj = o; return r; };
  return r;
}
const req = (url, headers = {}) => ({ url, method: 'GET', headers: { 'user-agent': 'x', host: 'honey-ai.dev', 'x-vercel-forwarded-for': '10.0.0.1', ...headers }, socket: {} });

test('galah host reflected by the honeypot is replaced by the public host', async () => {
  const res = mockRes();
  await proxy(req('/nothing-here'), res);
  assert.equal(res.code, 404);
  assert.ok(!/galah-home/.test(res.body), res.body);
  assert.match(res.body, /honey-ai\.dev/);
});

test('Location and other forwarded headers are scrubbed too', async () => {
  const res = mockRes();
  await proxy(req('/redir'), res);
  assert.ok(!/galah-home/.test(JSON.stringify(res.headers)), JSON.stringify(res.headers));
  assert.match(res.headers.location, /honey-ai\.dev/);
});

test('X-HoneyAI-Host with the public host is sent, no compression requested', async () => {
  seen.length = 0;
  await proxy(req('/nothing-here', { host: 'blog.example.org' }), mockRes());
  assert.equal(seen[0]['x-honeyai-host'], 'blog.example.org');
  assert.equal(seen[0]['x-forwarded-host'], undefined);
  assert.equal(seen[0]['x-honeyai-secret'], 'test-proxy-secret');
  assert.equal(seen[0]['accept-encoding'], 'identity');
});

test('huge inflated response is cut at 1 MB', async () => {
  const res = mockRes();
  await proxy(req('/big'), res);
  assert.ok(res.body.length <= 1024 * 1024, `body ${res.body.length}`);
  assert.ok(res.body.length > 0);
});

test('canary webhook reports only aws_keys', async () => {
  process.env.CANARY_WEBHOOK_SECRET = 's3cret';
  process.env.ABUSEIPDB_KEY = 'fake';
  const calls = [];
  const prev = globalThis.fetch;
  globalThis.fetch = async (url) => { calls.push(String(url)); return new Response('{}'); };
  const canary = (await import('../api/canary-webhook.js')).default;
  const run = async (body) => {
    const res = mockRes();
    await canary({ method: 'POST', url: '/api/canary-webhook?token=s3cret', headers: {}, body }, res);
    return res;
  };
  try {
    const r1 = await run({ src_ip: '8.8.4.4', token_type: 'web' });
    assert.equal(calls.filter((u) => u.includes('abuseipdb')).length, 0);
    assert.equal(r1.obj.reported, false);
    const r2 = await run({ src_ip: '8.8.8.8', token_type: 'aws_keys' });
    assert.equal(calls.filter((u) => u.includes('abuseipdb')).length, 1);
    assert.equal(r2.obj.reported, true);
  } finally {
    globalThis.fetch = prev;
  }
});

test('3xx from the honeypot is returned as is (no follow), Location scrubbed', async () => {
  seen.length = 0;
  const res = mockRes();
  await proxy(req('/3xx'), res);
  assert.equal(res.code, 302);
  assert.equal(seen.length, 1, 'redirect target not fetched');
  assert.ok(!/galah-home/.test(JSON.stringify(res.headers)), JSON.stringify(res.headers));
  assert.match(res.headers.location, /honey-ai\.dev\/next/);
});

test('without HONEYAI_PROXY_SECRET it fails closed: static 500, origin never contacted', async () => {
  const saved = process.env.HONEYAI_PROXY_SECRET;
  process.env.HONEYAI_PROXY_SECRET = '';
  seen.length = 0;
  try {
    const res = mockRes();
    await proxy(req('/nothing-here'), res);
    assert.equal(res.code, 500);
    assert.match(res.body, /Internal Server Error/);
    const res2 = mockRes();
    await proxy(req('/.env', { 'x-vercel-forwarded-for': '8.8.8.8' }), res2);
    assert.equal(res2.code, 500);
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(seen.length, 0, 'origin contacted');
  } finally { process.env.HONEYAI_PROXY_SECRET = saved; }
});
