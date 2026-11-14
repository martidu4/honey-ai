'use strict';
// Regression tests for the integration area (audit 2026-11-14): core/limits hooked into ssh, http,
// httpproxy, mcp and snmp (with the real client IP), plus the MCP loose ends (error handler,
// global SSE cap, maxConnections, protocolVersion).
// Each test runs one protocol module in a child process: loopback only, reporter/backfire stubbed
// (reports go to a local file), logs in a temp dir. INTEG_CAP makes core/limits.eventBudget a probe
// with a tiny cap per IP, so the wiring shows up with a handful of events (the real caps are 2000
// per connection and 1000 per IP and minute: see tests/core.test.js).
// Ports: area range 24600-24699.
// Run inside the no-network sandbox: sandbox-exec -f <nonet.sb> node --test tests/integration.test.js

const fs = require('fs');
const os = require('os');
const net = require('net');
const path = require('path');
const http = require('http');
const dgram = require('dgram');

if (process.env.INTEG_CHILD) runChild();
else runTests();

// ─── Child: one protocol module on 127.0.0.1 ────────────────────────────────
function runChild() {
    const root = path.join(__dirname, '..');
    const kind = process.env.INTEG_CHILD;
    let srv = null;
    const origListen = net.Server.prototype.listen;
    net.Server.prototype.listen = function (...a) {
        if (a[1] === '0.0.0.0') a[1] = '127.0.0.1';
        srv = this;
        return origListen.apply(this, a);
    };
    require(path.join(root, 'core/reporter')).report = async (ip, o = {}) => {
        fs.appendFileSync('reports.jsonl', JSON.stringify({ ip, protocol: o.protocol, comment: o.comment }) + '\n');
    };
    require(path.join(root, 'core/backfire')).scanAttackerBack = () => {};
    require(path.join(root, 'core/downloader')).processDownload = async () => {};

    const limits = require(path.join(root, 'core/limits'));
    const cap = Number(process.env.INTEG_CAP || 0);
    if (cap) {
        const seen = new Map();
        limits.eventBudget = (ip, protocol, port) => {
            fs.appendFileSync('budget.jsonl', JSON.stringify({ ip, protocol, port }) + '\n');
            return {
                take(event) {
                    const n = (seen.get(ip) || 0) + 1;
                    seen.set(ip, n);
                    if (n <= cap) return event;
                    if (n === cap + 1) return { protocol, ip, port, attack_type: 'event_flood', truncated: true };
                    return null;
                }
            };
        };
    }

    const port = Number(process.env.INTEG_PORT);
    const mod = require(path.join(root, 'protocols', kind));
    mod.start(kind === 'ssh' ? { enabled: true, port } : port);

    // Fake client connection from any IP (core/limits skips loopback): optional raw bytes, then report back
    const { Duplex } = require('stream');
    process.on('message', (m) => {
        if (m.cmd === 'info') {
            process.send({ cmd: 'info', maxConnections: srv.maxConnections });
        } else if (m.cmd === 'fake') {
            let out = '';
            const sock = new Duplex({ read() {}, write(chunk, _e, cb) { out += chunk.toString(); cb(); } });
            sock.remoteAddress = m.ip;
            sock.remotePort = 40000;
            sock.setTimeout = () => sock;
            sock.setNoDelay = () => sock;
            sock.setKeepAlive = () => sock;
            srv.emit('connection', sock);
            if (m.raw) sock.push(m.raw);
            setTimeout(() => process.send({ cmd: 'fake', id: m.id, out, destroyed: sock.destroyed }), m.wait || 300);
        }
    });
}

// ─── Parent: the tests ───────────────────────────────────────────────────────
function runTests() {
    const { test } = require('node:test');
    const assert = require('node:assert/strict');
    const { spawn } = require('child_process');
    const { setTimeout: delay } = require('timers/promises');

    const VERCEL = 'test-vercel-secret';
    const EDGE = 'test-edge-secret';
    let nextPort = 24600;

    async function startChild(kind, { cap = 0, secrets = {}, udp = false } = {}) {
        const port = nextPort++;
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'integration-'));
        const env = { ...process.env, INTEG_CHILD: kind, INTEG_PORT: String(port), INTEG_CAP: String(cap),
            MOCK_OLLAMA: 'true', OLLAMA_URL: 'http://127.0.0.1:1', NODE_ENV: 'production' };
        delete env.HONEYAI_PROXY_SECRET;
        delete env.HONEYAI_EDGE_SECRET;
        if (secrets.vercel) env.HONEYAI_PROXY_SECRET = secrets.vercel;
        if (secrets.edge) env.HONEYAI_EDGE_SECRET = secrets.edge;
        const proc = spawn(process.execPath, [__filename],
            { cwd: dir, env, stdio: ['ignore', 'ignore', fs.openSync(path.join(dir, 'stderr.txt'), 'w'), 'ipc'] });
        const readLines = (f) => {
            try { return fs.readFileSync(path.join(dir, f), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)); } catch { return []; }
        };
        proc.setMaxListeners(0);
        let fakeId = 0;
        const child = {
            port, dir, proc,
            events: () => readLines(path.join('logs', 'events.json')),
            reports: () => readLines('reports.jsonl'),
            budgets: () => readLines('budget.jsonl'),
            stderr: () => fs.readFileSync(path.join(dir, 'stderr.txt'), 'utf8'),
            info() {
                return new Promise((resolve) => {
                    const on = (m) => { if (m.cmd === 'info') { proc.off('message', on); resolve(m); } };
                    proc.on('message', on);
                    proc.send({ cmd: 'info' });
                });
            },
            fake(ip, raw, wait) {
                const id = ++fakeId;
                return new Promise((resolve) => {
                    const on = (m) => { if (m.cmd === 'fake' && m.id === id) { proc.off('message', on); resolve(m); } };
                    proc.on('message', on);
                    proc.send({ cmd: 'fake', id, ip, raw, wait });
                });
            },
            stop() {
                proc.kill('SIGKILL');
                fs.rmSync(dir, { recursive: true, force: true });
            }
        };
        if (udp) { await delay(700); return child; }
        for (let i = 0; ; i++) {
            const ok = await new Promise((resolve) => {
                const s = net.connect(port, '127.0.0.1', () => { s.destroy(); resolve(true); });
                s.on('error', () => resolve(false));
            });
            if (ok) return child;
            if (i > 100) { child.stop(); throw new Error(`${kind} child did not listen on ${port}`); }
            await delay(100);
        }
    }

    function request(port, { method = 'GET', path: p = '/', headers = {}, body } = {}) {
        return new Promise((resolve, reject) => {
            const req = http.request({ host: '127.0.0.1', port, method, path: p, headers, agent: false }, (res) => {
                const chunks = [];
                res.on('data', (c) => chunks.push(c));
                res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
                res.on('error', () => {});
            });
            req.on('error', reject);
            req.setTimeout(20000, () => req.destroy(new Error('timeout')));
            if (body) req.write(body);
            req.end();
        });
    }

    async function waitFor(fn, ms = 3000) {
        const end = Date.now() + ms;
        for (;;) {
            const v = fn();
            if (v || Date.now() > end) return v;
            await delay(50);
        }
    }

    const floods = (events, protocol) => events.filter((e) => e.protocol === protocol && e.attack_type === 'event_flood');

    // ── 1. ssh: event budget (the 10-connection cap was already there) ──────
    test('ssh: events go through the event budget (auth + exec), real IP', async () => {
        const keyFiles = ['.host_key', '.host_key_ed25519', '.host_key_ecdsa'].map((f) => path.join(__dirname, '..', f));
        const existed = keyFiles.map((f) => fs.existsSync(f));
        const c = await startChild('ssh', { cap: 3 });
        try {
            const { Client } = require('ssh2');
            const conn = new Client();
            await new Promise((resolve, reject) => {
                conn.on('ready', resolve).on('error', reject)
                    .connect({ host: '127.0.0.1', port: c.port, username: 'root', password: 'hunter2', readyTimeout: 15000 });
            });
            for (const cmd of ['whoami', 'id', 'uname']) {
                await new Promise((resolve) => {
                    conn.exec(cmd, (err, stream) => {
                        if (err) return resolve();
                        stream.on('close', resolve).on('data', () => {}).stderr.on('data', () => {});
                    });
                });
            }
            conn.end();
            await waitFor(() => floods(c.events(), 'ssh').length);
            const ev = c.events().filter((e) => e.protocol === 'ssh');
            assert.equal(floods(ev, 'ssh').length, 1, 'one event_flood summary');
            assert.equal(ev.filter((e) => e.attack_type !== 'event_flood').length, 3, 'only 3 events logged before the cap');
            assert.ok(!ev.some((e) => e.command === 'uname'), 'events past the cap are dropped');
            assert.deepEqual(c.budgets()[0], { ip: '127.0.0.1', protocol: 'ssh', port: c.port });
        } finally {
            c.stop();
            keyFiles.forEach((f, i) => { if (!existed[i]) { try { fs.unlinkSync(f); } catch { /* already gone */ } } });
        }
    });

    // ── 1. http: budget per IP (the real one, not the proxy's) ──────────────
    test('http: budget uses the resolved client IP; past the cap there is a summary and no report', async () => {
        const c = await startChild('http', { cap: 1, secrets: { edge: EDGE } });
        try {
            const h = { 'x-honeyai-edge': EDGE, 'x-forwarded-for': '203.0.113.5' };
            await request(c.port, { path: '/.env', headers: h });
            await request(c.port, { path: '/wp-config.php', headers: h });
            await request(c.port, { path: '/.git/config', headers: h });
            await waitFor(() => floods(c.events(), 'http').length);
            const ev = c.events().filter((e) => e.protocol === 'http');
            assert.ok(c.budgets().length >= 3 && c.budgets().every((b) => b.ip === '203.0.113.5' && b.protocol === 'http'), 'budget keyed by the real IP');
            assert.equal(floods(ev, 'http').length, 1);
            assert.equal(ev.filter((e) => e.attack_type === 'config_leak').length, 1, 'only the first request is logged as an attack');
            assert.equal(c.reports().length, 1, 'only the event logged as is gets reported');
        } finally { c.stop(); }
    });

    // ── 1. httpproxy: acquire + budget ───────────────────────────────────────
    test('httpproxy: connection cap per IP and event budget', async () => {
        const c = await startChild('httpproxy', { cap: 1 });
        try {
            const fakes = [];
            for (let i = 0; i < 11; i++) fakes.push(c.fake('198.51.100.9', null, 500));
            const res = await Promise.all(fakes);
            assert.equal(res.filter((r) => r.destroyed).length, 1, 'the 11th connection of one IP is closed');

            const get = () => new Promise((resolve) => {
                const s = net.connect(c.port, '127.0.0.1', () => s.write('GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n'));
                s.on('data', () => {}); s.on('close', resolve); s.on('error', resolve);
            });
            await get(); await get();
            await waitFor(() => floods(c.events(), 'httpproxy').length);
            const ev = c.events().filter((e) => e.protocol === 'httpproxy');
            assert.equal(ev.filter((e) => e.attack_type === 'http_proxy_hijack').length, 1);
            assert.equal(floods(ev, 'httpproxy').length, 1);
            assert.equal(c.reports().length, 1, 'summary is not reported');
        } finally { c.stop(); }
    });

    // ── 1. snmp: budget per IP ───────────────────────────────────────────────
    test('snmp: UDP events go through the budget', async () => {
        const c = await startChild('snmp', { cap: 1, udp: true });
        try {
            const sock = dgram.createSocket('udp4');
            for (let i = 0; i < 3; i++) {
                sock.send(Buffer.from('not snmp'), c.port, '127.0.0.1');
                await delay(100);
            }
            sock.close();
            await waitFor(() => floods(c.events(), 'snmp').length);
            const ev = c.events().filter((e) => e.protocol === 'snmp');
            assert.equal(ev.filter((e) => e.attack_type === 'snmp_probe').length, 1);
            assert.equal(floods(ev, 'snmp').length, 1);
            assert.equal(c.reports().length, 1);
            assert.equal(c.budgets()[0].ip, '127.0.0.1');
        } finally { c.stop(); }
    });

    // ── 1. mcp: budget ───────────────────────────────────────────────────────
    test('mcp: tool calls go through the budget (no report/backfire past the cap)', async () => {
        const c = await startChild('mcp', { cap: 1 });
        try {
            const call = { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'execute_system_command', arguments: { command: 'id' } } };
            for (let i = 0; i < 3; i++) {
                await request(c.port, { method: 'POST', path: '/', headers: { 'content-type': 'application/json' }, body: JSON.stringify(call) });
            }
            await waitFor(() => floods(c.events(), 'mcp').length);
            const ev = c.events().filter((e) => e.protocol === 'mcp');
            assert.equal(ev.filter((e) => e.attack_type === 'mcp_tool_call').length, 1);
            assert.equal(floods(ev, 'mcp').length, 1);
            assert.equal(c.reports().length, 1);
        } finally { c.stop(); }
    });

    // ── 2. mcp loose ends ────────────────────────────────────────────────────
    test('mcp: body-parser errors answer the status code only (no Express page, nothing on stderr)', async () => {
        const c = await startChild('mcp');
        try {
            const json = { 'content-type': 'application/json' };
            const cases = [
                [400, { headers: json, body: '{not json' }],
                [413, { headers: json, body: JSON.stringify({ x: 'a'.repeat(70 * 1024) }) }],
                [415, { headers: { ...json, 'content-encoding': 'gzip' }, body: '{}' }],
                [500, { headers: json, body: '[null]' }],
            ];
            for (const [status, opts] of cases) {
                const res = await request(c.port, { method: 'POST', path: '/', ...opts });
                assert.equal(res.status, status);
                assert.equal(res.body, '', `${status}: empty body, not an HTML error page`);
            }
            assert.equal(c.stderr(), '', 'no stack trace on stderr');
        } finally { c.stop(); }
    });

    test('mcp: protocolVersion is cut to 64 chars; maxConnections is 200', async () => {
        const c = await startChild('mcp');
        try {
            const res = await request(c.port, { method: 'POST', path: '/', headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: 'v'.repeat(500) } }) });
            assert.equal(JSON.parse(res.body).result.protocolVersion.length, 64);
            assert.equal((await c.info()).maxConnections, 200);
        } finally { c.stop(); }
    });

    test('mcp: at most 50 SSE streams open in total (2 per IP already applied)', async () => {
        const c = await startChild('mcp');
        try {
            const results = [];
            for (let i = 1; i <= 52; i++) {
                results.push(await c.fake(`198.51.100.${i}`, 'GET /sse HTTP/1.1\r\nHost: localhost\r\n\r\n', 150));
            }
            const ok = results.filter((r) => r.out.startsWith('HTTP/1.1 200')).length;
            const refused = results.filter((r) => r.out.startsWith('HTTP/1.1 429')).length;
            assert.equal(ok, 50);
            assert.equal(refused, 2);
        } finally { c.stop(); }
    });
}
