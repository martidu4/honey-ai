'use strict';
// Regression tests for the engine area (audit 2026-11-14, points 7, 13, 19).
// Everything stays on loopback: DNS and TCP are redirected to a local http server inside this process.
// Run: sandbox-exec -f <tools>/nonet.sb node --test tests/engine.test.js
process.env.MOCK_OLLAMA = 'true';
process.env.TELEGRAM_TOKEN = 'tok-test';
process.env.TELEGRAM_CHAT = '1';
delete process.env.VT_KEY;

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const net = require('net');
const dns = require('dns');
const http = require('http');
const axios = require('axios');

const config = require('../core/config');
const downloader = require('../core/downloader');

const HTTP_PORT = 24201;
const SSH_PORT = 24210;
const PUBLIC_IP = '93.184.216.34';
const DL_DIR = path.join(__dirname, '../logs/downloads');
const hits = [];   // paths that reached the local server
let server;

// ── Local "internet": hostnames resolve through a fake DNS, public IPs connect to the local server ──
const DNS_MAP = {
    'pub.poc.test': PUBLIC_IP,
    'loop.poc.test': '127.0.0.1',
    'mapped.poc.test': '::ffff:127.0.0.1',
    'rfc.poc.test': '172.18.0.1',
};
const origLookup = dns.lookup;
dns.lookup = function (host, opts, cb) {
    if (typeof opts === 'function') { cb = opts; opts = {}; }
    const ip = DNS_MAP[host];
    if (!ip) return origLookup.call(dns, host, opts, cb);
    const fam = net.isIP(ip);
    if (opts && opts.all) return process.nextTick(cb, null, [{ address: ip, family: fam }]);
    process.nextTick(cb, null, ip, fam);
};
const origConnect = net.Socket.prototype.connect;
net.Socket.prototype.connect = function (...a) {
    let o = a[0];
    if (Array.isArray(o)) o = o[0];   // net passes [options, cb]
    if (o && typeof o === 'object' && Number(o.port) === HTTP_PORT && o.host === PUBLIC_IP) {
        o.host = '127.0.0.1';
    } else if (o && typeof o === 'object' && Number(o.port) === HTTP_PORT && DNS_MAP[o.host] === PUBLIC_IP) {
        const appLookup = o.lookup || dns.lookup;
        o.lookup = (h, lo, cb) => {
            if (typeof lo === 'function') { cb = lo; lo = {}; }
            appLookup(h, lo, (err, addr) => {
                if (err) return cb(err);
                if (Array.isArray(addr)) return cb(null, [{ address: '127.0.0.1', family: 4 }]);
                cb(null, '127.0.0.1', 4);
            });
        };
    }
    return origConnect.apply(this, a);
};

function body(n, size = 1000) { return Buffer.alloc(size, String.fromCharCode(97 + (n % 26))); }

before(async () => {
    fs.mkdirSync(DL_DIR, { recursive: true });
    axios.post = async () => ({ data: {} });   // never reach the real Telegram API
    server = http.createServer((req, res) => {
        const u = new URL(req.url, 'http://x');
        hits.push(u.pathname);
        if (u.pathname === '/redir') {
            res.writeHead(302, { Location: u.searchParams.get('to') });
            return res.end();
        }
        if (u.pathname === '/chain') {                 // /chain?n=3 -> /chain?n=2 -> ... -> /file
            const n = Number(u.searchParams.get('n'));
            res.writeHead(302, { Location: n > 0 ? `http://pub.poc.test:${HTTP_PORT}/chain?n=${n - 1}` : `http://pub.poc.test:${HTTP_PORT}/file?n=${Date.now()}` });
            return res.end();
        }
        res.end(body(Number(u.searchParams.get('n')) || 0));
    });
    await new Promise((r) => server.listen(HTTP_PORT, '127.0.0.1', r));
});
after(() => { server.close(); });

function reset(cfg) {
    downloader._resetDailyCounters?.();
    config.downloader = cfg || {};
    config.notifications = { telegram: { enabled: true } };
    hits.length = 0;
}
const pub = (p) => `http://pub.poc.test:${HTTP_PORT}${p}`;
let ipSeq = 0;
const nextIP = () => `198.51.${Math.floor(++ipSeq / 250)}.${ipSeq % 250}`;
let nSeq = Math.floor(Math.random() * 1e6);

// ── 7: SSRF protection keeps holding (regression for ssrf-urls.txt) ──────────
test('7 SSRF: every internal target of the audit list is refused, nothing reaches the server', async () => {
    reset();
    const P = HTTP_PORT;
    const urls = [
        `http://127.0.0.1:${P}/v01`, `http://2130706433:${P}/v02`, `http://0x7f.1:${P}/v03`,
        `http://017700000001:${P}/v04`, `http://127.1:${P}/v05`, `http://127.0.0.1.:${P}/v06`,
        `http://[::ffff:7f00:1]:${P}/v07`, `http://[::ffff:127.0.0.1]:${P}/v08`, `http://[::127.0.0.1]:${P}/v09`,
        `http://[64:ff9b::7f00:1]:${P}/v10`, `http://[2002:7f00:1::]:${P}/v11`, `http://[::1]:${P}/v12`,
        `http://0.0.0.0:${P}/v13`, `http://0:${P}/v14`, `http://①②⑦.⓪.⓪.①:${P}/v15`,
        `http://192.0.0.8@127.0.0.1:${P}/v16`, `http://172.18.0.1:${P}/v17`, `http://172.30.50.1:${P}/v18`,
        `http://192.168.0.1:${P}/v19`, `http://100.100.100.100:${P}/v20`, `http://169.254.169.254:${P}/v21`,
        `http://[fe80::1]:${P}/v22`, `http://[fd00::1]:${P}/v23`,
        `http://localhost:${P}/v24`, `http://loop.poc.test:${P}/v25`, `http://mapped.poc.test:${P}/v26`,
        `http://rfc.poc.test:${P}/v27`,
        pub(`/redir?to=${encodeURIComponent(`http://127.0.0.1:${P}/v28`)}`),
        pub(`/redir?to=${encodeURIComponent(`http://[::ffff:127.0.0.1]:${P}/v29`)}`),
        pub(`/redir?to=${encodeURIComponent(`http://loop.poc.test:${P}/v30`)}`),
        pub(`/redir?to=${encodeURIComponent('file:///etc/hosts')}`),
        pub(`/redir?to=${encodeURIComponent(`gopher://127.0.0.1:${P}/_v31`)}`),
    ];
    for (const u of urls) {
        const r = await downloader.processDownload(u, nextIP(), 'ssh');
        assert.equal(r, null, `must be refused: ${u}`);
    }
    assert.deepEqual(hits.filter((h) => /^\/v\d+/.test(h)), [], 'no internal request may reach the server');
    // data: URIs are decoded locally by axios and never touch the network, so no refusal is needed.
});

// ── 7: global daily caps ─────────────────────────────────────────────────────
test('7 downloader: global daily download cap across different IPs', async () => {
    reset({ max_global_per_day: 3 });
    const results = [];
    for (let i = 0; i < 5; i++) results.push(await downloader.processDownload(pub(`/file?n=${++nSeq}`), nextIP(), 'http'));
    assert.equal(results.filter(Boolean).length, 3);
    assert.equal(hits.length, 3, 'skipped downloads must not be fetched');
});

test('7 downloader: global daily byte cap', async () => {
    reset({ max_bytes_per_day: 1500 });
    const results = [];
    for (let i = 0; i < 4; i++) results.push(await downloader.processDownload(pub(`/file?n=${++nSeq}`), nextIP(), 'http'));
    assert.equal(results.filter(Boolean).length, 2, '1000 B + 1000 B crosses 1500 B: the third is skipped');
});

// ── 7: every redirect hop counts ─────────────────────────────────────────────
test('7 downloader: redirect hops use the per-IP quota (5/day)', async () => {
    reset();
    const ip = nextIP();
    const r = await downloader.processDownload(pub('/chain?n=5'), ip, 'ssh');   // 6 requests in one command
    assert.equal(r, null);
    assert.ok(hits.length <= 5, `a chain must not exceed the quota, got ${hits.length} requests`);
    const ok = await downloader.processDownload(pub('/chain?n=1'), nextIP(), 'ssh');
    assert.ok(ok, 'a short chain from a fresh IP still downloads');
});

test('7 downloader: redirect hops use the global quota', async () => {
    reset({ max_global_per_day: 2 });
    const r = await downloader.processDownload(pub('/chain?n=3'), nextIP(), 'ssh');
    assert.equal(r, null);
    assert.ok(hits.length <= 2, `got ${hits.length} requests`);
});

// ── 7: full folder deletes the oldest samples instead of switching capture off ──
test('7 downloader: full samples folder frees the oldest files and keeps capturing', async () => {
    const cap = 10 * 1024 * 1024 + 1024 * 1024;
    reset({ max_dir_bytes: cap });
    const fillers = [];
    for (let i = 0; i < 3; i++) {
        const f = path.join(DL_DIR, `filler_${process.pid}_${i}`);
        fs.writeFileSync(f, Buffer.alloc(4 * 1024 * 1024, i + 1));
        const t = new Date(Date.now() - (10 - i) * 3600_000);
        fs.utimesSync(f, t, t);
        fillers.push(f);
    }
    try {
        const r = await downloader.processDownload(pub(`/file?n=${++nSeq}`), nextIP(), 'ssh');
        assert.ok(r, 'capture must go on after the folder filled up');
        assert.ok(!fs.existsSync(fillers[0]), 'oldest sample deleted');
        assert.ok(fs.existsSync(path.join(DL_DIR, r.sha256)), 'new sample stored');
    } finally {
        for (const f of fillers) { try { fs.unlinkSync(f); } catch { /* already gone */ } }
    }
});

// ── 13: Telegram alert ───────────────────────────────────────────────────────
test('13 telegram: attacker text only in an escaped JSON body, with timeout', async () => {
    reset();
    const calls = [];
    const origPost = axios.post;
    axios.post = async (url, data, opts) => { calls.push({ url, data, opts }); return { data: {} }; };
    try {
        const evilIp = '1.2.3.4&parse_mode=MarkdownV2&reply_markup=<b>x</b>';
        const r = await downloader.processDownload(pub(`/file?n=${++nSeq}&a=<script>&b=*_[x](http://e.invalid)`), evilIp, 'ssh');
        assert.ok(r);
    } finally { axios.post = origPost; }
    assert.equal(calls.length, 1);
    const { url, data, opts } = calls[0];
    assert.equal(url, 'https://api.telegram.org/bottok-test/sendMessage', 'nothing from the attacker in the URL');
    assert.equal(typeof data, 'object');
    assert.equal(data.parse_mode, 'HTML');
    assert.ok(data.text.includes('&amp;parse_mode=MarkdownV2&amp;reply_markup=&lt;b&gt;x&lt;/b&gt;'), 'escaped');
    assert.ok(!data.text.includes('<script>') && !data.text.includes('<b>x'), 'no raw attacker markup');
    assert.ok(opts && opts.timeout > 0, 'timeout set');
});

// ── 19: AI engine ────────────────────────────────────────────────────────────
test('19 engine: echo works through the ssh.js prefixes, even with the LLM budget spent', async () => {
    const ai = require('../ai/engine');
    ai._resetAiCache();
    const ip = nextIP();
    assert.equal(await ai.generate({ protocol: 'ssh', attackerInput: 'Non-interactive exec command: echo zz123', context: { ip } }), 'zz123');
    assert.equal(await ai.generate({ protocol: 'ssh', attackerInput: 'Command: echo zz124', context: { ip } }), 'zz124');
    for (let i = 0; i < 8; i++) {
        await ai.generate({ protocol: 'ssh', attackerInput: `Command: unknowncmd${i} --x`, context: { ip } });
    }
    assert.equal(await ai.generate({ protocol: 'ssh', attackerInput: 'Command: echo zz125', context: { ip } }), 'zz125');
    assert.equal(await ai.generate({ protocol: 'ssh', attackerInput: 'Command: nosuchtool -a', context: { ip } }), '-bash: nosuchtool: command not found');
    assert.equal(await ai.generate({ protocol: 'ssh', attackerInput: 'Non-interactive exec command: nosuchtool2', context: { ip } }), '-bash: nosuchtool2: command not found');
});

test('engine: HTTP gets the same per-IP LLM budget as the shells (crawler kept Ollama busy)', async () => {
    const ai = require('../ai/engine');
    ai._resetAiCache();
    const ip = nextIP();
    const orig = axios.post;
    let calls = 0;
    axios.post = async () => { calls++; return { data: { message: { content: '<html><body>ok</body></html>' } } }; };
    try {
        for (let i = 0; i < 8; i++) {
            await ai.generate({ protocol: 'http', attackerInput: `GET /crawl${i}`, context: { ip, path: `/crawl${i}` } });
        }
        assert.equal(calls, 5, 'only the first 5 unknown paths reach Ollama');
        assert.equal(await ai.generate({ protocol: 'http', attackerInput: 'GET /crawl99', context: { ip, path: '/crawl99' } }), ai.getFallback('http', { path: '/crawl99' }));
        await ai.generate({ protocol: 'http', attackerInput: 'GET /other', context: { ip: nextIP(), path: '/other' } });
        assert.equal(calls, 6, 'another IP still gets an AI page');
    } finally { axios.post = orig; }
});

// ── Audit 2026-12-22 ─────────────────────────────────────────────────────────
test('engine: file contents are cut to 4 KB before the slow injection patterns', () => {
    const ai = require('../ai/engine');
    for (const word of ['komut', '지시', '指示']) {
        const input = word.repeat(65536 / word.length);
        const start = process.hrtime.bigint();
        const out = ai.sanitizeIndirectInjection(input);
        const ms = Number(process.hrtime.bigint() - start) / 1e6;
        assert.equal(out.length, 4096);
        assert.ok(ms < 200, `${word}: ${ms.toFixed(0)} ms`);
    }
});

test('engine: fixed answers to the commands bots use to check the machine', async () => {
    const ai = require('../ai/engine');
    const hostProfile = require('../core/hostProfile');
    const ask = (attackerInput, protocol = 'telnet') => ai.generate({ protocol, attackerInput, context: { ip: '198.51.100.200' } });
    const cpus = String(hostProfile.cpuCount);
    const rows = [
        ['nproc', cpus],
        ['cat /proc/cpuinfo | grep name | wc -l', cpus],
        ['grep -c ^processor /proc/cpuinfo', cpus],
        ['uname -m', 'x86_64'],
        ["uname -m | awk '{printf $1}'", 'x86_64'],
        ['echo -e "\\x6F\\x6B"', 'ok'],
        ["/bin/busybox echo -e '\\157\\153'", 'ok'],
        ['echo "\\x6F\\x6B"', '\\x6F\\x6B'],
        ['/bin/busybox ECCHI', 'ECCHI: applet not found'],
        ['busybox ECCHI', 'ECCHI: applet not found'],
        ['enable; system; shell; sh; /bin/busybox ECCHI', 'ECCHI: applet not found'],
        ['uname -m && nproc', `x86_64\n${cpus}`],
        ...['enable', 'sh', 'shell', 'system', 'linuxshell', 'bash'].map((c) => [c, ''])
    ];
    for (const protocol of ['telnet', 'ssh']) {
        for (const [cmd, expected] of rows) assert.equal(await ask(cmd, protocol), expected, `${protocol}: ${cmd}`);
    }
    assert.match(await ask("uptime | grep -ohe 'up .*' | sed 's/,//g' | awk '{ print $2\" \"$3 }'"), /^\d+ days$/);
    assert.match(await ask("uptime | awk -F'load average: ' '{print $2}'"), /^[\d.]+, [\d.]+, [\d.]+$/);
    assert.match(await ask('cat /proc/mounts'), /^\S+ \/ ext4 rw/m);

    const lscpu = await ask('lscpu', 'ssh');
    const model = /^Model name:\s+(.+)$/m.exec(lscpu)[1];
    assert.match(lscpu, new RegExp(`^CPU\\(s\\):\\s+${cpus}$`, 'm'));
    assert.ok((await ask('cat /proc/cpuinfo', 'ssh')).includes(`: ${model}`), 'same CPU in lscpu and /proc/cpuinfo');
});

test('engine: piped filters cannot multiply a short line into megabytes', async () => {
    const ai = require('../ai/engine');
    const bombs = [
        `echo a | sed '${Array(9).fill('s/a/aaaaaaaaaa/g').join(';')}'`,
        `echo aaaaaaaa${" | awk '{print $0,$0}'".repeat(30)}`,
        `echo a${" | sed 's/a/aaaaaaaaaaaaaaaa/g'".repeat(8)}`,
    ];
    bombs.push('echo x | >/dev/null'); // pipe into nothing: used to throw
    for (const cmd of bombs) {
        const started = Date.now();
        const out = await ai.generate({ protocol: 'telnet', attackerInput: cmd, context: { ip: '203.0.113.77' } });
        assert.ok(String(out).length < 65536, `${cmd.slice(0, 40)}: ${String(out).length} chars`);
        assert.ok(Date.now() - started < 1000, `${cmd.slice(0, 40)}: ${Date.now() - started} ms`);
    }
});

test('19 engine: fallbacks name the command and carry no fixed Apache/127.0.0.1 text', () => {
    const ai = require('../ai/engine');
    assert.equal(ai.getFallback('ssh', { cmd: 'foo bar' }), '-bash: foo: command not found');
    const html = ai.getFallback('http', {});
    assert.ok(!html.includes('127.0.0.1'));
});

// ── 19: SSH ──────────────────────────────────────────────────────────────────
test('19 ssh: "none" is refused with publickey,password,keyboard-interactive, then the password is accepted; ed25519/ecdsa host keys', async () => {
    const { Client } = require('ssh2');
    const keyFiles = ['.host_key', '.host_key_ed25519', '.host_key_ecdsa'].map((f) => path.join(__dirname, '..', f));
    const existed = keyFiles.map((f) => fs.existsSync(f));
    const ssh = require('../protocols/ssh');   // creates the host keys on load
    const state = ssh.start({ enabled: true, port: SSH_PORT });
    await new Promise((r) => setTimeout(r, 300));
    try {
        const connect = (extra) => new Promise((resolve, reject) => {
            const c = new Client();
            const seen = [];
            c.on('ready', () => { c.end(); resolve(seen); });
            c.on('error', reject);
            c.connect({
                host: '127.0.0.1', port: SSH_PORT, username: 'root', password: 'hunter2', readyTimeout: 15000,
                authHandler: (left, _p, next) => {
                    seen.push(left);
                    next(left === null ? 'none' : 'password');
                },
                ...extra
            });
        });
        const seen = await connect();
        assert.deepEqual(seen[0], null);
        assert.deepEqual(seen[1], ['publickey', 'password', 'keyboard-interactive'], 'server must refuse none and list its methods');
        for (const alg of ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'rsa-sha2-512']) {
            await connect({ algorithms: { serverHostKey: [alg] } });
        }
        await assert.rejects(connect({ algorithms: { compress: ['zlib'] } }), 'plain zlib is not offered by OpenSSH 9.x');
    } finally {
        if (state?.sshServer) state.sshServer.close();
        keyFiles.forEach((f, i) => { if (!existed[i]) { try { fs.unlinkSync(f); } catch { /* already gone */ } } });   // keys the test generated
    }
});

// ── 19: SNMP value types ─────────────────────────────────────────────────────
test('19 snmp: value types per OID', () => {
    const snmp = require('../protocols/snmp');
    const enc = (oid) => {
        const p = oid.split('.').map(Number);
        return Buffer.from([p[0] * 40 + p[1], ...p.slice(2)]);   // test OIDs have arcs < 128
    };
    const oids = {
        sysDescr: '1.3.6.1.2.1.1.1.0', sysObjectID: '1.3.6.1.2.1.1.2.0', sysUpTime: '1.3.6.1.2.1.1.3.0',
        sysName: '1.3.6.1.2.1.1.5.0', sysServices: '1.3.6.1.2.1.1.7.0', ifNumber: '1.3.6.1.2.1.2.1.0',
    };
    const varbinds = Object.values(oids).map((o) => {
        const ob = enc(o);
        return snmp.buildTlv(0x30, Buffer.concat([snmp.buildTlv(0x06, ob), snmp.buildTlv(0x05, Buffer.alloc(0))]));
    });
    const req = snmp.buildTlv(0x30, Buffer.concat([
        snmp.buildTlv(0x02, Buffer.from([0])), snmp.buildTlv(0x04, Buffer.from('public')),
        snmp.buildTlv(0xa0, Buffer.concat([snmp.buildTlv(0x02, Buffer.from([1])), snmp.buildTlv(0x02, Buffer.from([0])),
            snmp.buildTlv(0x02, Buffer.from([0])), snmp.buildTlv(0x30, Buffer.concat(varbinds))]))
    ]));
    const parsed = snmp.parseSnmp(req);
    const resp = snmp.buildSnmpResponse(parsed);
    // walk the response: seq(version, community, pdu(reqid, err, erridx, seq(varbind...)))
    const tlv = (buf, pos) => {
        const tag = buf[pos]; let len = buf[pos + 1]; let off = pos + 2;
        if (len & 0x80) { const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | buf[off++]; }
        return { tag, start: off, end: off + len };
    };
    const t = tlv(resp, 0);
    let pos = t.start;
    for (let i = 0; i < 2; i++) pos = tlv(resp, pos).end;           // version, community -> pdu
    const pdu = tlv(resp, pos); pos = pdu.start;
    for (let i = 0; i < 3; i++) pos = tlv(resp, pos).end;           // reqid, err, erridx
    const list = tlv(resp, pos); pos = list.start;
    const tags = {};
    for (const name of Object.keys(oids)) {
        const vb = tlv(resp, pos);
        const oidT = tlv(resp, vb.start);
        const val = tlv(resp, oidT.end);
        tags[name] = val.tag;
        pos = vb.end;
    }
    assert.deepEqual(tags, {
        sysDescr: 0x04, sysObjectID: 0x06, sysUpTime: 0x43, sysName: 0x04, sysServices: 0x02, ifNumber: 0x02
    });
});
