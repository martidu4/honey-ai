'use strict';
// Regression tests for the infra hardening: compose, sample data, CI wiring, host scripts.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { spawnSync } = require('child_process');
const yaml = require('js-yaml');

const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

// Compose-only tags (!override / !reset): keep the data, mark it.
const tag = name => ['mapping', 'sequence', 'scalar'].map(kind =>
    new yaml.Type(name, { kind, construct: d => ({ __tag: name, value: d }) }));
const COMPOSE = yaml.DEFAULT_SCHEMA.extend([...tag('!override'), ...tag('!reset')]);
const loadCompose = f => yaml.load(read(f), { schema: COMPOSE });

test('compose files parse', () => {
    const c = loadCompose('docker-compose.yml');
    assert.ok(c.services.honeyai && c.services.ollama);
    const x = loadCompose('docker-compose.external-llm.yml');
    assert.ok(x.services.honeyai);
});

test('compose: published ports are exactly the known set, HTTP_BIND defaults to 0.0.0.0', () => {
    const ports = loadCompose('docker-compose.yml').services.honeyai.ports;
    assert.deepStrictEqual(ports, [
        '${HTTP_BIND:-0.0.0.0}:${HTTP_PORT:-80}:8081',
        '${MCP_PORT:-8000}:8000',
        '22:2222', '2222:2222', '21:2121', '23:2323', '25:2525',
        '3306:3306', '6379:6379', '9418:9418', '5900:5900', '3389:3389',
        '1433:14330', '161:16100/udp'
    ]);
    // nothing but the HTTP entry may carry an explicit bind address (default must stay 0.0.0.0)
    assert.match(ports[0], /^\$\{HTTP_BIND:-0\.0\.0\.0\}:/);
});

test('compose: external-llm override really drops ai_backend', () => {
    const net = loadCompose('docker-compose.external-llm.yml').services.honeyai.networks;
    assert.strictEqual(net.__tag, '!override');
    assert.deepStrictEqual(Object.keys(net.value), ['public_honeypot']);
});

test('compose/Dockerfile: UID is a build arg, no preinstall hook at build', () => {
    const b = loadCompose('docker-compose.yml').services.honeyai.build;
    assert.strictEqual(b.args.HONEYAI_UID, '${HONEYAI_UID:-1000}');
    const d = read('Dockerfile');
    assert.match(d, /^ARG HONEYAI_UID=1000$/m);
    assert.doesNotMatch(d, /adduser -u 1000/);
    assert.match(d, /pnpm install --frozen-lockfile --prod --ignore-scripts/);
});

// ── Sample data ───────────────────────────────────────────────────────────────
const OK_IP = /^(192\.0\.2|198\.51\.100|203\.0\.113|198\.1[89]\.\d+|10\.0\.0)\.\d+$|^198\.1[89]\.\d+\.\d+$/;
// IPv4 in free text, ignoring version strings such as Chrome/133.0.0.0
const IP_IN_TEXT = /(?<![\w.])(?<![A-Za-z]\/)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\w.]*\d)(?!\.\d)/g;

test('sample events: no public IP, no rDNS, no backfire', () => {
    const lines = read('data/sample-events/events-sample.jsonl').trim().split('\n');
    assert.ok(lines.length > 1000);
    const bad = [];
    for (const l of lines) {
        const e = JSON.parse(l);
        assert.ok(!('reverse_dns' in e), 'reverse_dns present');
        assert.notStrictEqual(e.protocol, 'backfire');
        assert.notStrictEqual(e.protocol, 'shodan-selfscan');
        for (const k of Object.keys(e)) {
            if (k === 'oids') continue; // SNMP OIDs look like IPs
            const s = typeof e[k] === 'string' ? e[k] : JSON.stringify(e[k]);
            if (k === 'ip' && s === 'unknown') continue;
            for (const m of s.matchAll(IP_IN_TEXT)) if (!OK_IP.test(m[1])) bad.push(`${k}=${m[1]}`);
        }
    }
    assert.deepStrictEqual(bad, []);
    assert.doesNotMatch(read('data/sample-events/README.md'), /Real anonymized/);
});

// Any IPv4 anywhere in the file (paths, URLs, commands, joined by . - _) must be documentation/test or private/loopback
test('sample events: every IPv4 in any value is documentation or private', () => {
    const OK = /^(192\.0\.2|198\.51\.100|203\.0\.113|198\.1[89]\.\d+|10\.\d+\.\d+|127\.\d+\.\d+|192\.168\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+|0\.\d+\.\d+)\.\d+$/;
    const ANY = /(?<!\d)(\d{1,3})([._-])(\d{1,3})\2(\d{1,3})\2(\d{1,3})(?!\d)/g;
    const bad = [];
    for (const l of read('data/sample-events/events-sample.jsonl').trim().split('\n')) {
        const e = JSON.parse(l);
        delete e.oids; // SNMP OIDs look like IPs
        for (const m of JSON.stringify(e).matchAll(ANY)) {
            const ip = [m[1], m[3], m[4], m[5]];
            if (ip.some(o => +o > 255)) continue;
            if (/(Chrome|Chromium|Edg|OPR|CriOS|Safari|Firefox|Version)\/$/.test(l.slice(0, m.index))) continue;
            if (!OK.test(ip.join('.'))) bad.push(ip.join('.').replace(/\d+$/, 'x'));
        }
    }
    assert.deepStrictEqual(bad, []);
});

// ── test-qa.js must not touch the internet ────────────────────────────────────
test('test-qa.js: backfire scan target is not routable and connect is stubbed first', () => {
    const src = read('test-qa.js');
    const calls = [...src.matchAll(/scanAttackerBack\('([^']+)'\)/g)];
    assert.ok(calls.length >= 2);
    for (const c of calls) assert.match(c[1], /^192\.88\.99\.\d+$/, `real target ${c[1]}`);
    const stub = src.indexOf('net.Socket.prototype.connect =');
    assert.ok(stub > -1 && stub < src.indexOf('scanAttackerBack('), 'connect not stubbed before the scan');
});

// ── CI / package.json ─────────────────────────────────────────────────────────
test('package.json: pnpm test runs the node:test suites too', () => {
    assert.strictEqual(JSON.parse(read('package.json')).scripts.test, 'node test-qa.js && node --test --test-force-exit tests/*.test.js');
});

test('CI: all protocols enabled for tests, no preinstall hook', () => {
    const ci = read('.github/workflows/ci.yml');
    assert.match(ci, /pnpm install --frozen-lockfile --ignore-scripts/);
    const gen = ci.indexOf('p.enabled = true');
    assert.ok(gen > -1, 'no all-protocols config step');
    assert.ok(gen < ci.indexOf('run: pnpm test'), 'config must be generated before the tests');
    assert.doesNotMatch(ci, /cp config\.example\.yaml config\.yaml/);
});

// ── host scripts ──────────────────────────────────────────────────────────────
test('setup-iptables-portscan.sh: no blanket 53/443 accept, private ranges dropped, INPUT not flushed', () => {
    const s = read('scripts/setup-iptables-portscan.sh');
    for (const l of s.split('\n')) {
        if (/^\s*#/.test(l)) continue;
        if (/-j ACCEPT/.test(l) && /--dport (53|443)\b/.test(l)) assert.match(l, /-d "?\$/, `unrestricted accept: ${l}`);
    }
    assert.doesNotMatch(s, /-A HONEYAI-EGRESS -j DROP/);
    const drop = s.indexOf('-d "$net" -j DROP');
    assert.ok(drop > -1 && drop < s.indexOf('-A HONEYAI-EGRESS -j RETURN'));
    for (const r of ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16']) assert.ok(s.includes(r), r);
    assert.ok(s.indexOf('-d "$OLLAMA_HOST"') < drop, 'exceptions must precede the drops');
    assert.match(s, /-m limit --limit \d+\/min[^\n]*-j LOG/);
    assert.doesNotMatch(s, /iptables -F INPUT/);
});

test('tarpit script takes a lock; logrotate config present', () => {
    assert.match(read('scripts/honeyai-tarpit-redirect.sh'), /flock -n 9/);
    assert.match(read('scripts/honeyai-logrotate.conf'), /copytruncate/);
});

// Run the real script with a stub iptables that only records its arguments.
function runPortscan({ resolv, systemd, env = {}, linked = false, tsLinked = false, oldRule = false, config }) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'portscan-'));
    try {
        fs.mkdirSync(path.join(dir, 'bin'));
        const log = path.join(dir, 'ipt.log');
        const stub = path.join(dir, 'bin', 'iptables');
        // -C succeeds only for the link rule when `linked` (simulates the host's existing rule)
        fs.writeFileSync(stub, `#!/bin/sh\necho "$*" >> "${log}"\ncase "$*" in "-t mangle -C"*"-j HONEYAI-TAILNET") exit ${tsLinked ? 0 : 1};; "-t mangle -C"*"-j DROP") exit ${oldRule ? 0 : 1};; "-t mangle -C"*) exit 1;; esac
case "$1" in -C) ${linked ? 'case "$*" in *"-s 172.30.50.0/24 -m conntrack --ctstate NEW -j HONEYAI-EGRESS"*) exit 0;; esac;' : ''} exit 1;; esac\nexit 0\n`, { mode: 0o755 });
        const sc = read('scripts/setup-iptables-portscan.sh').replace(/^if \[ "\$EUID" -ne 0 \]; then$/m, 'if false; then');
        fs.mkdirSync(path.join(dir, 'scripts'));
        fs.writeFileSync(path.join(dir, 'scripts', 'setup.sh'), sc);
        if (config) fs.writeFileSync(path.join(dir, 'config.yaml'), config);
        fs.writeFileSync(path.join(dir, 'resolv.conf'), resolv);
        fs.writeFileSync(path.join(dir, 'systemd.conf'), systemd || '');
        const r = spawnSync('bash', [path.join(dir, 'scripts', 'setup.sh')], {
            encoding: 'utf8',
            env: { PATH: `${path.join(dir, 'bin')}:${process.env.PATH}`, RESOLV_CONF: path.join(dir, 'resolv.conf'),
                RESOLV_CONF_SYSTEMD: path.join(dir, 'systemd.conf'), ...env }
        });
        const calls = fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean) : [];
        return { r, calls };
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
}
const dnsRules = calls => calls.filter(c => /--dport 53 -j ACCEPT/.test(c));

test('setup-iptables-portscan.sh: empty HONEYAI_DNS defaults to non-loopback resolv.conf nameservers', () => {
    const { r, calls } = runPortscan({ resolv: 'nameserver 127.0.0.53\nnameserver 192.0.2.53\nnameserver ::1\n' });
    assert.strictEqual(r.status, 0, r.stderr);
    assert.deepStrictEqual(dnsRules(calls), [
        '-A HONEYAI-EGRESS -d 192.0.2.53 -p udp --dport 53 -j ACCEPT',
        '-A HONEYAI-EGRESS -d 192.0.2.53 -p tcp --dport 53 -j ACCEPT']);
});

test('setup-iptables-portscan.sh: loopback-only resolv.conf falls back to the systemd upstreams', () => {
    const { r, calls } = runPortscan({ resolv: 'nameserver 127.0.0.53\n', systemd: 'nameserver 198.51.100.1\n' });
    assert.strictEqual(r.status, 0, r.stderr);
    assert.strictEqual(dnsRules(calls).length, 2);
    assert.match(dnsRules(calls)[0], /-d 198\.51\.100\.1 /);
});

test('setup-iptables-portscan.sh: explicit HONEYAI_DNS wins; no resolver at all -> loud warning', () => {
    const a = runPortscan({ resolv: 'nameserver 192.0.2.53\n', env: { HONEYAI_DNS: '203.0.113.7' } });
    assert.deepStrictEqual(dnsRules(a.calls).map(c => c.split(' ')[3]), ['203.0.113.7', '203.0.113.7']);
    const b = runPortscan({ resolv: 'nameserver 127.0.0.53\n', systemd: '# none\n' });
    assert.strictEqual(b.r.status, 0);
    assert.strictEqual(dnsRules(b.calls).length, 0);
    assert.match(b.r.stderr, /WARNING: no HONEYAI_DNS .*WITHOUT DNS/s);
});

test('setup-iptables-portscan.sh: DOCKER-USER link is by source subnet + NEW, checked and inserted in the same form', () => {
    const { r, calls } = runPortscan({ resolv: 'nameserver 192.0.2.53\n' });
    assert.strictEqual(r.status, 0, r.stderr);
    const form = '-s 172.30.50.0/24 -m conntrack --ctstate NEW -j HONEYAI-EGRESS';
    assert.ok(calls.includes(`-C DOCKER-USER ${form}`), 'check');
    assert.ok(calls.includes(`-I DOCKER-USER 1 ${form}`), 'insert');
    // the host already has that link: nothing is inserted (no second jump)
    const again = runPortscan({ resolv: 'nameserver 192.0.2.53\n', linked: true });
    assert.ok(!again.calls.some(c => c.startsWith('-I DOCKER-USER')), again.calls.join('\n'));
    // the subnet is a variable
    const v = runPortscan({ resolv: 'nameserver 192.0.2.53\n', env: { HONEYAI_SUBNET: '198.18.7.0/24' } });
    assert.ok(v.calls.includes('-I DOCKER-USER 1 -s 198.18.7.0/24 -m conntrack --ctstate NEW -j HONEYAI-EGRESS'));
});

test('setup-iptables-portscan.sh: mangle HONEYAI-TAILNET chain keeps DNS/Ollama exceptions before the DROP', () => {
    const tn = calls => calls.filter(c => c.startsWith('-t mangle ') && /HONEYAI-TAILNET/.test(c));
    const link = (sub, ifc) => `-t mangle -A FORWARD -s ${sub} -o ${ifc} -m conntrack --ctstate NEW -j HONEYAI-TAILNET`;
    const resolv = 'nameserver 192.0.2.53\n';
    // 1. default: chain created, flushed, last rule DROP, one link; no config.yaml -> no Ollama rule
    const a = runPortscan({ resolv });
    assert.strictEqual(a.r.status, 0, a.r.stderr);
    assert.deepStrictEqual(tn(a.calls), [
        '-t mangle -N HONEYAI-TAILNET', '-t mangle -F HONEYAI-TAILNET',
        '-t mangle -A HONEYAI-TAILNET -d 192.0.2.53 -p udp --dport 53 -j RETURN',
        '-t mangle -A HONEYAI-TAILNET -d 192.0.2.53 -p tcp --dport 53 -j RETURN',
        '-t mangle -A HONEYAI-TAILNET -j DROP',
        '-t mangle -C FORWARD -s 172.30.50.0/24 -o tailscale0 -m conntrack --ctstate NEW -j HONEYAI-TAILNET',
        link('172.30.50.0/24', 'tailscale0')]);
    assert.ok(!a.calls.some(c => c.startsWith('-t mangle -D')));
    const b = runPortscan({ resolv, tsLinked: true });
    assert.ok(!b.calls.includes(link('172.30.50.0/24', 'tailscale0')));
    // 2. MagicDNS + normal resolver: four RETURN before DROP
    const d = runPortscan({ resolv, env: { HONEYAI_DNS: '100.100.100.100 192.0.2.53' } });
    const dc = tn(d.calls).filter(c => c.startsWith('-t mangle -A HONEYAI-TAILNET'));
    assert.strictEqual(dc.length, 5);
    assert.strictEqual(dc.filter(c => /-j RETURN$/.test(c)).length, 4);
    assert.match(dc[0], /-d 100\.100\.100\.100 -p udp --dport 53 -j RETURN/);
    assert.strictEqual(dc[4], '-t mangle -A HONEYAI-TAILNET -j DROP');
    // 3. external Ollama on the tailnet
    const o = runPortscan({ resolv, config: 'ai:\n  url: "http://100.64.0.7:11434"\n' });
    assert.strictEqual(o.r.status, 0, o.r.stderr);
    const oc = tn(o.calls).filter(c => c.startsWith('-t mangle -A HONEYAI-TAILNET'));
    assert.strictEqual(oc[oc.length - 2], '-t mangle -A HONEYAI-TAILNET -d 100.64.0.7 -p tcp --dport 11434 -j RETURN');
    assert.strictEqual(oc[oc.length - 1], '-t mangle -A HONEYAI-TAILNET -j DROP');
    // 3b. trailing slash or path in the URL must not end up in --dport
    const os2 = runPortscan({ resolv, config: 'ai:\n  url: "http://100.64.0.7:11434/"\n' });
    assert.strictEqual(os2.r.status, 0, os2.r.stderr);
    assert.ok(os2.calls.includes('-t mangle -A HONEYAI-TAILNET -d 100.64.0.7 -p tcp --dport 11434 -j RETURN'));
    // 4. old direct DROP rule is migrated away
    const m = runPortscan({ resolv, oldRule: true });
    assert.ok(m.calls.includes('-t mangle -D FORWARD -s 172.30.50.0/24 -o tailscale0 -m conntrack --ctstate NEW -j DROP'));
    assert.ok(!m.calls.some(c => c.startsWith('-t mangle -A FORWARD') && c.endsWith('-j DROP')));
    // 5. subnet and interface are variables
    const v = runPortscan({ resolv, env: { HONEYAI_SUBNET: '198.18.7.0/24', HONEYAI_TAILSCALE_IF: 'ts0' } });
    assert.ok(v.calls.includes(link('198.18.7.0/24', 'ts0')));
});
