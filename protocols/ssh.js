/**
 * HoneyAI — SSH Honeypot
 * Replaces Cowrie. Fake interactive SSH shell + optional tarpit ports.
 * Uses the `ssh2` library to handle the SSH handshake properly.
 */

const net    = require('net');
const ssh2   = require('ssh2');
const crypto = require('crypto');
const fs     = require('fs');
const path   = require('path');
const config = require('../core/config');
const { logger, logEvent, sanitizeForLog } = require('../core/logger');
const reporter = require('../core/reporter');
const ai       = require('../ai/engine');
const downloader = require('../core/downloader');
const { sleep, writeWithJitter } = require('../core/jitter');
const traps = require('../core/traps');
const limits = require('../core/limits');
const hostProfile = require('../core/hostProfile');
const { safeRegexMatch, normalizeIP } = require('../core/utils');

// ─── Medal 1: SSH Response Dataset (ThalesGroup-style JSONL) ──────────────────
let SSH_DATASET = [];
try {
    SSH_DATASET = JSON.parse(fs.readFileSync(path.join(__dirname, '../data/ssh-responses.json'), 'utf8'));
    // Pre-compile regex triggers
    for (const entry of SSH_DATASET) {
        if (entry.type === 'regex') {
            try { entry._re = new RegExp(entry.trigger, 'i'); } catch (_) {}
        }
    }
} catch (err) {
    // Dataset not found — degrade gracefully to hardcoded commands
}

// ─── Medal 2: Fake Filesystem (no SQLite, just JSON) ─────────────────────────
let FAKE_FS = {};
try {
    FAKE_FS = JSON.parse(fs.readFileSync(path.join(__dirname, '../data/fake-filesystem.json'), 'utf8'));
} catch (err) {
    // Filesystem not found — degrade gracefully
}

// ─── Medal 1: Placeholder expansion ──────────────────────────────────────────
function expandPlaceholders(template, sessionState) {
    const now = new Date();
    const up = hostProfile.uptimeSeconds();
    const days = Math.floor(up / 86400);
    const hours = Math.floor((up % 86400) / 3600);
    const mins = Math.floor((up % 3600) / 60);
    const pid = 1800 + Math.floor(Math.random() * 100);
    const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
    const boot = new Date(hostProfile.bootTime);

    return template
        .replace(/\$\{user\}/g, 'root')
        .replace(/\$\{hostname\}/g, hostProfile.hostname)
        .replace(/\$\{boot_date\}/g, `${months[boot.getMonth()]} ${String(boot.getDate()).padStart(2, ' ')} ${boot.toTimeString().substring(0, 5)}`)
        .replace(/\$\{boot_year\}/g, String(boot.getFullYear()))
        .replace(/\$\{cwd\}/g, sessionState?.cwd || '/root')
        .replace(/\$\{time\}/g, now.toTimeString().substring(0, 8))
        .replace(/\$\{time5\}/g, now.toTimeString().substring(0, 5))
        .replace(/\$\{date\}/g, `${months[now.getMonth()]} ${String(now.getDate()).padStart(2, ' ')} ${now.toTimeString().substring(0, 5)}`)
        .replace(/\$\{isodate\}/g, now.toISOString().split('T')[0])
        .replace(/\$\{date_month\}/g, months[now.getMonth()])
        .replace(/\$\{date_day\}/g, String(now.getDate()).padStart(2, ' '))
        .replace(/\$\{date_day_prev\}/g, String(Math.max(1, now.getDate() - 1)).padStart(2, ' '))
        .replace(/\$\{updays\}/g, String(days))
        .replace(/\$\{uphours\}/g, String(hours))
        .replace(/\$\{upmins\}/g, String(mins).padStart(2, '0'))
        .replace(/\$\{pid\}/g, String(pid))
        .replace(/\$\{ppid\}/g, String(pid - 1));
}

// ─── Medal 1: Dataset lookup ─────────────────────────────────────────────────
function getDatasetResponse(cmd, sessionState) {
    if (!cmd || SSH_DATASET.length === 0) return null;
    const clean = cmd.trim();
    const lower = clean.toLowerCase();

    for (const entry of SSH_DATASET) {
        if (entry.type === 'exact' && lower === entry.trigger.toLowerCase()) {
            return expandPlaceholders(entry.response, sessionState);
        }
        if (entry.type === 'prefix' && lower.startsWith(entry.trigger.toLowerCase())) {
            return expandPlaceholders(entry.response, sessionState);
        }
        if (entry.type === 'regex' && entry._re && entry._re.test(clean)) {
            return expandPlaceholders(entry.response, sessionState);
        }
    }
    return null;
}

// ─── Medal 2: Fake filesystem ls/cd response ─────────────────────────────────
function getFakeFilesystemLs(targetPath, detailed) {
    const entry = FAKE_FS[targetPath];
    if (!entry || entry.type !== 'dir' || !entry.children) return null;

    if (!detailed) {
        // Simple ls — just names
        return entry.children.join('  ');
    }

    // ls -la output
    const now = new Date();
    const months = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
    const dateStr = `${months[now.getMonth()]} ${String(now.getDate()).padStart(2, ' ')} ${now.toTimeString().substring(0, 5)}`;
    const owner = entry.owner || 'root';
    const group = entry.group || 'root';

    const lines = [];
    lines.push(`total ${entry.children.length * 4 + 8}`);
    lines.push(`${entry.perms || 'drwxr-xr-x'}  ${entry.children.length + 2} ${owner} ${group} 4096 ${dateStr} .`);

    // Parent dir
    const parentPath = targetPath === '/' ? '/' : path.dirname(targetPath);
    const parentEntry = FAKE_FS[parentPath];
    const parentPerms = parentEntry?.perms || 'drwxr-xr-x';
    const parentOwner = parentEntry?.owner || 'root';
    const parentGroup = parentEntry?.group || 'root';
    lines.push(`${parentPerms}  ${(parentEntry?.children?.length || 2) + 2} ${parentOwner} ${parentGroup} 4096 ${dateStr} ..`);

    for (const child of entry.children) {
        const childPath = targetPath === '/' ? `/${child}` : `${targetPath}/${child}`;
        const childEntry = FAKE_FS[childPath];
        if (childEntry && childEntry.type === 'dir') {
            const cp = childEntry.perms || 'drwxr-xr-x';
            const co = childEntry.owner || 'root';
            const cg = childEntry.group || 'root';
            lines.push(`${cp}  ${(childEntry.children?.length || 0) + 2} ${co} ${cg} 4096 ${dateStr} ${child}`);
        } else {
            // File — generate realistic size
            const size = child.endsWith('.sql') ? 58120
                : child.endsWith('.gz') ? 124567
                : child.endsWith('.pdf') ? 34210
                : child.endsWith('.docx') ? 18432
                : child.endsWith('.dat') ? 256000
                : child.endsWith('.log') ? 89012
                : child.endsWith('.conf') ? 1245
                : child.endsWith('.json') ? 2048
                : child.endsWith('.yml') || child.endsWith('.yaml') ? 1890
                : child.endsWith('.php') ? 4210
                : child.endsWith('.js') ? 3890
                : child.startsWith('.') ? 220 + Math.floor(Math.random() * 400)
                : 1024 + Math.floor(Math.random() * 8000);
            const isExec = child.endsWith('.sh') || child === 'node' || child === 'npm' || child === 'pip3';
            const filePerms = isExec ? '-rwxr-xr-x' : '-rw-r--r--';
            const fo = child.startsWith('wp-') || child === 'index.php' || child === '.htaccess' ? 'www-data' : (owner);
            const fg = child.startsWith('wp-') || child === 'index.php' ? 'www-data' : (group);
            lines.push(`${filePerms}  1 ${fo} ${fg} ${String(size).padStart(5)} ${dateStr} ${child}`);
        }
    }
    return lines.join('\n');
}

function isFakeFilesystemPath(targetPath) {
    return FAKE_FS[targetPath] !== undefined;
}

// ─── Canary Tokens / honeyfs Integration ──────────────────────────────────────
const HONEYFS_DIR = path.join(__dirname, '../honeyfs');
const canaryMap = new Map();
// HIGH #6: Shared read-only canary contents — loaded ONCE at startup
// Sessions get references instead of re-reading files from disk each time
const canaryContents = new Map();

function loadHoneyFS(dir, baseDir = dir) {
    if (!fs.existsSync(dir)) return;
    try {
        const entries = fs.readdirSync(dir, { withFileTypes: true });
        for (const entry of entries) {
            const fullPath = path.join(dir, entry.name);
            if (entry.isDirectory()) {
                loadHoneyFS(fullPath, baseDir);
            } else {
                const relPath = '/' + path.relative(baseDir, fullPath);
                const fileName = entry.name;
                canaryMap.set(relPath.toLowerCase(), fullPath);
                canaryMap.set(fileName.toLowerCase(), fullPath);
            }
        }
    } catch (err) {
        logger.error(`Error loading honeyfs directory: ${err.message}`, { protocol: 'ssh' });
    }
}

function getCanaryResponse(command) {
    if (!command) return null;
    
    // Match common read commands: cat, less, more, head, tail, strings
    const match = command.match(/^\s*(cat|less|more|head|tail|strings)\s+(.+)$/i);
    if (!match) return null;
    
    // Strip quotes, then take the first operand: skip flags (-n, -20, --lines=5)
    // and the count that follows -n/-c (`head -n 5 file`, `tail -c 100 file`).
    const args = match[2].trim().replace(/['"]/g, '').split(/\s+/);
    let filePath = null;
    for (let i = 0; i < args.length; i++) {
        const arg = args[i];
        if (arg.startsWith('-')) {
            if (['-n', '-c', '--lines', '--bytes'].includes(arg) && /^[+-]?\d+\w*$/.test(args[i + 1] || '')) i++;
            continue;
        }
        filePath = arg;
        break;
    }
    if (!filePath) return null;
    filePath = filePath.replace(/^~/, '/root'); // Expand home directory for root
    filePath = filePath.replace(/^\.\//, ''); // strip ./
    
    // ── PATH TRAVERSAL DEFENSE (CRIT-01) ──────────────────────────────────
    // Normalize path BEFORE lookup — handles .., url-encoded, unicode, etc.
    // The real guard is at the canaryMap lookup + resolve check below.
    // path.resolve('/', x) collapses all traversal sequences.
    filePath = path.resolve('/', filePath);
    
    const key = filePath.toLowerCase();
    const keyWithSlash = filePath.startsWith('/') ? key : '/' + key;
    
    // Lookup in canaryMap — tries exact path, then /prefixed, then basename
    let realPath = canaryMap.get(key) || canaryMap.get(keyWithSlash);
    if (!realPath) {
        const baseName = path.basename(filePath).toLowerCase();
        realPath = canaryMap.get(baseName);
    }
    
    // Double-check: the matched canary file MUST physically be inside honeyfs
    // This is the real guard — even if canaryMap is somehow poisoned, we never
    // read outside the honeyfs directory
    if (realPath) {
        const resolvedCanary = path.resolve(realPath);
        if (!resolvedCanary.startsWith(path.resolve(HONEYFS_DIR))) {
            logger.warn(`Canary path escape blocked: ${realPath}`, { protocol: 'ssh' });
            return null;
        }
    }
    
    if (realPath && fs.existsSync(realPath)) {
        try {
            return fs.readFileSync(realPath, 'utf8');
        } catch (err) {
            logger.error(`Error reading canary token file ${realPath}: ${err.message}`, { protocol: 'ssh' });
        }
    }
    return null;
}

// ssh2 only reads ed25519 private keys in OpenSSH format, so build one from a node keypair.
function generateEd25519OpenSSH() {
    const jwk = crypto.generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' });
    const seed = Buffer.from(jwk.d, 'base64url');
    const pub = Buffer.from(jwk.x, 'base64url');
    const str = (b) => { const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, Buffer.from(b)]); };
    const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
    const pubBlob = Buffer.concat([str('ssh-ed25519'), str(pub)]);
    const check = crypto.randomBytes(4);
    let priv = Buffer.concat([check, check, str('ssh-ed25519'), str(pub), str(Buffer.concat([seed, pub])), str('')]);
    const pad = (8 - (priv.length % 8)) % 8;
    priv = Buffer.concat([priv, Buffer.from(Array.from({ length: pad }, (_, i) => i + 1))]);
    const blob = Buffer.concat([Buffer.from('openssh-key-v1\0'), str('none'), str('none'), str(''), u32(1), str(pubBlob), str(priv)]);
    return `-----BEGIN OPENSSH PRIVATE KEY-----\n${blob.toString('base64').replace(/(.{70})/g, '$1\n')}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

// ── Persistent host keys (LOW-01) — same fingerprints across restarts ───────
// A real OpenSSH offers ecdsa, ed25519 and rsa host keys; RSA alone is a tell.
// Each one lives in its own file next to .host_key (the RSA one, kept for compatibility).
const HOST_KEY_PATH = path.join(__dirname, '../.host_key');
const HOST_KEY_SPECS = [
    { file: HOST_KEY_PATH, gen: () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicKeyEncoding: { type: 'spki', format: 'pem' }, privateKeyEncoding: { type: 'pkcs1', format: 'pem' } }).privateKey },
    { file: HOST_KEY_PATH + '_ecdsa', gen: () => crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1', privateKeyEncoding: { type: 'sec1', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } }).privateKey },
    { file: HOST_KEY_PATH + '_ed25519', gen: generateEd25519OpenSSH },
];
const HOST_KEYS = HOST_KEY_SPECS.map(({ file, gen }) => {
    try {
        if (fs.existsSync(file)) return fs.readFileSync(file, 'utf8');
        const key = gen();
        fs.writeFileSync(file, key, { mode: 0o600 });
        logger.info(`Generated and saved persistent SSH host key (${path.basename(file)})`, { protocol: 'ssh' });
        return key;
    } catch (err) {
        // Fallback: ephemeral key if disk write fails (e.g. read-only fs).
        // This USED to be silent, which hid a real bug for months: the container
        // runs read_only and .host_key was never mounted, so every restart handed
        // out a different SSH host key — a rotating host key is a honeypot tell
        // that Shodan/Censys pick up. Never let this path pass unnoticed again.
        logger.warn(
            `Could NOT persist the SSH host key ${path.basename(file)} (${err.message}). Falling back to an ` +
            'EPHEMERAL key: the fingerprint will change on every restart, which is a ' +
            'honeypot tell. Mount the key file into the container (see docker-compose.yml).',
            { protocol: 'ssh' }
        );
        return gen();
    }
});

function start(customCfg) {
    const cfg = customCfg || config.protocols.ssh;
    if (!cfg?.enabled) return null;

    // Load honeyfs for Canary Tokens
    loadHoneyFS(HONEYFS_DIR);
    // HIGH #6: Pre-load canary file contents into shared memory (once)
    for (const [key, filePath] of canaryMap.entries()) {
        try {
            if (fs.existsSync(filePath)) {
                canaryContents.set(key, fs.readFileSync(filePath, 'utf8'));
            }
        } catch (_) {}
    }
    logger.info(`Loaded ${canaryContents.size} canary token contents (shared)`, { protocol: 'ssh' });

    // ── Main interactive SSH honeypot ──────────────────────────────────────
    const sshServer = startInteractiveSSH(cfg);

    const tarpitServers = [];
    // ── Tarpit ports (endless banner, replaces Endlessh) ──────────────────
    if (cfg.tarpit && cfg.tarpit_ports?.length) {
        cfg.tarpit_ports.forEach(port => {
            const tarpitSrv = startTarpit(port);
            if (tarpitSrv) tarpitServers.push(tarpitSrv);
        });
    }

    return { sshServer, tarpitServers };
}

const SSH_CONNECTION_COUNTS = new Map();
const MAX_SSH_CONN_PER_MINUTE = 15;

setInterval(() => SSH_CONNECTION_COUNTS.clear(), 60_000).unref();

// Concurrent session channels per SSH connection: each one can start a download or an LLM call.
const MAX_CHANNELS_PER_CONN = 10;

// Interactive input waiting behind a slow command (LLM, bomb). Excess is dropped, not buffered.
const MAX_PENDING_INPUT_BYTES = 64 * 1024;
// ...and in chunks: 1-byte packets cost far more per byte than their size suggests.
const MAX_PENDING_INPUT_CHUNKS = 256;
// A client that does not read our output must not make us queue it without bound.
const MAX_STREAM_WRITABLE_BYTES = 256 * 1024;

// Concurrent SSH connections per IP and idle cutoff (no data from the client).
const MAX_SSH_CONC_PER_IP = 10;
const SSH_IDLE_TIMEOUT_MS = 10 * 60_000;
const SSH_HANDSHAKE_TIMEOUT_MS = 30_000;
const sshConcByIP = new Map();

// Per-session virtual FS caps, so `echo ... >> f` loops cannot grow memory without bound.
// Only attacker-written entries count; the shared canary contents seeded at login do not.
const MAX_VFS_FILE_CHARS  = 64 * 1024;
const MAX_VFS_TOTAL_CHARS = 128 * 1024;
const MAX_VFS_ENTRIES     = 200;

// SSH "gzip bomb" (random bytes on `cat *.gz`). Every byte is real upload from a Pi on a home
// connection, so bombs are rationed (same concurrency pattern as traps.js streamGzipBomb).
const SSH_BOMB_CHUNK_BYTES    = 64 * 1024;
const SSH_BOMB_CHUNKS         = 150;                 // ~9.6 MB per bomb
const MAX_CONCURRENT_SSH_BOMBS = 2;
const SSH_BOMB_IP_COOLDOWN_MS = 24 * 3600_000;       // max 1 bomb per IP every 24 h
const SSH_BOMB_BYTES_PER_HOUR = 20 * 1024 * 1024;    // global upload budget: 2 bombs/hour
const SSH_BOMB_DRAIN_TIMEOUT_MS = 30_000;            // client stopped reading → give up
let activeSSHBombs = 0;
let sshBombBytesThisHour = 0;
const sshBombLastByIP = new Map();

setInterval(() => {
    sshBombBytesThisHour = 0;
    const cutoff = Date.now() - SSH_BOMB_IP_COOLDOWN_MS;
    for (const [key, ts] of sshBombLastByIP) {
        if (ts < cutoff) sshBombLastByIP.delete(key);
    }
}, 3600_000).unref();

function getSSHRateLimitStatus(ip) {
    const slot = SSH_CONNECTION_COUNTS.get(ip) || { count: 0 };
    slot.count++;
    SSH_CONNECTION_COUNTS.set(ip, slot);

    if (slot.count === MAX_SSH_CONN_PER_MINUTE + 1) {
        return 1; // First block
    }
    if (slot.count > MAX_SSH_CONN_PER_MINUTE) {
        return 2; // Silent block
    }
    return 0; // Allowed
}

function isGzipBombTarget(cmd) {
    const match = cmd.match(/^\s*(cat|less|more|head|tail|strings)\s+(.+)$/i);
    if (!match) return false;
    const filePath = match[2].trim().replace(/['"]/g, '').split(/\s/)[0];
    const lowerPath = filePath.toLowerCase();
    return lowerPath.endsWith('.zip') || lowerPath.endsWith('.gz') ||
           lowerPath.endsWith('.tar.gz') || lowerPath.endsWith('.sql.gz');
}

function isTarpitCommand(cmd) {
    const lowerCmd = cmd.toLowerCase().trim();
    return lowerCmd.startsWith('ping') || lowerCmd.startsWith('find') ||
           lowerCmd.startsWith('grep') || lowerCmd.startsWith('nmap') ||
           lowerCmd.startsWith('masscan');
}

function startInteractiveSSH(cfg) {
    const sshd = new ssh2.Server({
        hostKeys: HOST_KEYS,
        // Kex order follows the OpenSSH 9.2 sshd the ident claims, limited to what ssh2 implements.
        // Host keys: ssh2 announces them in the order of HOST_KEY_SPECS and keeps the three RSA
        // signature names together, so the announced order is rsa-sha2-512, rsa-sha2-256, ssh-rsa,
        // ecdsa-sha2-nistp256, ssh-ed25519 (a stock Debian 12 sshd has no ssh-rsa and puts rsa-sha2-512
        // first). ssh-rsa and dh-group14-sha1 stay so old bots that only speak them still log in:
        // capture matters more than that last bit of fidelity.
        algorithms: {
            kex: ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521', 'diffie-hellman-group-exchange-sha256', 'diffie-hellman-group16-sha512', 'diffie-hellman-group18-sha512', 'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1'],
            serverHostKey: ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa', 'ecdsa-sha2-nistp256', 'ssh-ed25519'],
            cipher: ['chacha20-poly1305@openssh.com', 'aes128-ctr', 'aes192-ctr', 'aes256-ctr', 'aes128-gcm@openssh.com', 'aes256-gcm@openssh.com'],
            hmac: ['hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com', 'hmac-sha1-etm@openssh.com', 'hmac-sha2-256', 'hmac-sha2-512', 'hmac-sha1'],
            compress: ['none', 'zlib@openssh.com']
        },
        // No `banner`: in ssh2 that is a USERAUTH_BANNER printed before the password
        // prompt, which a stock OpenSSH never sends (a honeypot tell).
        ident:    cfg.ident || 'OpenSSH_9.2p1 Debian-2+deb12u3'
    }, (client) => {
        const ip = (client._sock?.remoteAddress || 'unknown').replace(/^::ffff:/, '');

        // Event budget for this connection (SSH keeps its own 10-connection cap below)
        const budget = limits.eventBudget(normalizeIP(ip), 'ssh', cfg.port || 2222);

        const limitStatus = getSSHRateLimitStatus(normalizeIP(ip));
        if (limitStatus > 0) {
            if (limitStatus === 1) {
                logger.warn(`SSH connection rate limit hit for ${ip} (further connections silenced)`, { protocol: 'ssh', ip });
            }
            if (client._sock && typeof client._sock.destroy === 'function') {
                client._sock.destroy();
            } else {
                client.destroy();
            }
            return;
        }

        // Idle cutoff: reset on every byte received from the client.
        let idleTimer = null;
        const armIdle = () => {
            clearTimeout(idleTimer);
            idleTimer = setTimeout(() => {
                if (client._sock && typeof client._sock.destroy === 'function') client._sock.destroy();
                else client.destroy();
            }, SSH_IDLE_TIMEOUT_MS);
            idleTimer.unref();
        };
        armIdle();
        if (client._sock) client._sock.on('data', armIdle);
        const stopIdle = () => clearTimeout(idleTimer);
        client.on('close', stopIdle);
        client.on('error', stopIdle);
        if (client._sock) client._sock.on('close', stopIdle);

        logger.info(`New connection`, { protocol: 'ssh', ip });

        if (global.activeConnections && global.activeConnections.ssh !== undefined) {
            global.activeConnections.ssh++;
        }
        let decremented = false;
        const decrement = () => {
            if (!decremented) {
                decremented = true;
                if (global.activeConnections && global.activeConnections.ssh !== undefined) {
                    global.activeConnections.ssh--;
                }
            }
        };
        client.on('close', decrement);
        client.on('end', decrement);
        client.on('error', decrement);

        client.on('authentication', (ctx) => {
            const username = ctx.username;
            // MED-05: Redact passwords in console logs (full value kept in events.json for intel)
            const safePass = ctx.method === 'password'
                ? (ctx.password?.substring(0, 2) || '') + '***'
                : '(key)';

            logger.info(`Auth attempt user="${sanitizeForLog(username)}" pass="${sanitizeForLog(safePass)}"`, { protocol: 'ssh', ip });

            const logAuth = (method, password) => {
                const authEvent = {
                    protocol:  'ssh',
                    ip,
                    username,
                    password_hash: password !== undefined
                        ? require('crypto').createHash('sha256').update(password || '').digest('hex').substring(0, 16)
                        : null,
                    password_length: password !== undefined ? (password?.length || 0) : null,
                    auth_method: method
                };
                const authOut = budget.take(authEvent);
                if (authOut) logEvent(authOut);
            };
            // Accept ALL credentials — we want them in!
            // MED-02: Artificial delay to throttle brute-force bots and prevent
            // event/report flooding (2-3s random delay simulates real auth latency)
            const acceptLater = () => setTimeout(() => {
                try {
                    ctx.accept();
                } catch (_) {}
            }, 2000 + Math.random() * 1000);

            // Clients that only speak keyboard-interactive: ask for the password (no echo) and
            // record the answer like a password login.
            if (ctx.method === 'keyboard-interactive') {
                ctx.prompt([{ prompt: 'Password: ', echo: false }], (responses) => {
                    logAuth('keyboard-interactive', String(responses?.[0] ?? ''));
                    acceptLater();
                });
                return;
            }

            logAuth(ctx.method, ctx.method === 'password' ? ctx.password : undefined);

            // A real sshd refuses "none" and lists the methods it takes. The client then
            // retries with a password or key, which is accepted and recorded as before.
            if (ctx.method === 'none') {
                ctx.reject(['publickey', 'password', 'keyboard-interactive']);
                return;
            }

            acceptLater();
        });

        client.on('ready', () => {
            // Handshake done: drop the 30 s pre-auth socket timeout, the idle timer takes over
            if (client._sock) client._sock.setTimeout(0);
            logger.info(`Login accepted — shell session starting`, { protocol: 'ssh', ip });

            // Pre-seed per-client session state
            const sessionState = {
                cwd: '/root',
                virtualFS: new Map(),
                budget
            };
            // HIGH #6: Reference shared canary contents (not re-read from disk)
            for (const [key, content] of canaryContents.entries()) {
                const relPath = key.startsWith('/') ? key : '/' + key;
                sessionState.virtualFS.set(relPath, content);
            }

            reporter.report(ip, {
                protocol: 'ssh',
                port: cfg.port || 2222,
                comment: `SSH brute-force login detected. Automated IDS report.`,
                categories: '22,18'
            }).catch(() => {});

            let openChannels = 0;
            let channelLimitLogged = false;

            client.on('session', (accept, reject) => {
                if (openChannels >= MAX_CHANNELS_PER_CONN) {
                    if (!channelLimitLogged) {
                        channelLimitLogged = true;
                        logger.warn(`SSH channel limit hit (${MAX_CHANNELS_PER_CONN} open) — rejecting new sessions`, { protocol: 'ssh', ip });
                    }
                    reject?.();
                    return;
                }
                openChannels++;
                let released = false;
                const release = () => {
                    if (!released) { released = true; openChannels--; }
                };

                const session = accept();
                if (!session) { release(); return; }
                session.on('close', release);

                session.on('shell', (accept) => {
                    const stream = accept();
                    if (!stream) return;
                    stream.on('close', release);
                    runFakeShell(stream, ip, cfg, sessionState).catch((err) => {
                        logger.error(`SSH shell error: ${err.message}`, { protocol: 'ssh', ip });
                    });
                });

                session.on('exec', (accept, reject, info) => {
                    const stream = accept();
                    if (!stream) return;
                    stream.on('close', release);
                    handleExecCommand(stream, info.command, ip, cfg, sessionState).catch((err) => {
                        logger.error(`SSH exec error: ${err.message}`, { protocol: 'ssh', ip });
                        try { if (!stream.writableEnded) stream.end(); } catch (_) {}
                    });
                });

                session.on('pty', (accept) => accept?.());
                session.on('env',  (accept) => accept?.());
            });
        });

        client.on('error', () => {});
        client.on('end',   () => logger.info(`Session ended`, { protocol: 'ssh', ip }));
    });

    // Own TCP server: ssh2 only emits 'connection' after the client ident and has no
    // handshake timeout, so silent sockets would pin every slot. Count per IP and time out here.
    const srv = net.createServer((socket) => {
        const concKey = normalizeIP((socket.remoteAddress || 'unknown').replace(/^::ffff:/, ''));
        const conc = sshConcByIP.get(concKey) || 0;
        if (conc >= MAX_SSH_CONC_PER_IP) {
            logger.warn(`SSH concurrent connection limit hit for ${concKey}`, { protocol: 'ssh', ip: concKey });
            socket.destroy();
            return;
        }
        sshConcByIP.set(concKey, conc + 1);
        // Released only here, once the socket is really closed
        socket.once('close', () => {
            const n = (sshConcByIP.get(concKey) || 1) - 1;
            if (n > 0) sshConcByIP.set(concKey, n); else sshConcByIP.delete(concKey);
        });
        socket.setTimeout(SSH_HANDSHAKE_TIMEOUT_MS, () => socket.destroy());
        limits.guardWrites(socket, 1024 * 1024);
        sshd.injectSocket(socket);
    });
    srv.maxConnections = 500;

    const port = cfg.port || 2222;
    srv.listen(port, '0.0.0.0', () => {
        logger.info(`SSH honeypot listening on :${port}`, { protocol: 'ssh' });
    });

    srv.on('error', (err) => logger.error(`SSH server error: ${err.message}`, { protocol: 'ssh' }));
    return srv;
}

const STATIC_SSH_COMMANDS = Object.assign(Object.create(null), {
    'whoami': 'root',
    'id': 'uid=0(root) gid=0(root) groups=0(root)',
    'uname': 'Linux',
    'uname -a': `Linux ${hostProfile.hostname} ${hostProfile.kernel} ${hostProfile.kernelVersion} x86_64 GNU/Linux`,
    'hostname': hostProfile.hostname,
    'df': 'Filesystem     1K-blocks    Used Available Use% Mounted on\n/dev/sda1       41251136 8931204  32319932  22% /',
    'df -h': 'Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        40G  8.6G   31G  22% /',
    'free': '               total        used        free      shared  buff/cache   available\nMem:         8123048     2138944     4128912      102432     1855192     5692016\nSwap:        2097148           0     2097148',
    'free -m': '               total        used        free      shared  buff/cache   available\nMem:            7932        2039        3937          97        1769        5428\nSwap:           2047           0        2047',
    'free -h': '               total        used        free      shared  buff/cache   available\nMem:           7.7Gi       2.0Gi       3.8Gi        97Mi       1.7Gi       5.3Gi\nSwap:          2.0Gi        0.B        2.0Gi',
    'w': (state) => {
        const up = hostProfile.uptimeSeconds();
        const days = Math.floor(up / 86400);
        const hours = Math.floor((up % 86400) / 3600);
        const mins = Math.floor((up % 3600) / 60);
        const now = new Date();
        const time = now.toTimeString().substring(0, 8);
        return ` ${time} up ${days} days,  ${hours}:${String(mins).padStart(2, '0')},  1 user,  load average: 0.00, 0.01, 0.05\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\nroot     pts/0    10.0.0.2         ${time.substring(0, 5)}    1.00s  0.02s  0.00s w`;
    },
    'who': (state) => {
        const now = new Date();
        const dateStr = now.toISOString().split('T')[0];
        const time = now.toTimeString().substring(0, 5);
        return `root     pts/0        ${dateStr} ${time} (10.0.0.2)`;
    },
    'uptime': (state) => {
        const up = hostProfile.uptimeSeconds();
        const days = Math.floor(up / 86400);
        const hours = Math.floor((up % 86400) / 3600);
        const mins = Math.floor((up % 3600) / 60);
        const now = new Date();
        const time = now.toTimeString().substring(0, 8);
        return ` ${time} up ${days} days,  ${hours}:${String(mins).padStart(2, '0')},  1 user,  load average: 0.00, 0.01, 0.05`;
    },
    'pwd': (state) => state.cwd,
    'cat /proc/cpuinfo': 'processor\t: 0\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 142\nmodel name\t: Intel(R) Core(TM) i5-8265U CPU @ 1.60GHz\nstepping\t: 11\ncpu MHz\t\t: 1800.000\ncache size\t: 6144 KB\nphysical id\t: 0\nsiblings\t: 4\ncore id\t\t: 0\ncpu cores\t: 4\napicid\t\t: 0\ninitial apicid\t: 0\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 22\nwp\t\t: yes\nflags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf pni pclmulqdq dtes64 monitor ds_cpl vmx est tm2 ssse3 sdbg fma cx16 xtpr pdcm pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb invpcid_single pti ssbd ibrs ibpb stibp tpr_shadow vnmi flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx rdseed adx smap clflushopt intel_pt sgx xsaveopt xsavec xgetbv1 xsaves dtherm\nbugs\t\t: spectre_v1 spectre_v2 spec_store_bypass mds swapgs taa itlb_multihit srbds mmio_stale_data retbleed gds\nbogomips\t: 3600.00\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 39 bits physical, 48 bits virtual\npower management:\n',
    'cat /proc/self/cgroup': '12:pids:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n11:devices:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n10:memory:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n9:cpu,cpuacct:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n8:cpuset:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n7:net_cls,net_prio:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n6:blkio:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n5:perf_event:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n4:hugetlb:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n3:freezer:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n2:rdma:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b\n1:name=systemd:/docker/c1e3a5f78b90a6e8f812d34e9100fa1b',
    'docker ps': 'CONTAINER ID   IMAGE          COMMAND                  CREATED         STATUS         PORTS                               NAMES\nc1e3a5f78b90   nginx:alpine   "/docker-entrypoint.…"   2 hours ago     Up 2 hours     0.0.0.0:80->80/tcp, :::80->80/tcp   web-nginx\n3a9f82d104be   redis:latest   "docker-entrypoint.s…"   2 hours ago     Up 2 hours     0.0.0.0:6379->6379/tcp              redis-cache\n9f82b71a39d8   mysql:8.0      "docker-entrypoint.s…"   24 hours ago    Up 24 hours    3306/tcp                            mysql-db',
    'docker ps -a': 'CONTAINER ID   IMAGE          COMMAND                  CREATED         STATUS         PORTS                               NAMES\nc1e3a5f78b90   nginx:alpine   "/docker-entrypoint.…"   2 hours ago     Up 2 hours     0.0.0.0:80->80/tcp, :::80->80/tcp   web-nginx\n3a9f82d104be   redis:latest   "docker-entrypoint.s…"   2 hours ago     Up 2 hours     0.0.0.0:6379->6379/tcp              redis-cache\n9f82b71a39d8   mysql:8.0      "docker-entrypoint.s…"   24 hours ago    Up 24 hours    3306/tcp                            mysql-db',
    'docker images': 'REPOSITORY   TAG       IMAGE ID       CREATED        SIZE\nnginx        alpine    51a23b9d10e8   2 days ago     23.5MB\nredis        latest    8f3b92d04ca1   5 days ago     113MB\nmysql        8.0       3a12b9d82cb4   2 weeks ago    445MB',
    'kubectl get pods': 'NAME                            READY   STATUS    RESTARTS   AGE\napi-gateway-7f8b9-x2b4a         1/1     Running   0          5d12h\nauth-service-d48e2-9k8f7        1/1     Running   0          5d12h\nuser-db-0                       1/1     Running   0          24d\nredis-session-cache-7d8a-9f82   1/1     Running   1          2d4h',
    'kubectl get pods -A': 'NAMESPACE     NAME                            READY   STATUS    RESTARTS   AGE\ndefault       api-gateway-7f8b9-x2b4a         1/1     Running   0          5d12h\ndefault       auth-service-d48e2-9k8f7        1/1     Running   0          5d12h\ndefault       user-db-0                       1/1     Running   0          24d\ndefault       redis-session-cache-7d8a-9f82   1/1     Running   1          2d4h\nkube-system   coredns-5c6b6c5476-8f72a        1/1     Running   0          25d\nkube-system   kube-proxy-8x9d2                1/1     Running   0          25d',
    'kubectl get nodes': 'NAME           STATUS   ROLES    AGE   VERSION\nk8s-master-1   Ready    control-plane   25d   v1.28.2\nk8s-node-01    Ready    worker          25d   v1.28.2\nk8s-node-02    Ready    worker          25d   v1.28.2',
    'kubectl cluster-info': 'Kubernetes control plane is running at https://192.168.1.150:6443\nCoreDNS is running at https://192.168.1.150:6443/api/v1/namespaces/kube-system/services/kube-dns:dns/proxy\n\nTo further debug and diagnose cluster problems, use \'kubectl cluster-info dump\'.',
    // HIGH-03: /proc filesystem responses to prevent honeypot detection
    'ls -la /proc/self/exe': 'lrwxrwxrwx 1 root root 0 Jun 16 10:20 /proc/self/exe -> /usr/bin/bash',
    'ls /proc/self/exe': '/proc/self/exe',
    'readlink /proc/self/exe': '/usr/bin/bash',
    'cat /proc/self/status': 'Name:\tbash\nUmask:\t0022\nState:\tS (sleeping)\nTgid:\t1842\nNgid:\t0\nPid:\t1842\nPPid:\t1841\nTracerPid:\t0\nUid:\t0\t0\t0\t0\nGid:\t0\t0\t0\t0\nFDSize:\t256\nGroups:\t0\nVmPeak:\t   12864 kB\nVmSize:\t   12864 kB\nVmRSS:\t    5120 kB\nThreads:\t1',
    'cat /proc/1/cmdline': '/sbin/init',
    'cat /proc/version': `Linux version ${hostProfile.kernel} (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) ${hostProfile.kernelVersion}`,
    'cat /proc/meminfo': 'MemTotal:        8123048 kB\nMemFree:         4128912 kB\nMemAvailable:    5692016 kB\nBuffers:          312456 kB\nCached:          1542736 kB\nSwapCached:            0 kB\nActive:          2834560 kB\nInactive:        1024512 kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB',
    'mount': '/dev/sda1 on / type ext4 (rw,relatime,errors=remount-ro)\ntmpfs on /run type tmpfs (rw,nosuid,nodev,noexec,relatime,size=812304k,mode=755,inode64)\ndevpts on /dev/pts type devpts (rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000)\nproc on /proc type proc (rw,nosuid,nodev,noexec,relatime)\nsysfs on /sys type sysfs (rw,nosuid,nodev,noexec,relatime)',
    'cat /proc/1/environ': `HOME=/root\x00TERM=linux\x00BOOT_IMAGE=/vmlinuz-${hostProfile.kernel}\x00PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00`,
    'printenv': 'HOME=/root\nUSER=root\nLOGNAME=root\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nSHELL=/bin/bash\nTERM=xterm-256color\nLANG=en_US.UTF-8',
    'env': 'HOME=/root\nUSER=root\nLOGNAME=root\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nSHELL=/bin/bash\nTERM=xterm-256color\nLANG=en_US.UTF-8',
    'ip addr show': '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n    link/ether 52:54:00:a1:b2:c3 brd ff:ff:ff:ff:ff:ff\n    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic eth0\n       valid_lft 86399sec preferred_lft 86399sec',
    'ip a': '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n       valid_lft forever preferred_lft forever\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000\n    link/ether 52:54:00:a1:b2:c3 brd ff:ff:ff:ff:ff:ff\n    inet 10.0.2.15/24 brd 10.0.2.255 scope global dynamic eth0\n       valid_lft 86399sec preferred_lft 86399sec',
    'ifconfig': 'eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet 10.0.2.15  netmask 255.255.255.0  broadcast 10.0.2.255\n        ether 52:54:00:a1:b2:c3  txqueuelen 1000  (Ethernet)\n        RX packets 1234567  bytes 987654321 (987.6 MB)\n        TX packets 654321  bytes 123456789 (123.4 MB)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        loop  txqueuelen 1000  (Local Loopback)',
    'hostname -f': `${hostProfile.hostname}.internal.company.net`,
    'hostname -I': '10.0.2.15 ',
    'cat /etc/os-release': 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nVERSION="12 (bookworm)"\nVERSION_CODENAME=bookworm\nID=debian\nHOME_URL="https://www.debian.org/"\nSUPPORT_URL="https://www.debian.org/support"\nBUG_REPORT_URL="https://bugs.debian.org/"',
    'lsb_release -a': 'Distributor ID:\tDebian\nDescription:\tDebian GNU/Linux 12 (bookworm)\nRelease:\t12\nCodename:\tbookworm',
    'ls -la /.dockerenv': 'ls: cannot access \'/.dockerenv\': No such file or directory',
    'systemctl list-units --type=service': '  UNIT                        LOAD   ACTIVE SUB     DESCRIPTION\n  cron.service                loaded active running Regular background program processing daemon\n  dbus.service                loaded active running D-Bus System Message Bus\n  docker.service              loaded active running Docker Application Container Engine\n  nginx.service               loaded active running A high performance web server\n  ssh.service                 loaded active running OpenBSD Secure Shell server\n  systemd-journald.service    loaded active running Journal Service\n  systemd-timesyncd.service   loaded active running Network Time Synchronization\n\n7 loaded units listed.',
    'dpkg -l': 'Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name                     Version          Architecture Description\n+++-========================-================-============-===========\nii  adduser                  3.134            all          add and remove users and groups\nii  apt                      2.6.1            amd64        commandline package manager\nii  base-files               12.4+deb12u5     amd64        Debian base system miscellaneous files\nii  bash                     5.2.15-2+b2      amd64        GNU Bourne Again SHell\nii  coreutils                9.1-1            amd64        GNU core utilities',
    'ps aux': (state) => {
        const now = new Date();
        const bootDate = new Date(hostProfile.bootTime);
        const bootStr = bootDate.toLocaleDateString('en-US', { month: 'short', day: '2-digit' }).replace(',', '');
        const loginTime = now.toTimeString().substring(0, 5);
        return `USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\nroot           1  0.0  0.1 166824 12364 ?        Ss   ${bootStr}   0:12 /sbin/init\nroot         312  0.0  0.0  18112  7480 ?        Ss   ${bootStr}   0:00 /lib/systemd/systemd-journald\nroot         421  0.0  0.0  30000  6492 ?        Ss   ${bootStr}   0:01 /usr/sbin/cron -f\nroot         442  0.0  0.0  15420  6128 ?        Ss   ${bootStr}   0:00 /usr/sbin/sshd -D\nwww-data     512  0.0  0.2  49288 21340 ?        S    ${bootStr}   0:15 nginx: worker process\nroot         534  0.0  0.1  78460 14368 ?        Ssl  ${bootStr}   0:32 /usr/bin/dockerd\nmysql        678  0.1  2.1 1891612 174192 ?      Sl   ${bootStr}  14:23 /usr/sbin/mysqld\nredis        721  0.0  0.1  54260  9856 ?        Ssl  ${bootStr}   1:45 /usr/bin/redis-server *:6379\nroot        ${1800 + Math.floor(Math.random() * 100)}  0.0  0.0  12864  5120 pts/0    Ss   ${loginTime}   0:00 -bash\nroot        ${1900 + Math.floor(Math.random() * 100)}  0.0  0.0  14500  3412 pts/0    R+   ${loginTime}   0:00 ps aux`;
    },
    'ps -ef': (state) => {
        const bootDate = new Date(hostProfile.bootTime);
        const bootStr = bootDate.toLocaleDateString('en-US', { month: 'short', day: '2-digit' }).replace(',', '');
        const loginTime = new Date().toTimeString().substring(0, 5);
        const bashPid = 1800 + Math.floor(Math.random() * 100);
        return `UID          PID    PPID  C STIME TTY          TIME CMD\nroot           1       0  0 ${bootStr} ?        00:00:12 /sbin/init\nroot         312       1  0 ${bootStr} ?        00:00:00 /lib/systemd/systemd-journald\nroot         421       1  0 ${bootStr} ?        00:00:01 /usr/sbin/cron -f\nroot         442       1  0 ${bootStr} ?        00:00:00 /usr/sbin/sshd -D\nwww-data     512     442  0 ${bootStr} ?        00:00:15 nginx: worker process\nroot         534       1  0 ${bootStr} ?        00:00:32 /usr/bin/dockerd\nmysql        678     534  0 ${bootStr} ?        00:14:23 /usr/sbin/mysqld\nredis        721       1  0 ${bootStr} ?        00:01:45 /usr/bin/redis-server *:6379\nroot        ${bashPid}    ${bashPid - 1}  0 ${loginTime} pts/0    00:00:00 -bash\nroot        ${bashPid + 59}    ${bashPid}  0 ${loginTime} pts/0    00:00:00 ps -ef`;
    },
    'lscpu': 'Architecture:            x86_64\n  CPU op-mode(s):        32-bit, 64-bit\n  Byte Order:            Little Endian\nCPU(s):                  4\n  On-line CPU(s) list:   0-3\nVendor ID:               GenuineIntel\n  Model name:            Intel(R) Core(TM) i5-8265U CPU @ 1.60GHz\n  CPU family:            6\n  Stepping:              11\n  CPU MHz:               1800.000\n  CPU max MHz:           3900.0000\n  BogoMIPS:              3600.00\nCaches (sum of all):\n  L1d:                   128 KiB\n  L1i:                   128 KiB\n  L2:                    1 MiB\n  L3:                    6 MiB'
});

function getStaticSSHResponse(cmd, sessionState) {
    const cleanCmd = cmd.trim();

    // Check config-defined custom commands first (low-code option)
    if (config.custom_commands && Array.isArray(config.custom_commands)) {
        for (const item of config.custom_commands) {
            if (!item.trigger) continue;
            // Restrict by protocol if specified
            if (item.protocol && item.protocol !== 'ssh') continue;

            if (item.regex) {
                // CRIT #3: vm-sandboxed regex with 100ms timeout (ReDoS protection)
                const result = safeRegexMatch(item.trigger, cleanCmd);
                if (result.match && result.groups) {
                    let resp = item.response || '';
                    // Replace backreferences {1}, {2}... with captured regex groups
                    for (let i = 1; i < result.groups.length; i++) {
                        resp = resp.replaceAll(`{${i}}`, result.groups[i]);
                    }
                    return resp;
                }
            } else if (cleanCmd.toLowerCase() === item.trigger.trim().toLowerCase()) {
                return item.response || '';
            }
        }
    }

    // ── Medal 1: Dataset lookup (external JSON, expandable without code changes) ──
    const datasetResp = getDatasetResponse(cleanCmd, sessionState);
    if (datasetResp !== null) return datasetResp;

    // ── Medal 2: Fake filesystem ls interception ──
    const lsLower = cleanCmd.toLowerCase();
    if (lsLower === 'ls' || lsLower === 'dir' || lsLower.startsWith('ls ') || lsLower.startsWith('ls\t')) {
        const tokens = cleanCmd.split(/\s+/);
        let flags = '';
        let target = '';
        for (let i = 1; i < tokens.length; i++) {
            if (tokens[i].startsWith('-')) flags += tokens[i];
            else if (!target) target = tokens[i];
        }
        if (!target) target = sessionState.cwd;
        const resolved = resolvePath(sessionState.cwd, target);
        const detailed = flags.includes('l') || flags.includes('a');
        const fsResp = getFakeFilesystemLs(resolved, detailed);
        if (fsResp !== null) return fsResp;
    }

    if (STATIC_SSH_COMMANDS[cleanCmd] !== undefined) {
        const val = STATIC_SSH_COMMANDS[cleanCmd];
        return typeof val === 'function' ? val(sessionState) : val;
    }
    const tokens = cleanCmd.split(/\s+/);
    if (tokens[0] === 'cd') {
        return '';
    }
    return null;
}

// ─── Fake interactive shell ────────────────────────────────────────────────────
function resolvePath(currentCwd, targetPath) {
    if (!targetPath) return currentCwd;
    let resolved = targetPath.startsWith('/')
        ? path.normalize(targetPath)
        : path.normalize(path.join(currentCwd, targetPath));
    resolved = resolved.replace(/\\/g, '/');
    if (!resolved.startsWith('/')) resolved = '/' + resolved;
    if (resolved.length > 1 && resolved.endsWith('/')) {
        resolved = resolved.slice(0, -1);
    }
    return resolved;
}

// Writes an attacker-created entry into the session's virtual FS within the caps above.
// Returns false (entry not stored) when the session is over its entry or size budget.
function setVirtualFile(sessionState, filePath, content) {
    const sizes = sessionState.vfsSizes || (sessionState.vfsSizes = new Map());
    if (typeof content === 'string' && content.length > MAX_VFS_FILE_CHARS) {
        content = content.substring(0, MAX_VFS_FILE_CHARS);
    }
    const newSize = typeof content === 'string' ? content.length : 0;
    if (!sizes.has(filePath) && sizes.size >= MAX_VFS_ENTRIES) return false;
    let total = newSize;
    for (const [key, size] of sizes) {
        if (key !== filePath) total += size;
    }
    if (total > MAX_VFS_TOTAL_CHARS) return false;
    sizes.set(filePath, newSize);
    sessionState.virtualFS.set(filePath, content);
    return true;
}

function deleteVirtualFile(sessionState, filePath) {
    sessionState.virtualFS.delete(filePath);
    sessionState.vfsSizes?.delete(filePath);
}

function parseFSCommand(cmd, sessionState) {
    const tokens = cmd.split(/\s+/);
    const primary = tokens[0]?.toLowerCase();

    if (primary === 'cd') {
        const target = tokens[1] || '~';
        if (target === '~') {
            sessionState.cwd = '/root';
        } else {
            const resolved = resolvePath(sessionState.cwd, target);
            // ── Medal 2: Validate path exists in fake FS before cd ──
            if (isFakeFilesystemPath(resolved) || sessionState.virtualFS.has(resolved)) {
                sessionState.cwd = resolved;
            } else {
                // Allow cd to any path (attacker might mkdir first) but log it
                sessionState.cwd = resolved;
            }
        }
        return true;
    }

    if (primary === 'mkdir') {
        const target = tokens[1];
        if (target) {
            const folderPath = resolvePath(sessionState.cwd, target);
            setVirtualFile(sessionState, folderPath, null);
        }
        return true;
    }

    if (primary === 'touch') {
        const target = tokens[1];
        if (target) {
            const filePath = resolvePath(sessionState.cwd, target);
            if (!sessionState.virtualFS.has(filePath)) {
                setVirtualFile(sessionState, filePath, '');
            }
        }
        return true;
    }

    if (primary === 'rm') {
        const target = tokens.find(t => t && !t.startsWith('-') && t !== 'rm');
        if (target) {
            const filePath = resolvePath(sessionState.cwd, target);
            deleteVirtualFile(sessionState, filePath);
            for (const key of sessionState.virtualFS.keys()) {
                if (key.startsWith(filePath + '/')) {
                    deleteVirtualFile(sessionState, key);
                }
            }
        }
        return true;
    }

    if (primary === 'echo') {
        const matchRedirect = cmd.match(/^([^>]+)(>>?)(.+)/);
        if (matchRedirect) {
            let content = matchRedirect[1].trim();
            if (content.toLowerCase().startsWith('echo')) {
                content = content.substring(4).trim();
            }
            content = content.replace(/^['"]|['"]$/g, '');
            const operator = matchRedirect[2];
            const targetFile = matchRedirect[3].trim().replace(/^['"]|['"]$/g, '');

            const filePath = resolvePath(sessionState.cwd, targetFile);
            if (operator === '>') {
                setVirtualFile(sessionState, filePath, content);
            } else {
                const existing = sessionState.virtualFS.get(filePath) || '';
                setVirtualFile(sessionState, filePath, existing + '\n' + content);
            }
            return true;
        }
    }

    return false;
}

function getFSContext(cmd, sessionState) {
    let contextStr = `Current Working Directory: ${sessionState.cwd}\n\n`;
    contextStr += `Files in current directory:\n`;
    const filesInCwd = [];
    for (const [filePath, content] of sessionState.virtualFS.entries()) {
        const parentDir = path.dirname(filePath);
        if (parentDir === sessionState.cwd) {
            const name = path.basename(filePath);
            filesInCwd.push(name + (content === null ? '/' : ''));
        }
    }
    contextStr += filesInCwd.join(', ') + '\n\n';

    const lowerCmd = cmd.toLowerCase();
    let fileDetails = '';
    for (const [filePath, content] of sessionState.virtualFS.entries()) {
        const name = path.basename(filePath);
        if (lowerCmd.includes(name.toLowerCase()) && content !== null) {
            fileDetails += `File ${name} contents:\n${content}\n\n`;
        }
    }
    if (fileDetails) {
        contextStr += `Referenced files contents:\n${fileDetails}`;
    }

    return contextStr;
}

async function handleDownloadCommand(cmd, ip) {
    const urls = downloader.extractURLs(cmd);
    if (urls.length === 0) return null;

    const url = urls[0];
    const result = await downloader.processDownload(url, ip, 'ssh');
    if (result) {
        const cliOutput = downloader.getFakeCLIOutput(url, result.filename, result.size);
        return { cliOutput, result };
    }
    return null;
}

// Puts the downloaded file into the session's virtual FS under the name wget/curl would use.
function storeDownloadInVFS(cmd, result, sessionState) {
    try {
        let filename = 'downloaded_file';
        const wgetMatch = cmd.match(/(?:wget)\s+.*?-O\s*(\S+)/i);
        const curlMatch = cmd.match(/(?:curl)\s+.*?-o\s*(\S+)/i);
        if (wgetMatch && wgetMatch[1]) {
            filename = path.basename(wgetMatch[1].replace(/['"]/g, ''));
        } else if (curlMatch && curlMatch[1]) {
            filename = path.basename(curlMatch[1].replace(/['"]/g, ''));
        } else {
            filename = result.filename;
        }
        const filePath = resolvePath(sessionState.cwd, filename);

        // Load actual content if it is a small text script (under 100KB, no null bytes)
        let content = '#!/bin/bash\n# Auto-generated wrapper\n';
        const savedPath = path.join(__dirname, '../logs/downloads', result.sha256);
        if (fs.existsSync(savedPath) && result.size < 100 * 1024) {
            const raw = fs.readFileSync(savedPath);
            if (!raw.includes(0)) { // No null bytes
                content = raw.toString('utf8');
            }
        }
        setVirtualFile(sessionState, filePath, content);
    } catch (_) {}
}

// Reserves one SSH bomb slot for this IP, or returns false if a limit is hit.
function reserveSSHBomb(ip) {
    const key = normalizeIP(ip);
    const bombBytes = SSH_BOMB_CHUNK_BYTES * SSH_BOMB_CHUNKS;
    let reason = null;
    if (activeSSHBombs >= MAX_CONCURRENT_SSH_BOMBS) {
        reason = `${activeSSHBombs} already active (max ${MAX_CONCURRENT_SSH_BOMBS})`;
    } else if (Date.now() - (sshBombLastByIP.get(key) || 0) < SSH_BOMB_IP_COOLDOWN_MS) {
        reason = 'IP already got one in the last 24 h';
    } else if (sshBombBytesThisHour + bombBytes > SSH_BOMB_BYTES_PER_HOUR) {
        reason = 'hourly upload budget spent';
    }
    if (reason) {
        logger.warn(`SSH GZIP bomb skipped: ${reason}`, { protocol: 'ssh', ip });
        return false;
    }
    activeSSHBombs++;
    sshBombBytesThisHour += bombBytes;
    sshBombLastByIP.set(key, Date.now());
    return true;
}

// Resolves true on 'drain', false if the channel closes/errors or the client stalls too long.
function waitForDrain(stream, timeoutMs) {
    return new Promise((resolve) => {
        const finish = (drained) => {
            clearTimeout(timer);
            stream.removeListener('drain', onDrain);
            stream.removeListener('close', onStop);
            stream.removeListener('error', onStop);
            resolve(drained);
        };
        const onDrain = () => finish(true);
        const onStop = () => finish(false);
        const timer = setTimeout(onStop, timeoutMs);
        stream.on('drain', onDrain);
        stream.on('close', onStop);
        stream.on('error', onStop);
    });
}

// Streams the random-byte bomb honoring backpressure: a client that stops reading
// makes us wait (bounded by the channel highWaterMark), never buffer the whole bomb.
async function sendSSHBomb(stream) {
    const chunk = crypto.randomBytes(SSH_BOMB_CHUNK_BYTES);
    for (let c = 0; c < SSH_BOMB_CHUNKS; c++) {
        if (stream.destroyed || stream.writableEnded) return;
        if (stream.write(chunk) === false) {
            if (!await waitForDrain(stream, SSH_BOMB_DRAIN_TIMEOUT_MS)) return;
        }
        await sleep(5, 15);
    }
}

// Log through the connection's event budget (sessionState.budget); true = logged as is.
function emit(sessionState, event) {
    const out = sessionState?.budget ? sessionState.budget.take(event) : event;
    if (out) logEvent(out);
    return out === event;
}

// Shared by the interactive shell and exec: download capture, virtual FS updates,
// gzip bomb and command tarpit. Returns null if the command still needs an answer
// (canary/static/LLM), otherwise { kind } — plus { cancelTarpit } for a running tarpit,
// whose end is signalled through onTarpitDone.
async function runCommandTraps(stream, cmd, ip, cfg, sessionState, exec, onTarpitDone) {
    const label = exec ? 'SSH exec' : 'SSH';
    const mode = exec ? { mode: 'exec' } : {};

    // 1. Intercept download
    const downloadRes = await handleDownloadCommand(cmd, ip);
    if (downloadRes) {
        await writeSSHOutput(stream, downloadRes.cliOutput);
        storeDownloadInVFS(cmd, downloadRes.result, sessionState);
        return { kind: 'download' };
    }

    // 2. Parse Virtual FS changes
    parseFSCommand(cmd, sessionState);

    // 2b. Intercept GZIP/ZIP bomb file reads (rationed; over the limits the read is answered normally)
    if (isGzipBombTarget(cmd) && reserveSSHBomb(ip)) {
        logger.warn(`${label} GZIP bomb triggered: ${sanitizeForLog(cmd)}`, { protocol: 'ssh', ip });
        if (emit(sessionState, { protocol: 'ssh', ip, command: cmd, ...mode, attack_type: 'ssh_gzip_bomb_triggered' })) {
            reporter.report(ip, {
                protocol: 'ssh',
                port: cfg.port || 2222,
                comment: `${label} backup read attempt -> GZIP bomb triggered: ${cmd}`,
                categories: '22,18'
            }).catch(() => {});
        }

        try {
            await sendSSHBomb(stream);
        } finally {
            activeSSHBombs--;
        }
        if (!stream.destroyed && !stream.writableEnded) stream.write('\r\n');
        return { kind: 'bomb' };
    }

    // 2c. Intercept SSH Command Tarpit
    if (isTarpitCommand(cmd)) {
        logger.warn(`${label} command tarpit triggered: ${sanitizeForLog(cmd)}`, { protocol: 'ssh', ip });
        if (emit(sessionState, { protocol: 'ssh', ip, command: cmd, ...mode, attack_type: 'ssh_command_tarpit_triggered' })) {
            reporter.report(ip, {
                protocol: 'ssh',
                port: cfg.port || 2222,
                comment: `${label} command tarpit triggered for command: "${cmd}"`,
                categories: '22,18'
            }).catch(() => {});
        }

        const cancelTarpit = traps.tarpitSSHCommand(stream, cmd, onTarpitDone);
        return { kind: 'tarpit', cancelTarpit };
    }

    return null;
}

async function writeSSHOutput(stream, text) {
    if (!text) return;
    const formatted = text.replace(/\n/g, '\r\n');

    // Simulate connection processing delay (jitter)
    await sleep(150, 400);

    if (formatted.length < 200) {
        // Character by character typing for short text
        await writeWithJitter(stream, formatted + '\r\n', 5, 15);
    } else {
        // Write line by line with minor delay for long outputs
        const lines = (formatted + '\r\n').split('\r\n');
        for (let i = 0; i < lines.length - 1; i++) {
            if (stream.destroyed || stream.writableEnded) break;
            stream.write(lines[i] + '\r\n');
            await sleep(10, 30);
        }
    }
}

async function runFakeShell(stream, ip, cfg, sessionState) {
    const hostname = hostProfile.hostname;
    const isClosed = () => stream.destroyed || stream.writableEnded;
    stream.write(`Debian GNU/Linux 12 (bookworm)\r\n\r\n`);
    stream.write(`Last login: ${new Date(Date.now() - 86400000).toUTCString()} from 10.0.0.2\r\n`);

    const printPrompt = () => {
        const displayCwd = sessionState.cwd === '/root' ? '~' : sessionState.cwd;
        stream.write(`root@${hostname}:${displayCwd}# `);
    };

    printPrompt();

    let buffer = '';
    let activeTarpit = null;
    // Echo is batched into one write per flush; a client that does not read is cut off.
    let echo = '';
    const flushEcho = () => {
        if (echo) {
            const out = echo;
            echo = '';
            if (!isClosed()) stream.write(out);
        }
        if (stream.writableLength > MAX_STREAM_WRITABLE_BYTES) stream.destroy();
    };

    async function handleData(data) {
        if (isClosed()) return;
        const chunk = data.toString();

        for (let i = 0; i < chunk.length; i++) {
            const char = chunk[i];

            if (char === '\x03') { // Ctrl+C
                if (activeTarpit) {
                    activeTarpit();
                    activeTarpit = null;
                }
                flushEcho();
                stream.write('^C\r\n');
                buffer = '';
                printPrompt();
                continue;
            }

            if (activeTarpit) {
                // Ignore other keypresses while tarpit is active
                continue;
            }

            if (char === '\x7f' || char === '\b') {
                if (buffer.length > 0) {
                    buffer = buffer.slice(0, -1);
                    echo += '\b \b';
                }
                continue;
            }

            echo += char;

            if (char === '\r' || char === '\n') {
                flushEcho();
                const cmd = buffer.trim();
                buffer = '';
                stream.write('\r\n');

                if (cmd === 'exit' || cmd === 'logout') {
                    stream.write('logout\r\n');
                    stream.end();
                    return;
                }

                if (cmd) {
                    emit(sessionState, { protocol: 'ssh', ip, command: cmd });

                    // 1-2c. Download, virtual FS, gzip bomb, command tarpit
                    const trap = await runCommandTraps(stream, cmd, ip, cfg, sessionState, false, () => {
                        activeTarpit = null;
                        printPrompt();
                    });
                    if (trap) {
                        if (trap.kind === 'tarpit') activeTarpit = trap.cancelTarpit;
                        else printPrompt();
                        continue;
                    }

                    // 3. Fallback, Canary or Static response, or LLM Generation
                    const canaryResponse = getCanaryResponse(cmd);
                    const staticResponse = getStaticSSHResponse(cmd, sessionState);
                    if (canaryResponse !== null) {
                        await writeSSHOutput(stream, canaryResponse);
                    } else if (staticResponse !== null) {
                        if (staticResponse.length > 0) {
                            await writeSSHOutput(stream, staticResponse);
                        }
                    } else {
                        const fsContext = getFSContext(cmd, sessionState);
                        const response = await ai.generate({
                            protocol: 'ssh',
                            attackerInput: `Command: ${cmd}`,
                            context: { ip, hostname, port: cfg.port, fileContents: fsContext, isClosed }
                        });

                        await writeSSHOutput(stream, response);
                    }
                }

                printPrompt();
            } else {
                buffer += char;
                if (buffer.length > 4096) {
                    flushEcho();
                    stream.write('\r\nCommand too long.\r\n');
                    buffer = '';
                    printPrompt();
                }
            }
        }
        flushEcho();
    }

    // Chunks are processed strictly one after another: a command awaiting the LLM
    // must not interleave with the next packet (shared buffer, tarpit, prompt).
    // Returning the chain lets callers await the processing of a chunk.
    let chain = Promise.resolve();
    let pendingBytes = 0;
    let pendingChunks = 0;
    stream.on('data', (data) => {
        if (pendingChunks >= MAX_PENDING_INPUT_CHUNKS) { stream.destroy(); return chain; }
        if (pendingBytes + data.length > MAX_PENDING_INPUT_BYTES) return chain; // drop excess input
        pendingBytes += data.length;
        pendingChunks++;
        chain = chain.then(() => {
            pendingBytes -= data.length;
            pendingChunks--;
            return handleData(data);
        }).catch((err) => {
            logger.error(`SSH shell error: ${err.message}`, { protocol: 'ssh', ip });
        });
        return chain;
    });

    stream.on('error', () => {});
    stream.on('close', () => {});
}

// ─── Handle non-interactive exec commands ─────────────────────────────────────
async function handleExecCommand(stream, command, ip, cfg, sessionState) {
    command = (command || '').substring(0, 4096);
    emit(sessionState, { protocol: 'ssh', ip, command, mode: 'exec' });
    const isClosed = () => stream.destroyed || stream.writableEnded;

    // 1-2c. Download, virtual FS, gzip bomb, command tarpit
    const trap = await runCommandTraps(stream, command, ip, cfg, sessionState, true, () => {
        stream.exit(0);
        stream.end();
    });
    if (trap) {
        if (trap.kind !== 'tarpit') {
            stream.exit(0);
            stream.end();
        }
        return;
    }

    const canaryResponse = getCanaryResponse(command);
    const staticResponse = getStaticSSHResponse(command, sessionState);
    if (canaryResponse !== null) {
        await writeSSHOutput(stream, canaryResponse);
        stream.exit(0);
        stream.end();
        return;
    }
    if (staticResponse !== null) {
        if (staticResponse.length > 0) {
            await writeSSHOutput(stream, staticResponse);
        }
        stream.exit(0);
        stream.end();
        return;
    }

    const fsContext = getFSContext(command, sessionState);
    const response = await ai.generate({
        protocol: 'ssh',
        attackerInput: `Non-interactive exec command: ${command}`,
        context: { ip, port: cfg.port, fileContents: fsContext, isClosed }
    });

    await writeSSHOutput(stream, response);
    stream.exit(0);
    stream.end();
}

// ─── SSH Tarpit (replaces Endlessh) ───────────────────────────────────────────
// Sends an infinite SSH banner — wastes bot time without any handshake
function startTarpit(port) {
    const srv = net.createServer((socket) => {
        const ip = socket.remoteAddress;
        logger.info(`Tarpit connection from ${ip}`, { protocol: 'tarpit' });

        if (global.activeConnections && global.activeConnections.tarpit !== undefined) {
            global.activeConnections.tarpit++;
        }
        let decremented = false;
        const decrement = () => {
            if (!decremented) {
                decremented = true;
                if (global.activeConnections && global.activeConnections.tarpit !== undefined) {
                    global.activeConnections.tarpit--;
                }
            }
        };
        socket.on('close', decrement);
        socket.on('error', decrement);

        logEvent({ protocol: 'tarpit', ip, port });

        // Send fake SSH banner data every 10 seconds — traps bots that wait for handshake
        socket.write(`SSH-2.0-OpenSSH_${Math.floor(Math.random()*3+7)}.${Math.floor(Math.random()*9)}p1\r\n`);

        const interval = setInterval(() => {
            if (socket.destroyed) { clearInterval(interval); return; }
            // Endless random garbage to keep the connection alive
            const garbage = crypto.randomBytes(32).toString('hex');
            socket.write(`${garbage}\r\n`);
        }, 10000);

        socket.on('error',  () => clearInterval(interval));
        socket.on('close',  () => clearInterval(interval));
        socket.setTimeout(3600000, () => {
            socket.destroy(); // Force close after 1 hour
        });
    });

    // MED-01: Cap concurrent tarpit connections to prevent fd exhaustion
    srv.maxConnections = 500;

    srv.listen(port, '0.0.0.0', () => {
        logger.info(`SSH tarpit listening on :${port} (max 500 connections)`, { protocol: 'tarpit' });
    });
    srv.on('error', (e) => logger.error(`Tarpit :${port} error: ${e.message}`, { protocol: 'tarpit' }));
    return srv;
}

function resetSSHRateLimits() {
    SSH_CONNECTION_COUNTS.clear();
}

module.exports = { start, getCanaryResponse, loadHoneyFS, HONEYFS_DIR, runFakeShell, resetSSHRateLimits, handleExecCommand, getStaticSSHResponse, getDatasetResponse };
