/**
 * HoneyAI — Per-IP limits: simultaneous connections and logged events.
 * Stdlib only (plus normalizeIP from core/utils). Pass the REAL client IP
 * (for proxied requests, the one resolved from the trusted proxy header).
 *
 * Connections — cap per IP and protocol:
 *     const release = limits.acquire(ip, 'ssh');
 *     if (!release) { socket.destroy(); return; }   // IP already holds MAX_CONN_PER_IP sockets
 *     socket.on('close', release);                  // release() is idempotent
 *
 * Events — one budget per connection (also counts toward the IP's per-minute budget):
 *     const budget = limits.eventBudget(ip, 'ssh', port);
 *     const out = budget.take(event);               // event → log it as usual (and report);
 *     if (out) logEvent(out);                       // other object → the one summary event; null → drop
 *
 * Local-origin IPs (loopback, RFC 1918, link-local, CGNAT, IPv6 ULA/link-local) skip the
 * per-IP caps: behind Caddy and docker-proxy many real clients share them, and the reverse
 * proxy must never be throttled. The per-connection event cap applies to every connection.
 */

'use strict';

const net = require('net');
const { normalizeIP } = require('./utils');

// Same as SSH (MAX_SSH_CONC_PER_IP) and the tcp.js new-connections-per-minute cap.
const MAX_CONN_PER_IP = 10;
// Busiest IP-minute in data/sample-events is 29 events and the busiest IP+protocol 102 in
// total: these caps only bite on floods, not on long sessions (VNC typing logs 2 events per key).
const MAX_EVENTS_PER_CONN = 2000;
const MAX_EVENTS_PER_IP_MIN = 1000;

const LOCAL = new net.BlockList();
LOCAL.addSubnet('127.0.0.0', 8);
LOCAL.addSubnet('10.0.0.0', 8);
LOCAL.addSubnet('172.16.0.0', 12);
LOCAL.addSubnet('192.168.0.0', 16);
LOCAL.addSubnet('169.254.0.0', 16);
LOCAL.addSubnet('100.64.0.0', 10);
LOCAL.addAddress('::1', 'ipv6');
LOCAL.addSubnet('fc00::', 7, 'ipv6');
LOCAL.addSubnet('fe80::', 10, 'ipv6');

function isLocal(ip) {
    const a = String(ip || '').replace(/^::ffff:/, '').replace(/%.*$/, '');
    const family = net.isIP(a);
    return family !== 0 && LOCAL.check(a, family === 6 ? 'ipv6' : 'ipv4');
}

const active = new Map();     // `${protocol}:${ip}` → open connections
const perMinute = new Map();  // ip → events logged this minute
const flagged = new Set();    // ips that already got this minute's summary event
setInterval(() => { perMinute.clear(); flagged.clear(); }, 60 * 1000).unref();

/**
 * Take a connection slot for ip+protocol.
 * @returns {Function|null} release function, or null when the IP is over the cap
 */
function acquire(ip, protocol) {
    if (isLocal(ip)) return () => {};
    const key = `${protocol}:${normalizeIP(ip)}`;
    const n = active.get(key) || 0;
    if (n >= MAX_CONN_PER_IP) return null;
    active.set(key, n + 1);
    let released = false;
    return () => {
        if (released) return;
        released = true;
        const left = (active.get(key) || 1) - 1;
        if (left > 0) active.set(key, left); else active.delete(key);
    };
}

/**
 * Event budget for one connection: MAX_EVENTS_PER_CONN per connection and
 * MAX_EVENTS_PER_IP_MIN per IP and minute. Past a cap, take() returns one summary
 * event (attack_type 'event_flood', truncated: true) and then null.
 */
function eventBudget(ip, protocol, port) {
    const key = normalizeIP(ip);
    const local = isLocal(ip);
    let logged = 0;
    let stopped = false;
    const summary = (count, comment) => ({
        protocol, ip, port, attack_type: 'event_flood', truncated: true, event_count: count, comment
    });
    return {
        take(event) {
            if (stopped) return null;
            if (logged >= MAX_EVENTS_PER_CONN) {
                stopped = true;
                return summary(logged, `event cap per connection (${MAX_EVENTS_PER_CONN}) reached: rest of this connection not logged`);
            }
            if (!local) {
                const n = perMinute.get(key) || 0;
                if (n >= MAX_EVENTS_PER_IP_MIN) {
                    if (flagged.has(key)) return null;
                    flagged.add(key);
                    return summary(n, `event cap per IP (${MAX_EVENTS_PER_IP_MIN}/min) reached: events from this IP dropped until the minute ends`);
                }
                perMinute.set(key, n + 1);
            }
            logged++;
            return event;
        }
    };
}

// Cliente que manda y no lee: corta en cuanto lo pendiente de enviar pasa de max.
function guardWrites(socket, max = 256 * 1024) {
    socket.on('data', () => { if (socket.writableLength > max) socket.destroy(); });
}

module.exports = { guardWrites, acquire, eventBudget, isLocal, MAX_CONN_PER_IP, MAX_EVENTS_PER_CONN, MAX_EVENTS_PER_IP_MIN };
