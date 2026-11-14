/**
 * HoneyAI — SNMP UDP Honeypot
 * Emulates a basic SNMP daemon, parses SNMP requests using a native BER parser, and alerts.
 */

'use strict';

const dgram = require('dgram');
const config = require('../core/config');
const loggerModule = require('../core/logger');
const reporter = require('../core/reporter');
const hostProfile = require('../core/hostProfile');
const limits = require('../core/limits');

let socket = null;

// UDP source can be spoofed: cap responses to the request size (no amplification)
// and rate-limit per source IP (excess packets are dropped silently).
const RATE_MAX = 10;
const RATE_WINDOW_MS = 60000;
const rate = new Map();
const RATE_MAX_TRACKED = 10000;
// Max varbinds echoed back: bounds build cost regardless of request size.
const MAX_RESP_VARBINDS = 8;
// Global cap on responses so the honeypot cannot be used to spray many spoofed victims.
const GLOBAL_MAX = 120;
let globalStart = 0;
let globalCount = 0;

function globalLimited() {
    const now = Date.now();
    if (now - globalStart > RATE_WINDOW_MS) { globalStart = now; globalCount = 0; }
    return ++globalCount > GLOBAL_MAX;
}

// Global cap on logged events per minute: with spoofed sources the per-IP caps never bite.
// Past it, one event_flood summary per window and the rest is dropped.
const EVENTS_GLOBAL_MAX = 600;
let eventsStart = 0;
let eventsCount = 0;
let eventsSummarized = false;

// Returns the event to log: the event itself, the one summary, or null (dropped).
function takeGlobalEvent(event) {
    const now = Date.now();
    if (now - eventsStart > RATE_WINDOW_MS) { eventsStart = now; eventsCount = 0; eventsSummarized = false; }
    if (++eventsCount <= EVENTS_GLOBAL_MAX) return event;
    if (eventsSummarized) return null;
    eventsSummarized = true;
    return {
        protocol: 'snmp', ip: event.ip, port: event.port, attack_type: 'event_flood', truncated: true,
        event_count: EVENTS_GLOBAL_MAX,
        comment: `global SNMP event cap (${EVENTS_GLOBAL_MAX}/min) reached: rest of this minute not logged`
    };
}

function rateLimited(ip) {
    const now = Date.now();
    let e = rate.get(ip);
    if (!e || now - e.start > RATE_WINDOW_MS) {
        if (!e && rate.size >= RATE_MAX_TRACKED) {
            // Spoofed sources: drop expired entries, then the oldest one if still full.
            for (const [k, v] of rate) if (now - v.start > RATE_WINDOW_MS) rate.delete(k);
            if (rate.size >= RATE_MAX_TRACKED) rate.delete(rate.keys().next().value);
        }
        e = { start: now, n: 0 };
        rate.set(ip, e);
    }
    e.n++;
    return e.n > RATE_MAX;
}

function responseWithin(parseResult, maxBytes) {
    const list = (parseResult.oidBytesList || []).slice(0, MAX_RESP_VARBINDS);
    // Reply <= 3x request and <= 512 B. Together with the per-IP (10/min) and global
    // (GLOBAL_MAX/min) limits, a spoofed source can reflect at most ~60 KB/min: useless
    // for DDoS, while a plain single-OID GET (sysDescr.0) still gets an answer.
    maxBytes = Math.min(maxBytes, 512);
    // Full sysDescr first; a single-OID GET may only fit the short form (no build string).
    const shortDescr = `Linux ${hostProfile.hostname} ${hostProfile.kernel} x86_64`;
    for (const descr of [undefined, shortDescr]) {
        for (let n = list.length; n > 0; n--) {
            const buf = buildSnmpResponse({ ...parseResult, oidBytesList: list.slice(0, n) }, descr);
            if (buf && buf.length <= maxBytes) return buf;
        }
    }
    return null;
}

function readBerLength(buffer, pos) {
    let len = buffer[pos++];
    if (len & 0x80) {
        const bytesCount = len & 0x7F;
        len = 0;
        for (let i = 0; i < bytesCount; i++) {
            if (pos >= buffer.length) break;
            len = (len << 8) | buffer[pos++];
        }
    }
    return { length: len, newPos: pos };
}

function decodeOid(buffer) {
    if (buffer.length === 0) return '';
    const parts = [];
    const first = buffer[0];
    parts.push(Math.floor(first / 40));
    parts.push(first % 40);

    let val = 0;
    for (let i = 1; i < buffer.length; i++) {
        const b = buffer[i];
        val = (val << 7) | (b & 0x7F);
        if (!(b & 0x80)) {
            parts.push(val);
            val = 0;
        }
    }
    return parts.join('.');
}

function encodeBerLength(len) {
    if (len < 128) {
        return Buffer.from([len]);
    }
    const bytes = [];
    let temp = len;
    while (temp > 0) {
        bytes.unshift(temp & 0xFF);
        temp = temp >> 8;
    }
    return Buffer.concat([
        Buffer.from([0x80 | bytes.length]),
        Buffer.from(bytes)
    ]);
}

function buildTlv(tag, valueBuffer) {
    const lenBuf = encodeBerLength(valueBuffer.length);
    return Buffer.concat([Buffer.from([tag]), lenBuf, valueBuffer]);
}

// sysDescr is one of the first things a scanner fingerprints, and "6.1.0-rpi7"
// announced a Raspberry Pi — the host's real hardware, and inconsistent with the
// x86_64 Debian every other protocol claims.
// Value types a real net-snmp agent returns for the MIB-II system group (a scanner
// checks the type tag, not only the text): TimeTicks, OBJECT IDENTIFIER, INTEGER.
function encodeUInt(n) {
    const bytes = [];
    do { bytes.unshift(n % 256); n = Math.floor(n / 256); } while (n > 0);
    if (bytes[0] & 0x80) bytes.unshift(0); // keep it positive
    return Buffer.from(bytes);
}

function encodeOidString(oid) {
    const parts = oid.split('.').map(Number);
    const out = [parts[0] * 40 + parts[1]];
    for (const p of parts.slice(2)) {
        const chunk = [p & 0x7F];
        for (let v = p >>> 7; v > 0; v >>>= 7) chunk.unshift((v & 0x7F) | 0x80);
        out.push(...chunk);
    }
    return Buffer.from(out);
}

const SNMP_SYS_OBJECT_ID = '1.3.6.1.4.1.8072.3.2.10'; // net-snmp, Linux

function buildValue(oid, responseValue) {
    switch (oid) {
        case '1.3.6.1.2.1.1.2.0': return buildTlv(0x06, encodeOidString(SNMP_SYS_OBJECT_ID));
        case '1.3.6.1.2.1.1.3.0': return buildTlv(0x43, encodeUInt((hostProfile.uptimeSeconds() * 100) % 4294967296));
        case '1.3.6.1.2.1.1.5.0': return buildTlv(0x04, Buffer.from(hostProfile.hostname));
        case '1.3.6.1.2.1.1.7.0': return buildTlv(0x02, encodeUInt(72));
        case '1.3.6.1.2.1.2.1.0': return buildTlv(0x02, encodeUInt(2));
        default:                  return buildTlv(0x04, Buffer.from(responseValue));
    }
}

function buildSnmpResponse(parseResult, responseValue = `Linux ${hostProfile.hostname} ${hostProfile.kernel} ${hostProfile.kernelVersion} x86_64`) {
    const { versionBytes, communityBytes, requestIdBytes, oidBytesList } = parseResult;
    if (!oidBytesList || oidBytesList.length === 0) return null;
    
    const varbinds = [];
    for (const oidBytes of oidBytesList) {
        const valBuf = buildValue(decodeOid(oidBytes), responseValue);
        const varbind = buildTlv(0x30, Buffer.concat([buildTlv(0x06, oidBytes), valBuf]));
        varbinds.push(varbind);
    }
    const varbindList = buildTlv(0x30, Buffer.concat(varbinds));

    const errStatus = buildTlv(0x02, Buffer.from([0]));
    const errIndex = buildTlv(0x02, Buffer.from([0]));
    const reqId = buildTlv(0x02, requestIdBytes);
    
    const pduBody = Buffer.concat([reqId, errStatus, errIndex, varbindList]);
    const pdu = buildTlv(0xa2, pduBody); // 0xa2 is GetResponse PDU

    const versionVal = buildTlv(0x02, versionBytes);
    const communityVal = buildTlv(0x04, communityBytes);
    
    return buildTlv(0x30, Buffer.concat([versionVal, communityVal, pdu]));
}

function parseSnmp(buffer) {
    try {
        let pos = 0;
        
        // 1. Read Outer Sequence
        if (buffer[pos++] !== 0x30) return null;
        let len = readBerLength(buffer, pos);
        pos = len.newPos;

        // 2. Read SNMP Version
        if (buffer[pos++] !== 0x02) return null;
        const verLen = buffer[pos++];
        const versionBytes = buffer.slice(pos, pos + verLen);
        const version = buffer.readUIntBE(pos, verLen);
        pos += verLen;

        // 3. Read Community String
        if (buffer[pos++] !== 0x04) return null;
        const commLen = buffer[pos++];
        if (pos + commLen > buffer.length) return null;
        const communityBytes = buffer.slice(pos, pos + commLen);
        const community = buffer.toString('utf8', pos, pos + commLen);
        pos += commLen;

        // 4. Read PDU
        const pduType = buffer[pos++];
        if ((pduType & 0xE0) !== 0xA0) {
            return null;
        }
        let pduLen = readBerLength(buffer, pos);
        pos = pduLen.newPos;

        // 5. Read Request ID
        if (buffer[pos++] !== 0x02) return null;
        let reqIdLen = buffer[pos++];
        const requestIdBytes = buffer.slice(pos, pos + reqIdLen);
        pos += reqIdLen;

        // 6. Read Error Status
        if (buffer[pos++] !== 0x02) return null;
        pos += buffer[pos++] + 1;

        // 7. Read Error Index
        if (buffer[pos++] !== 0x02) return null;
        pos += buffer[pos++] + 1;

        // 8. Read Varbind List Sequence
        if (buffer[pos++] !== 0x30) return null;
        let varbindListLen = readBerLength(buffer, pos);
        pos = varbindListLen.newPos;

        const requests = [];
        const oidBytesList = [];
        // Loop over varbinds
        while (pos < buffer.length) {
            if (buffer[pos++] !== 0x30) break;
            let varbindLen = readBerLength(buffer, pos);
            let varbindEnd = varbindLen.newPos + varbindLen.length;
            pos = varbindLen.newPos;

            // Read OID
            if (buffer[pos++] !== 0x06) break;
            const oidLen = buffer[pos++];
            if (pos + oidLen > buffer.length) break;
            const oidBytes = buffer.slice(pos, pos + oidLen);
            const oid = decodeOid(oidBytes);
            if (oid) {
                requests.push(oid);
                oidBytesList.push(oidBytes);
            }

            pos = varbindEnd;
        }

        return { community, requests, version, versionBytes, communityBytes, requestIdBytes, oidBytesList };
    } catch (err) {
        return null;
    }
}

function start(customPort) {
    const cfg = config.protocols.snmp;
    if (!cfg?.enabled && !customPort) return;

    const port = customPort || cfg.port || 161;

    socket = dgram.createSocket('udp4');

    const gc = setInterval(() => {
        const now = Date.now();
        for (const [k, v] of rate) if (now - v.start > RATE_WINDOW_MS) rate.delete(k);
    }, RATE_WINDOW_MS);
    gc.unref();

    socket.on('message', (msg, rinfo) => {
        const ip = rinfo.address.replace(/^::ffff:/, '');
        if (rateLimited(ip)) return;
        const parseResult = parseSnmp(msg);
        // UDP has no connection: one budget per datagram, which counts toward the IP's per-minute cap
        const budget = limits.eventBudget(ip, 'snmp', port);

        if (global.activeConnections && global.activeConnections.snmp !== undefined) {
            global.activeConnections.snmp++;
            setTimeout(() => {
                if (global.activeConnections && global.activeConnections.snmp !== undefined) {
                    global.activeConnections.snmp--;
                }
            }, 1000);
        }

        if (parseResult) {
            const { community, requests, version } = parseResult;
            const oidsStr = requests.length ? requests.join(', ') : 'none';
            loggerModule.logger.warn(`SNMP request from ${ip}: community="${community}" version=${version} OIDs=[${oidsStr}]`, { protocol: 'snmp', ip });

            // Check limits before building anything; a reply that does not fit is not sent.
            const respBuf = (socket && !globalLimited()) ? responseWithin(parseResult, 3 * msg.length) : null;
            if (respBuf) {
                socket.send(respBuf, rinfo.port, rinfo.address, (err) => {
                    if (err) {
                        loggerModule.logger.error(`Failed to send SNMP response to ${ip}: ${err.message}`, { protocol: 'snmp', ip });
                    }
                });
            }

            const event = {
                protocol: 'snmp',
                ip,
                port,
                community,
                version,
                oids: requests,
                attack_type: 'snmp_request'
            };
            const out = budget.take(event);
            const final = out && takeGlobalEvent(out);
            if (final) loggerModule.logEvent(final);

            if (final === event) reporter.report(ip, {
                protocol: 'snmp',
                port,
                comment: `SNMP query: community="${community}", version=${version}, OIDs=[${oidsStr}]`
            }).catch(() => {});
        } else {
            loggerModule.logger.warn(`Malformed/raw SNMP request from ${ip}`, { protocol: 'snmp', ip });
            const event = {
                protocol: 'snmp',
                ip,
                port,
                attack_type: 'snmp_probe'
            };
            const out = budget.take(event);
            const final = out && takeGlobalEvent(out);
            if (final) loggerModule.logEvent(final);

            if (final === event) reporter.report(ip, {
                protocol: 'snmp',
                port,
                comment: `Raw/malformed SNMP connection or packet`
            }).catch(() => {});
        }
    });

    socket.on('error', (err) => {
        loggerModule.logger.error(`SNMP UDP socket error: ${err.message}`, { protocol: 'snmp' });
    });

    socket.bind(port, '0.0.0.0', () => {
        loggerModule.logger.info(`SNMP UDP honeypot listening on :${port}`, { protocol: 'snmp' });
    });
}

function stop() {
    if (socket) {
        try { socket.close(); } catch (_) {}
        socket = null;
    }
}

module.exports = { start, stop, parseSnmp, decodeOid, buildSnmpResponse, encodeBerLength, buildTlv };
