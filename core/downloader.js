/**
 * HoneyAI — Malware Downloader & Analyzer
 * Safe, SSRF-resistant download agent with VirusTotal integration
 */

'use strict';

const fs       = require('fs');
const path     = require('path');
const crypto   = require('crypto');
const axios    = require('axios');
const dns      = require('dns');
const net      = require('net');
const http     = require('http');
const https    = require('https');
const config   = require('./config');
const { logger, logEvent } = require('./logger');
const { normalizeIP } = require('./utils');

const DOWNLOADS_DIR = path.join(__dirname, '../logs/downloads');
if (!fs.existsSync(DOWNLOADS_DIR)) {
    fs.mkdirSync(DOWNLOADS_DIR, { recursive: true });
}

// Abuse limits (apply to every caller: ssh, http). Without them the downloader is an
// open GET proxy from a home connection and the samples folder grows without bound.
// Skipped downloads are logged with their URL and not fetched.
const MAX_DOWNLOADS_PER_IP_PER_DAY = 5;
const MAX_CONCURRENT_DOWNLOADS     = 2;
const MAX_DOWNLOADS_DIR_BYTES      = 1024 * 1024 * 1024; // 1 GB of samples on the Pi's disk
const MAX_DOWNLOAD_BYTES           = 10 * 1024 * 1024;   // per file
// Global daily caps (all IPs together) and the folder cap are overridable in config.yaml
// under `downloader:` (max_global_per_day, max_bytes_per_day, max_dir_bytes).
const DEFAULT_MAX_GLOBAL_PER_DAY   = 300;
const DEFAULT_MAX_BYTES_PER_DAY    = 500 * 1024 * 1024;
function limit(key, fallback) {
    const v = Number(config.downloader?.[key]);
    return Number.isFinite(v) && v > 0 ? v : fallback;
}
const downloadsPerIP = new Map();
let activeDownloads = 0;
let globalDownloadsToday = 0;
let globalBytesToday = 0;

function resetDailyCounters() {
    downloadsPerIP.clear();
    globalDownloadsToday = 0;
    globalBytesToday = 0;
}
setInterval(resetDailyCounters, 24 * 3600_000).unref();

// Free space by deleting the oldest samples first instead of switching capture off
// for good once the folder is full. Files being written (temp_*) are never touched.
function pruneDownloadsDir(maxBytes, needBytes) {
    try {
        const files = fs.readdirSync(DOWNLOADS_DIR, { withFileTypes: true })
            .filter((e) => e.isFile() && !e.name.startsWith('temp_'))
            .map((e) => { const st = fs.statSync(path.join(DOWNLOADS_DIR, e.name)); return { name: e.name, size: st.size, mtime: st.mtimeMs }; })
            .sort((a, b) => a.mtime - b.mtime);
        let total = getDownloadsDirBytes();
        for (const f of files) {
            if (total + needBytes <= maxBytes) break;
            try { fs.unlinkSync(path.join(DOWNLOADS_DIR, f.name)); total -= f.size; } catch (_) {}
        }
        return total + needBytes <= maxBytes;
    } catch (_) {
        return false;
    }
}

function getDownloadsDirBytes() {
    try {
        let total = 0;
        for (const entry of fs.readdirSync(DOWNLOADS_DIR, { withFileTypes: true })) {
            if (entry.isFile()) total += fs.statSync(path.join(DOWNLOADS_DIR, entry.name)).size;
        }
        return total;
    } catch (_) {
        return Infinity; // cannot measure → treat as full
    }
}

// SSRF prevention: reject private/local IP ranges and internal hostnames
const PRIVATE_IP_REG = /^(localhost|127\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[0-1])\.\d+\.\d+|169\.254\.\d+\.\d+|fc00::|fe80::|::1|::|0:0:0:0:0:0:0:0|0\.0\.0\.0)$/i;

function parseIPv6(ip) {
    if (typeof ip !== 'string') return null;
    let clean = ip.toLowerCase().trim();
    if (clean.startsWith('[') && clean.endsWith(']')) {
        clean = clean.slice(1, -1);
    }
    
    let ipv4Part = null;
    const lastColon = clean.lastIndexOf(':');
    if (lastColon !== -1) {
        const potentialIpv4 = clean.substring(lastColon + 1);
        if (potentialIpv4.includes('.')) {
            const octets = potentialIpv4.split('.');
            if (octets.length === 4 && octets.every(o => {
                const n = Number(o);
                return !isNaN(n) && n >= 0 && n <= 255 && o.trim() !== '';
            })) {
                ipv4Part = potentialIpv4;
                if (lastColon > 0 && clean[lastColon - 1] === ':') {
                    clean = clean.substring(0, lastColon + 1);
                } else {
                    clean = clean.substring(0, lastColon);
                }
            } else {
                return null;
            }
        }
    }

    const expectedBlocks = ipv4Part ? 6 : 8;

    const doubleColons = clean.split('::');
    if (doubleColons.length > 2) return null;

    let blocks = [];
    if (doubleColons.length === 2) {
        const leftParts = doubleColons[0].split(':').filter(p => p !== '');
        const rightParts = doubleColons[1].split(':').filter(p => p !== '');
        const missingCount = expectedBlocks - (leftParts.length + rightParts.length);
        
        blocks = blocks.concat(leftParts.map(p => parseInt(p, 16)));
        for (let i = 0; i < missingCount; i++) {
            blocks.push(0);
        }
        blocks = blocks.concat(rightParts.map(p => parseInt(p, 16)));
    } else {
        const parts = clean.split(':');
        if (parts.length !== expectedBlocks) return null;
        blocks = parts.map(p => parseInt(p, 16));
    }

    if (blocks.some(isNaN)) return null;

    if (ipv4Part) {
        const ip4parts = ipv4Part.split('.').map(Number);
        blocks.push((ip4parts[0] << 8) + ip4parts[1]);
        blocks.push((ip4parts[2] << 8) + ip4parts[3]);
    }

    return blocks;
}

function convertIPv4Mapped(ip) {
    if (typeof ip !== 'string') return ip;
    const blocks = parseIPv6(ip);
    if (blocks) {
        const isMapped = (
            blocks[0] === 0 &&
            blocks[1] === 0 &&
            blocks[2] === 0 &&
            blocks[3] === 0 &&
            (
                (blocks[4] === 0 && blocks[5] === 0) || // compatible ::x.y.z.w
                (blocks[4] === 0 && blocks[5] === 0xffff) || // mapped ::ffff:x.y.z.w
                (blocks[4] === 0xffff && blocks[5] === 0) // translated ::ffff:0:x.y.z.w
            )
        );
        if (isMapped) {
            return `${blocks[6] >> 8}.${blocks[6] & 0xff}.${blocks[7] >> 8}.${blocks[7] & 0xff}`;
        }
    }
    return ip;
}

function isPrivateIP(ipAddress) {
    if (!ipAddress) return true;
    ipAddress = convertIPv4Mapped(ipAddress);

    if (!net.isIP(ipAddress)) return true; // block invalid IPs

    if (net.isIPv4(ipAddress)) {
        const parts = ipAddress.split('.').map(Number);
        const first = parts[0];
        const second = parts[1];

        // 127.0.0.0/8 (loopback)
        if (first === 127) return true;
        // 10.0.0.0/8 (private)
        if (first === 10) return true;
        // 192.168.0.0/16 (private)
        if (first === 192 && second === 168) return true;
        // 172.16.0.0/12 (private)
        if (first === 172 && (second >= 16 && second <= 31)) return true;
        // 169.254.0.0/16 (link-local)
        if (first === 169 && second === 254) return true;
        // 0.0.0.0/8 (local network)
        if (first === 0) return true;
        // 100.64.0.0/10 (carrier-grade NAT)
        if (first === 100 && second >= 64 && second <= 127) return true;
        // 198.18.0.0/15 (benchmark testing)
        if (first === 198 && second >= 18 && second <= 19) return true;
        // 192.0.2.0/24 (TEST-NET-1)
        if (first === 192 && second === 0 && parts[2] === 2) return true;
        // 198.51.100.0/24 (TEST-NET-2)
        if (first === 198 && second === 51 && parts[2] === 100) return true;
        // 203.0.113.0/24 (TEST-NET-3)
        if (first === 203 && second === 0 && parts[2] === 113) return true;
        // >= 224.0.0.0 (Class D/E multicast & reserved)
        if (first >= 224) return true;

        return false;
    }

    if (net.isIPv6(ipAddress)) {
        const blocks = parseIPv6(ipAddress);
        if (!blocks) return true; // block invalid formats

        // ::1 or ::
        const isLoopback = blocks.every(b => b === 0) || (blocks.slice(0, 7).every(b => b === 0) && blocks[7] === 1);
        if (isLoopback) return true;

        // fe80::/10 (link-local)
        if ((blocks[0] & 0xffc0) === 0xfe80) return true;

        // fc00::/7 (unique local address)
        if ((blocks[0] & 0xfe00) === 0xfc00) return true;

        // 64:ff9b::/96 (NAT64) and 2002::/16 (6to4) carry an IPv4 address inside:
        // judge them by that address, or a NAT64/6to4 gateway reaches 127.0.0.1 & co.
        const embeddedV4 = (hi, lo) => `${hi >> 8}.${hi & 0xff}.${lo >> 8}.${lo & 0xff}`;
        if (blocks[0] === 0x64 && blocks[1] === 0xff9b && blocks.slice(2, 6).every(b => b === 0)) {
            return isPrivateIP(embeddedV4(blocks[6], blocks[7]));
        }
        // 64:ff9b:1::/48 (local-use NAT64, RFC 8215): no public meaning, block outright.
        if (blocks[0] === 0x64 && blocks[1] === 0xff9b && blocks[2] === 1) return true;
        if (blocks[0] === 0x2002) {
            return isPrivateIP(embeddedV4(blocks[1], blocks[2]));
        }

        return false;
    }

    return true;
}

function ssrfSafeLookup(hostname, options, callback) {
    if (typeof options === 'function') {
        callback = options;
        options = {};
    }

    dns.lookup(hostname, options, (err, address, family) => {
        if (err) return callback(err);

        // Node >= 20 (autoSelectFamily) asks for `all: true` and expects an array back:
        // every returned address must be public.
        if (Array.isArray(address)) {
            if (address.length === 0 || address.some((a) => isPrivateIP(a.address))) {
                return callback(new Error('DNS lookup resolved to a private/local IP address (SSRF blocked)'));
            }
            return callback(null, address);
        }

        if (isPrivateIP(address)) {
            return callback(new Error('DNS lookup resolved to a private/local IP address (SSRF blocked)'));
        }

        callback(null, address, family);
    });
}

const httpAgent = new http.Agent({ lookup: ssrfSafeLookup });
const httpsAgent = new https.Agent({ lookup: ssrfSafeLookup });

/**
 * Pre-flight SSRF check for URLs whose host is already a literal IP.
 *
 * ssrfSafeLookup only runs inside the agent's DNS lookup, and Node skips the
 * lookup entirely when the host is an IP literal — so http://[::ffff:127.0.0.1]/
 * and http://0.0.0.0/ reached the socket completely unchecked. Verified: the
 * downloader fetched from loopback and forwarded the body to VirusTotal.
 *
 * Checking a literal here is safe from the DNS-rebinding TOCTOU that the
 * hostname path deliberately avoids: there is no name to re-resolve.
 *
 * @param {string} hostname - URL.hostname (IPv6 literals still bracketed)
 * @returns {boolean} true if this is a literal IP pointing somewhere private
 */
function isPrivateIPLiteral(hostname) {
    const host = hostname.startsWith('[') && hostname.endsWith(']')
        ? hostname.slice(1, -1)
        : hostname;
    if (!net.isIP(host)) return false;   // a name: leave it to ssrfSafeLookup
    return isPrivateIP(host);
}

function isPrivateTarget(hostname) {
    const cleanHost = hostname.startsWith('[') && hostname.endsWith(']')
        ? hostname.slice(1, -1)
        : hostname;

    if (PRIVATE_IP_REG.test(cleanHost)) return true;
    if (cleanHost.endsWith('.local') || cleanHost.endsWith('.internal')) return true;
    if (net.isIP(cleanHost) && isPrivateIP(cleanHost)) return true;
    return false;
}

/**
 * Parses input for http/https URLs
 */
function extractURLs(text) {
    // SEC: Limit input length before regex to prevent ReDoS on large attacker payloads
    const safeText = typeof text === 'string' ? text.substring(0, 10000) : '';
    const regex = /https?:\/\/[^\s'";\)\<\>\`]+/gi;
    return safeText.match(regex) || [];
}

/**
 * Downloads a file, saves it, hashes it, checks VT, and reports
 */
async function processDownload(urlString, ip, sourceProtocol = 'ssh') {
    let url;
    try {
        url = new URL(urlString);
    } catch (_) {
        return null;
    }

    // Literal private IPs are refused before touching any quota (re-checked per hop below)
    if (isPrivateIPLiteral(url.hostname)) {
        logger.error(`Malware download failed: Refusing to fetch a private/local IP literal (SSRF blocked): ${url.hostname} (${url.href})`, { protocol: sourceProtocol });
        return null;
    }

    const ipKey = normalizeIP(String(ip || ''));
    let skipReason = null;
    if ((downloadsPerIP.get(ipKey) || 0) >= MAX_DOWNLOADS_PER_IP_PER_DAY) {
        skipReason = `per-IP limit (${MAX_DOWNLOADS_PER_IP_PER_DAY}/day)`;
    } else if (activeDownloads >= MAX_CONCURRENT_DOWNLOADS) {
        skipReason = `${activeDownloads} downloads already running`;
    } else if (globalDownloadsToday >= limit('max_global_per_day', DEFAULT_MAX_GLOBAL_PER_DAY)) {
        skipReason = 'global daily download limit';
    } else if (globalBytesToday >= limit('max_bytes_per_day', DEFAULT_MAX_BYTES_PER_DAY)) {
        skipReason = 'global daily byte limit';
    } else {
        const dirCap = limit('max_dir_bytes', MAX_DOWNLOADS_DIR_BYTES);
        if (getDownloadsDirBytes() + MAX_DOWNLOAD_BYTES > dirCap && !pruneDownloadsDir(dirCap, MAX_DOWNLOAD_BYTES)) {
            skipReason = 'samples folder quota reached and nothing could be freed';
        }
    }
    if (skipReason) {
        logger.warn(`Malware download skipped (${skipReason}): ${url.href} (source IP: ${ip})`, { protocol: sourceProtocol });
        return null;
    }
    downloadsPerIP.set(ipKey, (downloadsPerIP.get(ipKey) || 0) + 1);
    globalDownloadsToday++;
    activeDownloads++;

    let currentUrl = url;
    let redirectCount = 0;
    const maxRedirects = 5;
    let response;

    logger.info(`Trapping malware download from ${url.href} (source IP: ${ip})`, { protocol: sourceProtocol });

    const tempFile = path.join(DOWNLOADS_DIR, `temp_${crypto.randomBytes(8).toString('hex')}`);
    const hash = crypto.createHash('sha256');
    let totalBytes = 0;
    const maxBytes = MAX_DOWNLOAD_BYTES;

    try {
        while (redirectCount <= maxRedirects) {
            // SSRF protection, two layers:
            //  - hostnames: ssrfSafeLookup in httpAgent/httpsAgent validates the
            //    resolved IP AFTER resolution, so a rebinding TOCTOU cannot slip
            //    past a pre-flight name check.
            //  - IP literals: Node skips the agent's lookup entirely for those,
            //    so they must be rejected here. Re-checked on every redirect hop,
            //    since Location can point straight at an internal address.
            if (isPrivateIPLiteral(currentUrl.hostname)) {
                throw new Error(`Refusing to fetch a private/local IP literal (SSRF blocked): ${currentUrl.hostname}`);
            }

            response = await axios({
                method: 'get',
                url: currentUrl.href,
                responseType: 'stream',
                timeout: 15000,
                headers: {
                    'User-Agent': 'Wget/1.21.1-3 (linux-gnu)'
                },
                maxRedirects: 0,
                validateStatus: (status) => status >= 200 && status < 400,
                httpAgent,
                httpsAgent
            });

            if (response.status >= 300 && response.status < 400) {
                const location = response.headers['location'];
                if (!location) {
                    throw new Error(`Redirect status ${response.status} returned without Location header`);
                }
                const nextUrl = new URL(location, currentUrl.href);
                // Every hop is a request from this host to a third party: it counts like a download
                // (per-IP and global), or one command would be a free relay of up to 6 requests.
                if ((downloadsPerIP.get(ipKey) || 0) >= MAX_DOWNLOADS_PER_IP_PER_DAY ||
                    globalDownloadsToday >= limit('max_global_per_day', DEFAULT_MAX_GLOBAL_PER_DAY)) {
                    response.data.destroy();
                    throw new Error('Redirect hop refused: download quota reached');
                }
                downloadsPerIP.set(ipKey, (downloadsPerIP.get(ipKey) || 0) + 1);
                globalDownloadsToday++;
                currentUrl = nextUrl;
                redirectCount++;
                logger.info(`Following redirect ${redirectCount}/${maxRedirects} to ${currentUrl.href}`, { protocol: sourceProtocol });
                response.data.destroy();
                continue;
            }

            break;
        }

        if (redirectCount > maxRedirects) {
            throw new Error('Too many redirects');
        }

        const filename = path.basename(currentUrl.pathname) || 'downloaded_file';
        const writer = fs.createWriteStream(tempFile);

        await new Promise((resolve, reject) => {
            const downloadTimeout = setTimeout(() => {
                response.data.destroy();
                writer.end();
                reject(new Error('Download timed out (overall limit of 20 seconds exceeded)'));
            }, 20000);

            let aborted = false;
            writer.on('error', (err) => {
                if (aborted) return;
                aborted = true;
                clearTimeout(downloadTimeout);
                response.data.destroy();
                reject(err);
            });

            response.data.on('data', (chunk) => {
                if (aborted) return;
                totalBytes += chunk.length;
                globalBytesToday += chunk.length;
                if (totalBytes > maxBytes) {
                    aborted = true;
                    clearTimeout(downloadTimeout);
                    response.data.destroy();
                    // Close the descriptor first; the catch below then removes the partial file
                    writer.destroy();
                    writer.once('close', () => reject(new Error('File exceeds maximum download size of 10MB')));
                    return;
                }
                hash.update(chunk);
                writer.write(chunk);
            });

            response.data.on('end', () => {
                clearTimeout(downloadTimeout);
                writer.end(resolve); // resolve on 'finish' so the file is complete before rename/read
            });

            response.data.on('error', (err) => {
                clearTimeout(downloadTimeout);
                writer.end();
                reject(err);
            });
        });

        const sha256 = hash.digest('hex');
        const finalPath = path.join(DOWNLOADS_DIR, sha256);

        // Rename temp file to its hash if it doesn't exist yet
        if (fs.existsSync(finalPath)) {
            fs.unlinkSync(tempFile); // Duplicate binary, delete temp
        } else {
            fs.renameSync(tempFile, finalPath);
        }

        logger.info(`Malware trapped! Saved to logs/downloads/${sha256} (${totalBytes} bytes)`, { protocol: sourceProtocol });

        // Scan contents of text scripts for nested downstream C2 URLs
        let c2Urls = [];
        if (totalBytes < 200000) {
            try {
                const fileContent = fs.readFileSync(finalPath, 'utf8');
                const potentialUrls = extractURLs(fileContent);
                for (const nestedUrlStr of potentialUrls) {
                    try {
                        const nestedUrl = new URL(nestedUrlStr);
                        if (!isPrivateTarget(nestedUrl.hostname) && nestedUrlStr !== url.href) {
                            c2Urls.push(nestedUrlStr);
                        }
                    } catch (_) {}
                }
            } catch (_) {}
        }
        if (c2Urls.length > 0) {
            logger.info(`Extracted ${c2Urls.length} downstream C2 URLs from payload`, { protocol: sourceProtocol });
        }

        // Query VirusTotal by hash
        let vtResult = null;
        const vtKey = process.env.VT_KEY;
        if (vtKey && vtKey !== 'your_key_here') {
            try {
                const vtResponse = await axios.get(`https://www.virustotal.com/api/v3/files/${sha256}`, {
                    headers: { 'x-apikey': vtKey },
                    timeout: 5000
                });
                const stats = vtResponse.data?.data?.attributes?.last_analysis_stats;
                if (stats) {
                    vtResult = {
                        malicious: stats.malicious || 0,
                        suspicious: stats.suspicious || 0,
                        undetected: stats.undetected || 0
                    };
                    logger.info(`VirusTotal result for ${sha256}: ${vtResult.malicious} malicious reports`, { protocol: sourceProtocol });
                }
            } catch (err) {
                if (err.response?.status === 404) {
                    logger.info(`VirusTotal: hash ${sha256} is unknown/new`, { protocol: sourceProtocol });
                    vtResult = { status: 'unknown_sample' };

                    // Auto-upload the binary sample if VT_UPLOAD_ENABLED is true
                    if (process.env.VT_UPLOAD_ENABLED === 'true') {
                        try {
                            logger.info(`VirusTotal: uploading new sample binary for ${sha256}...`, { protocol: sourceProtocol });
                            const fileBuffer = fs.readFileSync(finalPath);
                            const boundary = `----WebKitFormBoundary${crypto.randomBytes(16).toString('hex')}`;
                            const multipartBody = Buffer.concat([
                                Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${filename}"\r\nContent-Type: application/octet-stream\r\n\r\n`),
                                fileBuffer,
                                Buffer.from(`\r\n--${boundary}--\r\n`)
                            ]);
                            await axios.post('https://www.virustotal.com/api/v3/files', multipartBody, {
                                headers: {
                                    'x-apikey': vtKey,
                                    'Content-Type': `multipart/form-data; boundary=${boundary}`
                                },
                                timeout: 15000
                            });
                            logger.info(`VirusTotal: upload complete for sample ${sha256}`, { protocol: sourceProtocol });
                            vtResult.status = 'uploaded_for_analysis';
                        } catch (uploadErr) {
                            logger.error(`VirusTotal upload failed: ${uploadErr.message}`, { protocol: sourceProtocol });
                        }
                    }
                } else {
                    logger.error(`VirusTotal API error: ${err.message}`, { protocol: sourceProtocol });
                }
            }
        }

        // Send Telegram alert. Attacker-controlled text (URL, C2 list) goes in a JSON body,
        // never in the URL, and is HTML-escaped for parse_mode HTML.
        const telegramToken = process.env.TELEGRAM_TOKEN;
        const telegramChat  = process.env.TELEGRAM_CHAT;
        if (telegramToken && telegramChat) {
            try {
                const esc = (v) => String(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
                let text = `⚠️ <b>[HoneyAI - Malware Trapped]</b>\n` +
                           `• <b>Origin IP:</b> <code>${esc(ip)}</code>\n` +
                           `• <b>Protocol:</b> <code>${esc(sourceProtocol.toUpperCase())}</code>\n` +
                           `• <b>Source URL:</b> <code>${esc(url.href.substring(0, 500))}</code>\n` +
                           `• <b>SHA256:</b> <code>${esc(sha256)}</code>\n` +
                           `• <b>Size:</b> <code>${totalBytes} bytes</code>\n`;

                if (vtResult) {
                    if (vtResult.status) {
                        text += `• <b>VirusTotal:</b> <code>Unknown / ${esc(vtResult.status)}</code>\n`;
                    } else {
                        text += `• <b>VirusTotal:</b> <code>${vtResult.malicious} malicious / ${vtResult.suspicious} suspicious</code>\n`;
                    }
                } else {
                    text += `• <b>VirusTotal:</b> <code>Not checked</code>\n`;
                }

                if (c2Urls.length > 0) {
                    // Telegram caps a message at 4096 chars: list whole <code> items while they fit
                    const shown = [];
                    let len = text.length + 40;
                    for (const u of c2Urls) {
                        const item = `<code>${esc(String(u).substring(0, 200))}</code>`;
                        if (len + item.length + 2 > 3800) break;
                        shown.push(item);
                        len += item.length + 2;
                    }
                    const more = c2Urls.length - shown.length;
                    text += `• <b>Downstream C2:</b> ${shown.join(', ')}${more > 0 ? ` … and ${more} more` : ''}\n`;
                }

                await axios.post(`https://api.telegram.org/bot${telegramToken}/sendMessage`, {
                    chat_id: telegramChat,
                    text,
                    parse_mode: 'HTML',
                    disable_web_page_preview: true
                }, { timeout: 10000 });
            } catch (err) {
                logger.error(`Failed to send Telegram alert: ${err.message}`);
            }
        }

        // Log the download event
        logEvent({
            protocol: sourceProtocol,
            ip,
            event_type: 'malware_download',
            url: url.href,
            filename,
            sha256,
            file_size: totalBytes,
            vt_result: vtResult,
            c2_urls: c2Urls
        });

        return { filename, size: totalBytes, sha256, url: url.href };

    } catch (err) {
        if (fs.existsSync(tempFile)) {
            try { fs.unlinkSync(tempFile); } catch (_) {}
        }
        logger.error(`Malware download failed: ${err.message} (${url.href})`, { protocol: sourceProtocol });
        return null;
    } finally {
        activeDownloads--;
    }
}

/**
 * Simulates a realistic Wget or Curl CLI output
 */
function getFakeCLIOutput(urlStr, filename, size, downloadSeconds = 1.2) {
    let host = 'example.com';
    let ip = '93.184.216.34';
    try {
        const u = new URL(urlStr);
        host = u.hostname;
    } catch (_) {}

    const timestamp = new Date().toISOString().replace('T', ' ').substring(0, 19);
    const sizeFormatted = size.toLocaleString();
    const sizeKB = (size / 1024).toFixed(1);
    const speed = (size / (1024 * 1024 * downloadSeconds)).toFixed(2);

    return `--${timestamp}--  ${urlStr}\r\n` +
           `Resolving ${host} (${host})... ${ip}\r\n` +
           `Connecting to ${host} (${host})|${ip}|:80... connected.\r\n` +
           `HTTP request sent, awaiting response... 200 OK\r\n` +
           `Length: ${size} (${sizeKB}K) [application/octet-stream]\r\n` +
           `Saving to: '${filename}'\r\n\r\n` +
           `     0K .......... .......... .......... .......... ..........  5%\r\n` +
           `    50K .......... .......... .......... .......... .......... 10%\r\n` +
           `   100K .......... .......... .......... .......... .......... 15%\r\n` +
           `   150K .......... .......... .......... .......... .......... 50%\r\n` +
           `   100% [==================================================>] 100%\r\n\r\n` +
           `${timestamp} (${speed} MB/s) - '${filename}' saved [${size}/${size}]`;
}

module.exports = {
    extractURLs,
    processDownload,
    getFakeCLIOutput,
    isPrivateIP,
    convertIPv4Mapped,
    _resetDailyCounters: resetDailyCounters
};
