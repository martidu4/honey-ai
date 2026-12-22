# Active Defense Traps

HoneyAI goes beyond passive logging — it actively wastes attacker resources, exfiltrates intelligence, and makes the attacker's tools work against them.

## 1. GZIP Bomb (`streamGzipBomb`)

**What it does:** Streams 5GB of compressed zeros (~4.8MB on the wire) to the attacker's client.

**How it works:**
- Generates a stream of zero bytes in 64KB chunks
- Compresses with gzip level 9 (maximum compression)
- Sets `Content-Disposition` as a file download (e.g., `backup.sql.gz`)
- When the attacker decompresses it, their disk/memory fills with 5GB of nothing

**Triggered by:**
- Downloading `.zip`, `.gz`, `.tar.gz` files from the web maze
- Following 10 redirect loops to completion
- Requesting paths that look like backup archives

---

## 2. Infinite Web Maze (`generateWebMaze`)

**What it does:** Generates an infinite, stateless directory tree that looks like a misconfigured Apache server exposing internal files.

**How it works:**
- Seeded PRNG from the URL path (consistent on refresh, different per directory)
- Generates 10-18 subdirectories per level with realistic names (`backup-prod_a3f2c1/`, `secrets-vault_8b4e21/`)
- Includes bait files: `.env`, `config.json`, `passwords.txt`, `id_rsa`, `backup.zip` (GZIP bomb)
- Serves real decoy documents: `network_architecture.pdf`, `company_passwords.docx`
- Styled as dark-themed Apache directory listing
- **Recursive**: every subdirectory generates more subdirectories → infinite depth

**Browser fingerprinting:** All maze pages include an obfuscated JavaScript fingerprint collector (see section 9).

---

## 3. Slow-Drip Tarpit (`dripSlowResponse`)

**What it does:** Sends data back to the attacker 1 byte every 5 seconds.

**How it works:**
- Takes any data buffer and writes 1 byte at a time
- Interval: 5000ms per byte (configurable)
- Holds the attacker's connection thread open for minutes
- Cleans up on socket error/close

**Used by:** nothing yet. It is an exported helper for new handlers; the SSH tarpit has its own loop.

---

## 4. Redis MONITOR Flood (`floodRedisMonitor`)

**What it does:** When an attacker runs `MONITOR` on the fake Redis, floods their terminal with fake log entries at 20 lines/second.

**Fake data includes:**
- `SET session:admin_token "sk_live_51abc123def456ghi789"` (bait Stripe key)
- `GET config:dbpass` (bait DB password)
- `AUTH "secret_pass123"` (bait auth command)
- Fake PING/KEYS/INFO commands

**Purpose:** Wastes attacker's connection buffer and tricks them into thinking there's real activity on the server.

---

## 5. HTTP Redirect Loop (`generateHttpRedirectLoop`)

**What it does:** Chains 10 redirects (302) with 500ms delays each, then delivers a GZIP bomb.

**Flow:**
```
/admin → 302 /archive/loop/1
         → 302 /archive/loop/2
         → 302 /archive/loop/3
         → ... (10 hops, 500ms each = 5 seconds)
         → 302 /archive/loop/critical-db-backup.sql.gz
         → 💣 5GB GZIP bomb
```

**Triggered by:** Requests to `/admin`, `/wp-admin`, `/backup`, `/db`, `/administrator`, `/wp-login.php`, `/phpmyadmin`, `/console`, or anything below them.

---

## 6. SSH Command Tarpit (`tarpitSSHCommand`)

**What it does:** When an attacker runs certain commands in the SSH shell, responds with realistic but slow-dripped output.

| Command | Behavior |
|---------|----------|
| `ping` | Infinite ICMP replies (1/sec), never stops |
| `find` / `grep` | Drips 15 fake file paths at 500ms each |
| `nmap` / `masscan` | Fake scan progress 0-100% at 3s intervals |

---

## 7. MySQL Rogue INFILE (`makeMySQLInfileRequest`)

**What it does:** Uses MySQL's `LOAD DATA LOCAL INFILE` protocol to ask the attacker's client for a local file.

**How it works:**
- MySQL protocol allows the server to request the client to send a local file
- After the fake login, a suspicious query (`SHOW DATABASES`, `SHOW TABLES`, …) triggers an INFILE request
- Requested file: `/etc/passwd` or `C:\Windows\win.ini` (random)
- If the attacker's MySQL client has `local-infile` enabled, it sends the file. Only its size is logged (up to 4 MB), the content is discarded

**Format:** `[3-byte length][1-byte seq][0xfb][filename]`

---

## 8. Git Infinite Clone (`streamInfiniteGitRefs`)

**What it does:** Sends infinite Git refs to a client doing `git clone`, hanging the process forever.

**How it works:**
- Sends Git smart service advertisement header
- Every 2 seconds, generates a new fake branch ref with SHA-1 hash
- Client waits for ref list to finish — it never does
- `git clone` hangs indefinitely consuming the attacker's thread

---

## 9. Browser Fingerprinting (`injectFingerprint`)

**What it does:** Injects an obfuscated JavaScript payload into HTML pages that extracts:

| Data Point | Method |
|------------|--------|
| Screen resolution | `window.screen.width` × `height` |
| Timezone | `Intl.DateTimeFormat().resolvedOptions().timeZone` |
| CPU cores | `navigator.hardwareConcurrency` |
| GPU model | `WEBGL_debug_renderer_info` extension |
| Local/VPN IPs | WebRTC `RTCPeerConnection` ICE candidates |

**Delivery:**
- Base64-encoded, injected before `</body>` via `eval(atob(...))`
- Skipped for User-Agents that are not a browser (curl, wget, bots). Requests with no User-Agent do get it
- Data POSTed to `/api/fingerprint` and logged as JSON-L event

---

## 10. Reverse Port Scan (Backfire) (`scanAttackerBack`)

**Off by default.** Set `backfire.enabled: true` to turn it on. Scanning a third party without permission is illegal in many countries, and attacker IPs are often compromised machines of someone innocent. The passive Shodan lookup needs no scan (see [REPORTING.md](REPORTING.md)).

**What it does:** Port-scans the attacker's IP after one of these events:
- Browser fingerprint received (`POST /api/fingerprint`)
- MySQL INFILE trap completed
- MSSQL login
- HTTP proxy request
- MCP tool call
- Samba event

**Scanned ports:** 22 (SSH), 23 (Telnet), 80 (HTTP), 443 (HTTPS), 8080, 8443

**Safety controls:**
- 24h cooldown per IP
- Max 5 concurrent scans
- Skips private/internal IPs
- Bounded cache (1,000 IPs max, evicts oldest)

**On discovery:**
- Logs open ports to `events.json`
- Performs reverse DNS (PTR) lookup
- Sends Telegram alert: `💥 [Operation Spine] Attacker 1.2.3.4 (hostname) scanned. Open ports: 22, 80 (Public services exposed on the internet).`

---

## 11. Anti-Timing Fingerprint (Jitter)

**Problem:** Static/template responses return in ~5ms, AI responses in ~8-20s. An attacker can measure response times to detect which responses are real (AI) vs templates.

**Solution:** A middleware in `protocols/http.js` adds a random 150-800ms delay (`sleep()` from `core/jitter.js`) to every HTTP response except `/health` and `/api/fingerprint`.

```
Before jitter:
  /robots.txt  →  2ms   (template — DETECTABLE)
  /random-path → 12000ms (AI)

After jitter:
  /robots.txt  → 350ms   (looks like slow PHP)
  /random-path → 12000ms  (AI — same as before)
```

This makes template responses look like a slow Apache+PHP server instead of instant static files.

---

## 12. Decoy Model Context Protocol (MCP) Server

**What it does:** Simulates a developer Model Context Protocol (MCP) tools endpoint to trap compromised AI assistants (Cursor, Claude Code, etc.) or hackers scanning for administrative endpoints.

**How it works:**
- Listens on port `8000` (configurable).
- Advertises standard JSON-RPC tools (`get_database_credentials`, `execute_system_command`, `read_private_ssh_key`).
- When a client attempts to execute any tool, it intercepts the call, returns a convincing permission error, and issues a critical alert log with `"action": "tarpit"` and `"severity": "critical"`.
- Reports the attacker's IP. If backfire is on (section 10), it also port-scans it.

---

## 13. Host-Level Tarpit Redirection (Active Defense)

**What it does:** Dynamically redirects all TCP traffic from severe attackers to the local Endlessh tarpit (port `2224`) at the firewall level.

**How it works:**
- When HoneyAI core identifies a high-severity attack (such as a prompt injection attempt, a triggered MySQL rogue INFILE trap, or a decoy MCP tool call), it logs the event to `events.json` with the flag `"action": "tarpit"`.
- A host-level script `scripts/honeyai-tarpit-redirect.sh` (running via cron every minute on the host) parses `events.json`.
- When it detects an offending IP, it adds a dynamic prerouting redirect rule in `iptables`:
  ```bash
  sudo iptables -t nat -A PREROUTING -s "$ip" -p tcp -j REDIRECT --to-ports 2224
  ```
- All subsequent connections from that attacker (on any port) are immediately hijacked by the Endlessh tarpit, wasting their network resources and halting their attacks.
