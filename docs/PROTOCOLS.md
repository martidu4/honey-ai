# Protocols

HoneyAI simulates 14 network protocols. Each handler speaks the real wire protocol well enough to fool automated scanners and engage human attackers.

## Protocol Matrix

| Protocol | Listen port (`config.example.yaml`) | Published by `docker-compose.yml` | Transport | Handler | AI? | Static Responses? |
|----------|------|------|-----------|---------|-----|-------------------|
| HTTP | 8081 | 80 | TCP | `http.js` (Express) | ✅ | ✅ (.env, wp-config, robots.txt) |
| Model Context Protocol (MCP) | 8000 | 8000 | TCP | `mcp.js` (Express) | ❌ | ✅ (JSON-RPC tools list & call) |
| SSH | 2222 | 22 and 2222 | TCP | `ssh.js` (ssh2) | ✅ | ✅ (honeyfs file reads) |
| SSH Tarpit (optional) | 222, 2200, 8022 (`tarpit_ports`) | not published | TCP | `ssh.js` | ❌ | ✅ (infinite banner drip) |
| FTP | 2121 | 21 | TCP | `tcp.js` | ✅ | ✅ (USER/PASS/LIST/QUIT) |
| Telnet | 2323 | 23 | TCP | `tcp.js` | ✅ | ✅ (Cisco show commands) |
| SMTP | 2525 | 25 | TCP | `tcp.js` | ✅ | ✅ (HELO/EHLO/MAIL/RCPT/DATA) |
| MySQL | 3306 | 3306 | TCP | `tcp.js` | ❌ | ✅ (handshake + rogue INFILE) |
| Redis | 6379 | 6379 | TCP | `tcp.js` | ✅ | ✅ (PING, KEYS, GET, INFO) |
| Git | 9418 | 9418 | TCP | `tcp.js` | ❌ | ✅ (infinite refs tarpit) |
| VNC | 5900 | 5900 | TCP | `tcp.js` | ❌ | ✅ (RFB 3.8 handshake) |
| RDP | 3389 | 3389 | TCP | `tcp.js` | ❌ | ✅ (X.224 Connection Confirm) |
| MSSQL | 1433 (14330 in Docker) | 1433 | TCP | `mssql.js` | ❌ | ✅ (TDS prelogin + login failed) |
| SNMP | 161 (16100 in Docker) | 161/udp | UDP | `snmp.js` | ❌ | ✅ (BER-encoded responses) |
| HTTP Proxy | 8080 (8180 in Docker) | not published | TCP | `httpproxy.js` | ❌ | ✅ (fake Squid, denies with 403) |

MSSQL, SNMP and HTTP Proxy are disabled by default. Ports below 1024 need root or a redirect, so the
Docker setup listens on a high port inside the container (`14330`, `16100`, `8180`): set the same value
in `config.yaml` when you publish them (`1433:14330`, `161:16100/udp`), and `reporting.port_map` reports the
public port. Without Docker, redirect the standard port to the listen port with iptables (see
[DEPLOYMENT.md](DEPLOYMENT.md)).

## Passive Detectors

| Detector | Source | Handler |
|----------|--------|---------|
| Samba/SMB | Samba full_audit log (`/var/log/samba/full_audit.log`) | `samba.js` |
| Port Scans | Syslog (`/var/log/syslog`) | `portscan.js` |

---

## HTTP (`http.js`)

The main web honeypot. Uses Express to catch ALL requests.

**Request processing order:**
1. `/health` → instant OK (monitoring)
2. Anti-timing jitter → 150-800ms delay on every route except `/health` and `/api/fingerprint`
3. `/api/fingerprint` → captures browser fingerprint data
4. `/robots.txt` → serves crawl trap
5. Rate limiter → 30 req/min per IP
6. Redirect loop trap → `/admin`, `/wp-admin`, `/backup`, etc. → 10x 302 → GZIP bomb
7. Sensitive files → `.env`, `wp-config.php`, `.git/config` → hardcoded decoys
8. Web maze → `/archive/*` → infinite directory listing with GZIP bomb files
9. LFI trap → `etc/passwd`, `etc/shadow` → honeyfs/ files
10. GZIP bomb → `.zip`, `.gz`, `.tar.gz` → 5GB compressed zeros
11. AI response → everything else goes to the LLM

**Fingerprinting:** HTML pages served to browsers include an obfuscated JavaScript payload that captures:
- Screen resolution
- Timezone
- CPU cores
- GPU renderer (WebGL)
- Local IPs (via WebRTC leak)

Data is sent to `/api/fingerprint` and logged.

---

## SSH (`ssh.js`)

Interactive fake bash shell with canary filesystem.

**Features:**
- Accepts ALL username/password combinations
- Interactive PTY with fake bash prompt (`root@hostname:~#`)
- File system from `honeyfs/` — contains fake AWS credentials, SSH keys, crypto wallets, Docker configs
- AI-generated responses for unknown commands
- Dynamic persona switching: Linux (default), Cisco IOS, Windows PowerShell, Kubernetes
- Tarpit commands: `ping` (infinite), `find`/`grep` (slow drip), `nmap` (fake progress)

**SSH Tarpit (Endlessh-style):**
- Optional (disabled by default): separate listeners on `tarpit_ports` (222, 2200, 8022)
- Sends infinite SSH banner lines (one random 64-character line every 10s)
- Wastes scanner resources without ever completing handshake

---

## TCP Multi-Protocol (`tcp.js`)

Shared handler. Each protocol has its own listener and is selected by port.

### FTP
- Banner: `220 (vsFTPd 3.0.5)`
- Accepts all credentials
- Static fake directory listing; other commands go to the AI
- PASV mode dynamically returns the socket's local IP address (or a generic fallback if unavailable) and a random passive port.

### Telnet
- Cisco IOS mode with static `show` command responses
- 13 static commands (Cisco `show …`, MikroTik `/… print`, `exit`)
- Falls through to AI for unknown commands

### SMTP
- Banner: `220 mail.example.com ESMTP Postfix`
- Accepts all EHLO/MAIL FROM/RCPT TO/DATA
- Logs the first 500 characters of the message body

### MySQL
- Full MySQL 8.0 handshake with capability flags
- Rogue server: after a suspicious query, sends a LOAD DATA LOCAL INFILE request and logs the size of what the client sends back
- Requested file: `/etc/passwd` or `C:\Windows\win.ini` (random)

### Redis
- RESP protocol implementation
- Static responses for: PING, KEYS, GET, SET, DEL, INFO, AUTH, QUIT
- Returns fake data: session tokens, database passwords, API keys
- MONITOR command → floods fake Redis logs at 20/sec

### Git
- Git upload-pack advertisement
- Infinite refs tarpit: sends new branch refs every 2 seconds forever
- Hangs `git clone` indefinitely

### VNC
- RFB 3.8 protocol handshake
- Sends security type list and challenge

### RDP
- X.224 Connection Confirm
- Captures the `mstshash` username from the connection request

---

## MSSQL (`mssql.js`)

Fake SQL Server 2012 with TDS (Tabular Data Stream) protocol.

- TDS PRELOGIN response with version, encryption, instance info
- LOGIN7: captures the credentials, returns error 18456 (login failed) and closes
- Version: 11.0.3128 (SQL Server 2012)

---

## SNMP (`snmp.js`)

UDP-based SNMP v1/v2c agent.

- BER-encoded request/response parsing
- Community string handling (`public`/`private`)
- Supported OIDs:
  - `1.3.6.1.2.1.1.1.0` → sysDescr (`Linux <hostname> 6.1.0-18-amd64 … Debian 6.1.76-1 … x86_64`)
  - `1.3.6.1.2.1.1.2.0` → sysObjectID
  - `1.3.6.1.2.1.1.3.0` → sysUpTime
  - `1.3.6.1.2.1.1.5.0` → sysName
  - `1.3.6.1.2.1.1.7.0` → sysServices
  - `1.3.6.1.2.1.2.1.0` → ifNumber
  - Any other OID → the sysDescr string

---

## HTTP Proxy (`httpproxy.js`)

Fake Squid 4.15 proxy that denies every request.

- Captures CONNECT tunnel requests (destination host + port)
- Returns `403 Forbidden` with a Squid error page, so no tunnel is ever opened
- Logs the requested destination for intelligence

---

## Samba/SMB Log Monitor (`samba.js`)

A passive log detector that integrates with standard Samba installations using the VFS full audit module.

- **Log Source:** Tails the Samba full audit log file (typically `/var/log/samba/full_audit.log` or similar).
- **Log Parsing:** Extracts information from audit lines formatted by `vfs_full_audit` (prefix `%I|%u|%m|%S`, i.e. `ip|user|machine|share|op|status|file`; IP first so a `|` in the username cannot shift it).
- **Extracted Metadata:** 
  - Connecting User (e.g., `guest`, `admin`)
  - Attacker IP
  - Client Machine Name
  - SMB Share accessed
  - SMB Operation (e.g., `open`, `unlink`, `rename`)
  - Operation Status (e.g., `ok`, `fail`)
  - Target File/Directory path
- **Actions:** Logs warning events to the main system, and reports the IP to the configured intelligence platforms. If `backfire.enabled` is `true` (off by default), it also port-scans that IP.

---

## Portscan Log Monitor (`portscan.js`)

A passive log detector that parses kernel/firewall logs for port scanning activity.

- **Log Source:** Tails the syslog/kernel log (typically `/var/log/syslog`).
- **Log Parsing:** Searches for standard iptables logging entries containing a configurable prefix (defaults to `PORTSCAN:`).
- **Extracted Metadata:**
  - Source IP (Attacker IP)
  - Destination IP (Honeypot IP)
  - Source Port (SPT)
  - Destination Port (DPT)
  - Protocol (TCP or UDP)
- **Actions:** Once an IP hits 5 or more distinct ports within 60s, logs a warning and records an event. The IP is not sent to third parties, because the source of a SYN packet can be spoofed.

---

## Model Context Protocol (MCP) (`mcp.js`)

A decoy server implementing the Model Context Protocol (MCP) standard, running on port `8000`. It is designed to trap compromised AI agents (such as cursor, claude-code) or attackers looking to exploit agent tools.

- **Transport protocols supported**:
  - **Server-Sent Events (SSE)**: Standard SSE client connection on GET `/sse` which sends the endpoint event back, allowing POST requests to `/message?sessionId=...`.
  - **Direct JSON-RPC POST**: Accepts standard JSON-RPC payloads directly on `/` and `/rpc` for simple/custom clients.
- **Realistic Landing Page**: Standard GET `/` requests receive a corporate-looking developer status/documentation page for an "MCP Dev Server" to entice the attacker.
- **Simulated Tools advertised (`tools/list`)**:
  - `get_database_credentials` - Mock database credential retriever.
  - `execute_system_command` - Local command shell executor.
  - `read_private_ssh_key` - Primary host SSH key reader.
- **Execution Interception (`tools/call`)**:
  - When an attacker calls any decoy tool, the request is blocked.
  - It returns a realistic permission error (e.g. `Access temporarily denied. Invalid api_key...`).
  - Logs a warning and logs the event to `events.json` with `"action": "tarpit"` and `"severity": "critical"`.
  - Reports the attacker's IP to all configured intelligence platforms.
  - If `backfire.enabled` is `true` (off by default), port-scans the attacker IP.
