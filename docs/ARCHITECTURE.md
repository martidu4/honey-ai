# Architecture

## Overview

HoneyAI is a **single Node.js process** that runs the listeners of the 14 supported protocols that are enabled in `config.yaml`, an AI engine, a reporter, and an active defense system. Everything shares one event loop — no microservices, no containers needed (though Docker is supported).

```
┌─────────────────────────────────────────────────┐
│                   server.js                      │
│  (Entry point — loads config, starts protocols)  │
├──────────┬──────────┬───────────┬───────────────┤
│ HTTP     │ SSH      │ TCP       │ UDP           │
│ :8081    │ :2222    │ FTP :2121 │ SNMP* :161    │
│ Express  │ ssh2     │ Telnet    │               │
│ MCP      │ Tarpit*  │ SMTP      │               │
│ :8000    │ :2200    │ MySQL     │               │
│          │          │ Redis     │               │
│          │          │ Git       │               │
│          │          │ VNC       │               │
│          │          │ RDP       │               │
│          │          │ MSSQL*    │               │
│          │          │ HTTPProxy*│               │
├──────────┴──────────┴───────────┴───────────────┤
│                  Core Modules                    │
│  ┌────────┐ ┌──────────┐ ┌─────────┐ ┌───────┐ │
│  │ AI     │ │ Reporter │ │ Traps   │ │ Back- │ │
│  │ Engine │ │ (4 APIs) │ │ (bombs, │ │ fire  │ │
│  │ Ollama │ │ +Telegram│ │ mazes)  │ │ scan* │ │
│  └────────┘ └──────────┘ └─────────┘ └───────┘ │
│  ┌────────┐ ┌──────────┐ ┌─────────┐ ┌───────┐ │
│  │ Config │ │ Logger   │ │ Jitter  │ │ Down- │ │
│  │ YAML   │ │ JSON-L   │ │ timing  │ │loader │ │
│  └────────┘ └──────────┘ └─────────┘ └───────┘ │
└─────────────────────────────────────────────────┘
* off by default
```

## Request Flow

1. **Attacker connects** to a protocol port
2. **Protocol handler** parses the wire protocol (SSH handshake, HTTP request, TCP banner, etc.)
3. **Rate limiter** checks per-IP request count (HTTP: 30/min)
4. **Static interceptors** check if the request matches a known pattern (SQLi, LFI, config files)
   - If match → return hardcoded realistic response (no AI needed, instant)
5. **AI Engine** is called for unknown/complex requests
   - Input is sanitized and wrapped in XML tags
   - Per-protocol system prompt selects the persona (Apache, Bash, vsFTPd, etc.)
   - Dynamic persona switching (Cisco, Windows, WordPress, Kubernetes) based on command content
   - Output is validated against 62 identity leak patterns in 21 languages
6. **Logger** writes a JSON-L event to `logs/events.json`
7. **Reporter** sends the IP to the platforms that have a key: AbuseIPDB, OTX, DShield, Blocklist.de (async, parallel, once per IP and cooldown). SNMP and port-scan sources are never sent, because the source IP can be spoofed
8. **Telegram** alert, if enabled
9. **Backfire** port-scans the attacker's IP back. Off by default, and only after certain traps (see [TRAPS.md](TRAPS.md))

## File Structure

```
server.js              → Entry point, .env loader, protocol orchestrator
core/
  config.js            → YAML config loader, environment overrides
  logger.js            → Winston JSON-L logger
  reporter.js          → Threat intelligence reporting (4 platforms + VT)
  shodan.js            → Passive attacker lookup (Shodan InternetDB)
  backfire.js          → Reverse port scanner for attackers (off by default)
  traps.js             → GZIP bombs, web mazes, tarpits, fingerprinting
  jitter.js            → Anti-timing-fingerprint delay utility
  downloader.js        → Malware capture from attacker payloads
  fileReader.js        → Reads the last lines of large log files
  hostProfile.js       → Shared fake identity (hostname, kernel, uptime)
  limits.js            → Per-IP connection and event limits
  utils.js             → Shared helpers
protocols/
  http.js              → Express-based HTTP honeypot
  ssh.js               → ssh2-based SSH honeypot + Endlessh tarpit
  tcp.js               → Multi-protocol TCP (FTP, Telnet, SMTP, MySQL, Redis, Git, VNC, RDP)
  mssql.js             → MSSQL TDS protocol honeypot
  snmp.js              → SNMP v1/v2c UDP agent honeypot
  httpproxy.js         → HTTP proxy (fake Squid, denies every request)
  mcp.js               → Decoy MCP server
  samba.js             → SMB detection via Samba log monitoring
  portscan.js          → Port scan detection via syslog
ai/
  engine.js            → LLM interface (Ollama/OpenAI), prompt injection defense
honeyfs/               → Canary filesystem (fake credentials, keys, configs)
```

## Configuration

Two files, both gitignored:

1. **`config.yaml`** — Main configuration (protocols, ports, AI settings). If it is missing, `config.example.yaml` is used
2. **`.env`** — API keys and secrets. Environment variables win over `config.yaml`

The `.env` parser is built into `server.js` — it reads key=value pairs, strips quotes, and injects into `process.env`. This avoids requiring `dotenv` as a dependency.

## Memory Management

All caches are bounded with eviction policies:
- **Reporter cache**: 10,000 IPs max, pruned hourly, persisted to disk
- **Backfire scan cache**: 1,000 IPs max, 24h cooldown, pruned every 6h
- **Rate limiter**: Cleared every 60s
- **Connection tracking**: Global `activeConnections` object per protocol
