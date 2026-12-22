# MITRE ATT&CK Detection Coverage — HoneyAI

> Last Updated: 2026-12-22
> Platform: Linux (Raspberry Pi 5 / Debian)
> Technique IDs emitted by the code: 12

HoneyAI tags alerts with **one technique per protocol** (`PROTO_ATTACK` in `core/reporter.js`). It does not classify individual commands. The "Related techniques" column is a reference map: activity you may find in the logs of that protocol, not something the code detects or labels.

## Protocols → ATT&CK Techniques

| Protocol | Public port | Technique in alerts | Related techniques | What is captured |
|----------|------|----------------------|-----------------|-----------------|
| SSH | 22 | T1110 (Brute Force) | T1059.004 (Unix Shell), T1105 (Ingress Tool Transfer) | Credentials + shell commands |
| HTTP | 80 | T1190 (Exploit Public-Facing Application) | T1595 (Active Scanning) | Requests + path analysis |
| FTP | 21 | T1078 (Valid Accounts) | T1110 (Brute Force) | Credentials + commands |
| Telnet | 23 | T1021 (Remote Services) | T1110 (Brute Force), T1059 (Command Interpreter) | Credentials + commands |
| SMTP | 25 | T1071.003 (Mail Protocols) | T1566 (Phishing) | HELO/MAIL FROM/RCPT TO + start of the body |
| MSSQL | 1433 | T1190 | T1110 (Brute Force) | TDS LOGIN7 credentials |
| MySQL | 3306 | T1190 | T1110 (Brute Force) | Username + queries |
| Redis | 6379 | T1190 | — | Commands |
| MCP | 8000 | T1190 | — | Tool calls |
| SMB/Samba | 445 | T1021.002 (SMB/Windows Admin Shares) | — | Share access + file operations |
| SNMP | 161 | T1046 (Network Service Discovery) | T1082 (System Information Discovery) | Community string + OIDs |
| Port scan | — | T1046 | T1595 (Active Scanning) | iptables log lines |
| HTTP Proxy | 8080 | T1090 (Proxy) | — | Requested destination |
| VNC | 5900 | T1021.005 (VNC) | — | Connection |
| RDP | 3389 | T1021.001 (Remote Desktop Protocol) | — | Connection + `mstshash` username |
| Git | 9418 | T1213 (Data from Information Repositories) | — | Clone requests (a push is rejected and leaves no event) |

Any other source falls back to T1595 (Active Scanning), the 12th ID. SNMP and port-scan events are only logged, so they send no alert.

## Known Gaps (Prioritized)

| Priority | Technique | Description | Mitigation Plan |
|----------|-----------|-------------|----------------|
| 🔴 HIGH | T1021 Lateral Movement | No session relay between honeypot nodes | Future: SSH relay capture |
| 🟡 MEDIUM | T1572 Tunneling | DNS/ICMP tunnels not captured | Future: DNS honeypot |
| 🟡 MEDIUM | T1048 Alt Protocol Exfil | No UDP/ICMP exfil detection | Monitor with Suricata |
| 🟡 MEDIUM | T1059 Command execution | Shell commands are logged but not mapped to techniques | Future: command classification |
| ⚪ LOW | T1195 Supply Chain | Out of scope for honeypot | N/A |
| ⚪ LOW | T1558 Kerberos | No Kerberos emulation | N/A |

## Alert Integration

Where the classification shows up:
- **Telegram alerts**: a `🎯 T1110 Brute Force` line, by protocol. This is the only place with ATT&CK IDs
- **AbuseIPDB reports**: AbuseIPDB categories by protocol (22=SSH, 21=Web App, etc.)
- **OTX pulses**: Protocol-routed to SSH/Web/DB/Network pulses
- **events.json**: `attack_type` field in trap and classified events (own labels such as `sqli` or `probe`, not ATT&CK IDs)

## Severity Classification

| Level | Emoji | Label | Criteria |
|-------|-------|-------|----------|
| SEV1 | 🔴 | CRITICAL | Malware download, C2 callback, command execution |
| SEV2 | 🟠 | HIGH | Successful auth, exploit attempt, active shell |
| SEV3 | 🟡 | MEDIUM | Brute force, credential stuffing, recon on auth protocols |
| SEV4 | ⚪ | LOW | Passive scan, bot probe, single request |

Alerts currently use only SEV3 (SSH, FTP, Telnet, MSSQL, MySQL, RDP, VNC, Samba) and SEV4 (the rest). SEV1 and SEV2 are defined in `classifySeverity()`, but no protocol passes the details that would trigger them yet.
