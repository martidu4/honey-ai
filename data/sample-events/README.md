# Sample Events Dataset

Attack data captured by HoneyAI over ~34 days, anonymized: attacker IPs are remapped to documentation ranges, so they are not real addresses.

Use this data to develop dashboards, analytics, or integrations without needing a live honeypot.

## Stats

| Metric | Value |
|--------|-------|
| Events | 1,439 |
| Unique Attacker IPs | 464 |
| Date Range | 2026-05-15 → 2026-06-17 |
| Protocols | 13 |

## Protocol Distribution

| Protocol | Events |
|----------|--------|
| VNC | 200 |
| MSSQL | 200 |
| Telnet | 198 |
| SSH | 196 |
| FTP | 181 |
| MySQL | 154 |
| HTTP | 108 |
| Redis | 101 |
| SMTP | 48 |
| SNMP | 40 |
| Tarpit | 6 |
| MCP | 6 |
| Git | 1 |

## Format

JSONL (one JSON object per line). Each event has:

```json
{
  "timestamp": "2026-06-17T12:00:00.000Z",
  "protocol": "ssh",
  "ip": "198.51.100.7",
  "port": 2222,
  "username": "root",
  "password_hash": "a1b2c3d4",
  "attack_type": "brute_force",
  "command": "cat /etc/passwd"
}
```

Fields vary by protocol. Common fields: `timestamp`, `protocol`, `ip`.

## Privacy

- Attacker IPs are NOT real: each public IP is replaced, in every field and path where it appears, by a randomly chosen address in a documentation/test range (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 198.18.0.0/15). Repeat visitors are preserved; order, geography and ownership are not
- Internal Docker addresses are mapped to 10.0.0.x
- Reverse DNS names, third-party domains and e-mail addresses are removed or replaced (`*.example.net`, `user@example.com`)
- Active scans of third parties (`backfire`) and self-scan events are not included
- Password hashes are truncated (first 16 chars of SHA-256)
- No operator or victim data is included

## Usage

```bash
# Count events by protocol
cat events-sample.jsonl | jq -r '.protocol' | sort | uniq -c | sort -rn

# Top 10 attacker IPs
cat events-sample.jsonl | jq -r '.ip' | sort | uniq -c | sort -rn | head -10

# SSH brute-force usernames
cat events-sample.jsonl | jq -r 'select(.protocol=="ssh") | .username' | sort | uniq -c | sort -rn
```
