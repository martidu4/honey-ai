# Deployment Guide

## Quick Start (Docker)

```bash
git clone https://github.com/martidu4/honey-ai.git
cd honey-ai
# Create .env with your API keys (see "Step 2" below for the variables)
docker compose up -d
```

## Quick Start (Bare Metal)

```bash
git clone https://github.com/martidu4/honey-ai.git
cd honey-ai
pnpm install
# Create .env with your API keys (see "Step 2" below for the variables)
node server.js
```

> **Note:** Only `pnpm` is used in this project. Do not use `npm`.

---

## Raspberry Pi 5 Deployment

### Prerequisites

- Raspberry Pi 5 (4GB+ RAM recommended)
- Raspberry Pi OS (Debian 12 Bookworm)
- Node.js 20+ (via NodeSource)
- Ollama installed locally (for AI responses)

### Step 1: Install Dependencies

```bash
# Node.js 22
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo bash -
sudo apt-get install -y nodejs

# pnpm
corepack enable
corepack prepare pnpm@latest --activate

# Ollama (LLM inference)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen3:1.7b   # or any model you prefer
```

### Step 2: Clone and Configure

```bash
# Bare metal: the repo goes to /opt/honey-ai (see Step 4 for the systemd service)
sudo git clone https://github.com/martidu4/honey-ai.git /opt/honey-ai
cd /opt/honey-ai
pnpm install
cp config.example.yaml config.yaml
```

Create `.env`:
```bash
# Required
OLLAMA_URL=http://localhost:11434

# Reporting (optional but recommended)
ABUSEIPDB_API_KEY=your_key_here
OTX_API_KEY=your_key_here
DSHIELD_API_KEY=your_key_here
BLOCKLIST_DE_API_KEY=your_key_here
VIRUSTOTAL_API_KEY=your_key_here

# Telegram alerts (optional)
TELEGRAM_BOT_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id
```

Optional variables (Docker Compose reads them from `.env`):

| Variable | Default | Effect |
|----------|---------|--------|
| `HTTP_BIND` | `0.0.0.0` | Host address the web port is published on. Set `127.0.0.1` when a reverse proxy (Caddy) on the same host fronts it. |
| `HONEYAI_DNS` | host resolvers | Used by `scripts/setup-iptables-portscan.sh`: space-separated DNS resolver IPs the container uses (`HONEYAI_DNS="192.0.2.53 192.0.2.54"`). Default: non-loopback nameservers from the host `resolv.conf`; the script warns if it finds none. Private ranges are otherwise dropped on egress; these stay allowed. |
| `HONEYAI_SUBNET` | `172.30.50.0/24` | Used by `scripts/setup-iptables-portscan.sh`: subnet of the honeypot Docker network the egress rules apply to. Change it if you change the subnet in `docker-compose.yml`. |
| `HONEYAI_TAILSCALE_IF` | `tailscale0` | Used by `scripts/setup-iptables-portscan.sh`: Tailscale interface. New connections from the honeypot subnet towards it are dropped in the `mangle` table (chain `HONEYAI-TAILNET`), because Tailscale's `ts-forward` would otherwise accept them before `DOCKER-USER`. The `HONEYAI_DNS` resolvers and the external Ollama from `config.yaml` stay allowed. |
| `HONEYAI_EDGE_SECRET` | empty (off) | Shared secret the reverse proxy sends in the `X-HoneyAI-Edge` header. With it set, the app trusts `X-Real-IP` from that proxy to get the real client IP; without it, behaviour is unchanged. Put the same value in the Caddy `header_up X-HoneyAI-Edge` lines. |

### Step 3: Port Forwarding (iptables)

HoneyAI listens on high ports (non-privileged). To receive traffic on standard ports, use iptables to redirect:

```bash
# SSH (real SSH on a non-standard port, honeypot SSH on 2222)
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 22 -j REDIRECT --to-port 2222

# FTP
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 21 -j REDIRECT --to-port 2121

# HTTP
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 80 -j REDIRECT --to-port 8081

# HTTPS (if using Caddy reverse proxy, skip this)
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 443 -j REDIRECT --to-port 8081

# Telnet
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 23 -j REDIRECT --to-port 2323

# SMTP
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 25 -j REDIRECT --to-port 2525

# MySQL (3306), Redis (6379), Git (9418), VNC (5900) and RDP (3389) listen on
# their standard ports (all above 1024, no root needed): no redirect required.

# MSSQL (set protocols.mssql.port: 14330 in config.yaml)
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 1433 -j REDIRECT --to-port 14330

# SNMP (set protocols.snmp.port: 16100 in config.yaml)
sudo iptables -t nat -A PREROUTING -i eth0 -p udp --dport 161 -j REDIRECT --to-port 16100

# HTTP Proxy (set protocols.httpproxy.port: 8180 in config.yaml)
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 8080 -j REDIRECT --to-port 8180

# Persist rules across reboots
sudo apt install -y iptables-persistent
sudo netfilter-persistent save
```

### Step 4: Run as Service (systemd)

The repository ships `honey-ai.service` (dedicated `honeyai` user, code in `/opt/honey-ai`, sandboxed filesystem):

```bash
sudo useradd -r -s /usr/sbin/nologin honeyai
sudo git clone https://github.com/martidu4/honey-ai.git /opt/honey-ai
sudo chown -R honeyai:honeyai /opt/honey-ai
cd /opt/honey-ai && sudo -u honeyai pnpm install
sudo cp honey-ai.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now honey-ai
sudo systemctl status honey-ai
sudo journalctl -u honey-ai -f
```

### Step 5: Caddy Reverse Proxy (Optional, for HTTPS)

If you want HTTPS with automatic TLS:

```
your-domain.com {
    header -Via
    header Server "Apache/2.4.57 (Debian)"
    header X-Powered-By "PHP/8.1.27"
    
    reverse_proxy localhost:8081 {
        header_up X-HoneyAI-Secret "your_secret_here"
    }
}
```

To make this work, you must define the corresponding secret in your `.env` file:
```env
HONEYAI_PROXY_SECRET=your_secret_here
```
The `X-HoneyAI-Secret` header tells HoneyAI to trust the `X-Forwarded-For` header from the proxy for accurate IP logging. When they match, HoneyAI logs the client's real public IP instead of the proxy/docker gateway IP.

---

## VPS Deployment (Ubuntu/Debian)

Same steps as Pi5 but:
1. Choose a VPS with 2GB+ RAM
2. Open all honeypot ports in the VPS firewall
3. Use the public IP directly (no router port forwarding needed)
4. Consider running Ollama on a separate, more powerful machine and pointing `OLLAMA_URL` to it

## Docker Deployment & Hardening

Run HoneyAI with Docker Compose:
```bash
docker compose up -d
```

### Hardening Details
The default `docker-compose.yml` implements several security layers:
- **Read-only Root Filesystem**: The root directory is mounted read-only. Writable paths `/tmp` and `/run` are mounted as memory-backed `tmpfs`.
- **Dropped Capabilities**: All Linux capabilities are dropped (`cap_drop: [ALL]`), and the container cannot gain new privileges.
- **Resource Constraints**: Limits set to 256 PIDs, 512MB memory, and 1.0 CPU to prevent Denial of Service (DoS) attacks.
- **Isolated Networks**: 
  - `ai_backend`: An internal network with no internet access where `ollama` and `honeyai` communicate securely.
  - `public_honeypot`: A bridge network (`172.30.50.0/24`) giving HoneyAI the static IP `172.30.50.10`.

---

## Passive Detectors Setup (Host)

Passive detectors (Samba and Portscan) rely on host system logs. Because the HoneyAI Docker container runs in hardened mode (read-only, no capabilities), it cannot install Samba or configure host firewall rules directly. Instead, we run helper scripts on the host and mount the logs.

### 1. Passive Samba Auditing
Run the setup script on the host to configure a bait Samba share and enable VFS audit logging:
```bash
sudo ./scripts/setup-samba-detector.sh
```
This script:
- Installs Samba and configuration tools if missing.
- Sets up a bait share `[CorporateFiles]` pointing to `/srv/samba/share_docs` (contains fake credentials and readme).
- Configures VFS logging via `vfs_full_audit` to output log entries to `/var/log/samba/full_audit.log`.
- Configures log rotation and keeps the audit log `root:adm 0640` (the container reads it through the `adm` group, see below).

### 2. Portscan Logs & Egress Firewall
Run the setup script on the host to monitor port scans and restrict honeypot outbound access:
```bash
sudo ./scripts/setup-iptables-portscan.sh
```
This script:
- Sets up custom `iptables` rules in the host `INPUT` chain to log TCP SYN packets targeting bait ports (SSH, FTP, MySQL, Samba, etc.) with the `PORTSCAN:` prefix to `/var/log/syslog`.
- Sets up egress rules in the `DOCKER-USER` chain (a denylist). New connections from the honeypot container (`172.30.50.10`) to private ranges, VPN (CGNAT/Tailscale), link-local and loopback are cut; public destinations stay allowed (reports, notifications, malware sample downloads). Exceptions, each to a single host: replies (ESTABLISHED), the `HONEYAI_DNS` resolvers, and the external Ollama from `config.yaml`. The same exceptions apply in the `HONEYAI-TAILNET` chain of the `mangle` table, which blocks the path to the Tailscale interface.
- Does **not** change the permissions of `/var/log/syslog` (it stays `root:adm 0640`). The container reads it through `group_add` in `docker-compose.yml`, which uses the GID of the host `adm` group (normally `4`; check with `getent group adm` and set `ADM_GID` in `.env` if it differs). If an older version of this script made the file world-readable, restore it with `sudo chmod 640 /var/log/syslog`.
- Never flushes the `INPUT` chain: it only manages its own `HONEYAI-INPUT`, `HONEYAI-PORTSCAN`, `HONEYAI-EGRESS` and `HONEYAI-TAILNET` chains, so it is safe to re-run.

---

## Monitoring

### Health Check

```bash
curl http://localhost:8081/health
# Returns: OK
```

### Logs

```bash
# Real-time events
tail -f logs/events.json | jq

# Application log
tail -f logs/honeyai.log   # or: sudo journalctl -u honey-ai -f
```

### Dashboard

Access the built-in dashboard at `http://localhost:8081/dashboard` (or via your domain if using Caddy).

---

## Security Hardening Checklist

- [ ] Move real SSH to a non-standard port (e.g., a random high port)
- [ ] Configure fail2ban for real SSH, exclude honeypot ports
- [ ] Enable UFW and only allow necessary ports
- [ ] Disable password auth for real SSH
- [ ] Run HoneyAI as a non-root user
- [ ] Keep iptables rules persistent
- [ ] Set up log rotation for `logs/` directory
- [ ] Monitor disk space (GZIP bombs generate large files if attacker downloads)
