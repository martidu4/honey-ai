# Deployment Guide

## Quick Start (Docker)

> **⚠️ Before you start:** the container publishes port **22**. Move your real SSH server to another port first, or you will lose access to it or the container will not start.

```bash
git clone https://github.com/martidu4/honey-ai.git
cd honey-ai
cp config.example.yaml config.yaml
mkdir -p logs

# SSH host keys. The container is read-only and cannot create them.
ssh-keygen -q -t rsa -b 2048 -N '' -C '' -f .host_key
ssh-keygen -q -t ed25519 -N '' -C '' -f .host_key_ed25519
ssh-keygen -q -t ecdsa -b 256 -N '' -C '' -f .host_key_ecdsa

# The container runs as UID 1000. If your user has another UID:
#   sudo chown -R 1000:1000 logs .host_key*

# Optional: create .env with your API keys (see "Step 2" below for the variables)
docker compose up -d
```

`docker-compose.yml` also mounts `/var/log/syslog` and `/var/log/samba` from the host for the passive detectors. If your host does not have them, create them or remove those two lines: Docker would otherwise create a directory in their place.

## Quick Start (Bare Metal)

```bash
git clone https://github.com/martidu4/honey-ai.git
cd honey-ai
pnpm install
pnpm run setup      # wizard: writes config.yaml and .env
node server.js      # creates logs/ and the SSH host keys on first start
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
ollama pull qwen2.5:1.5b   # must match ai.model in config.yaml
```

### Step 2: Clone and Configure

```bash
# Bare metal: the repo goes to /opt/honey-ai (see Step 4 for the systemd service)
sudo install -d -o "$USER" /opt/honey-ai
git clone https://github.com/martidu4/honey-ai.git /opt/honey-ai
cd /opt/honey-ai
pnpm install
pnpm run setup      # wizard: writes config.yaml and .env
```

The wizard covers the common options. To do it by hand, run `cp config.example.yaml config.yaml` and create `.env`:
```bash
# Key for the management API and dashboard. Without it, a random key is
# generated on every start and never printed.
HONEYAI_MGMT_KEY=your_long_random_key

# Only if Ollama is not on this machine (default: http://localhost:11434).
# In Docker leave it out: Compose already points to its own Ollama container.
# OLLAMA_URL=http://192.0.2.10:11434

# Reporting (optional). A platform turns itself on when its key is set.
ABUSEIPDB_KEY=your_key_here
OTX_KEY=your_key_here
DSHIELD_KEY=your_key_here
BLOCKLIST_KEY=your_key_here
VT_KEY=your_key_here

# Telegram alerts (optional). They also need notifications.telegram.enabled: true in config.yaml
TELEGRAM_TOKEN=your_bot_token
TELEGRAM_CHAT=your_chat_id
```

OTX also needs the IDs of your pulses, see [REPORTING.md](REPORTING.md#alienvault-otx).

Optional variables (Docker Compose reads them from `.env`):

| Variable | Default | Effect |
|----------|---------|--------|
| `HTTP_BIND` | `0.0.0.0` | Host address the web port is published on. Set `127.0.0.1` when a reverse proxy (Caddy) on the same host fronts it. |
| `HONEYAI_DNS` | host resolvers | Used by `scripts/setup-iptables-portscan.sh`: space-separated DNS resolver IPs the container uses (`HONEYAI_DNS="192.0.2.53 192.0.2.54"`). Default: non-loopback nameservers from the host `resolv.conf`; the script warns if it finds none. Private ranges are otherwise dropped on egress; these stay allowed. |
| `HONEYAI_SUBNET` | `172.30.50.0/24` | Used by `scripts/setup-iptables-portscan.sh`: subnet of the honeypot Docker network the egress rules apply to. Change it if you change the subnet in `docker-compose.yml`. |
| `HONEYAI_TAILSCALE_IF` | `tailscale0` | Used by `scripts/setup-iptables-portscan.sh`: Tailscale interface. New connections from the honeypot subnet towards it are dropped in the `mangle` table (chain `HONEYAI-TAILNET`), because Tailscale's `ts-forward` would otherwise accept them before `DOCKER-USER`. The `HONEYAI_DNS` resolvers and the external Ollama from `config.yaml` stay allowed. |
| `HONEYAI_EDGE_SECRET` | empty (off) | Shared secret the reverse proxy sends in the `X-HoneyAI-Edge` header. With it set, the app trusts `X-Real-IP` from that proxy to get the real client IP; without it, behaviour is unchanged. Put the same value in the Caddy `header_up X-HoneyAI-Edge` lines. |

### Step 3: Port Forwarding (iptables)

HoneyAI listens on high ports (non-privileged). To receive traffic on standard ports, use iptables to redirect. Docker does not need this step: Compose publishes the standard ports.

> **⚠️ Move your real SSH server to another port and check that you can log in there before you add the first rule.** From then on, port 22 reaches the honeypot.

```bash
# SSH (real SSH already moved to another port, honeypot SSH on 2222)
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 22 -j REDIRECT --to-port 2222

# FTP
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 21 -j REDIRECT --to-port 2121

# HTTP
sudo iptables -t nat -A PREROUTING -i eth0 -p tcp --dport 80 -j REDIRECT --to-port 8081

# HTTPS: do not redirect 443. Port 8081 speaks plain HTTP; use a reverse proxy (Step 5).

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
# With the repo cloned and configured in /opt/honey-ai (Step 2)
cd /opt/honey-ai
sudo useradd -r -s /usr/sbin/nologin honeyai

# Log folder and SSH host keys (the service can only write to logs/)
mkdir -p logs
ssh-keygen -q -t rsa -b 2048 -N '' -C '' -f .host_key
ssh-keygen -q -t ed25519 -N '' -C '' -f .host_key_ed25519
ssh-keygen -q -t ecdsa -b 256 -N '' -C '' -f .host_key_ecdsa
chmod 600 .env
sudo chown -R honeyai:honeyai logs .env config.yaml .host_key*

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

Follow the steps in [Quick Start (Docker)](#quick-start-docker): the config file, the log folder and the SSH host keys must exist before the first `docker compose up -d`.

### Hardening Details
The default `docker-compose.yml` implements several security layers:
- **Read-only Root Filesystem**: The root directory is mounted read-only. Writable paths `/tmp` and `/run` are mounted as memory-backed `tmpfs`.
- **Dropped Capabilities**: All Linux capabilities are dropped (`cap_drop: [ALL]`), and the container cannot gain new privileges.
- **Resource Constraints**: Limits set to 256 PIDs, 512MB memory, and 1.0 CPU to prevent Denial of Service (DoS) attacks.
- **Isolated Networks**: 
  - `ai_backend`: An internal network with no internet access where `ollama` and `honeyai` communicate.
  - `ollama_egress`: Used only by `ollama`, to download models. It publishes no ports.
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
curl http://localhost:8081/health   # bare metal
curl http://localhost/health        # Docker (published on port 80)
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

Open `http://127.0.0.1:9999/?key=<HONEYAI_MGMT_KEY>` on the machine that runs HoneyAI. Without a valid key it answers 401. On a remote machine, use SSH port forwarding: `ssh -L 9999:127.0.0.1:9999 user@your-server`. Do not publish this port.

In Docker the dashboard is not reachable from the host. Query the API from inside the container:

```bash
docker exec honeyai wget -qO- --header "X-API-Key: <HONEYAI_MGMT_KEY>" http://127.0.0.1:9999/stats
```

---

## Security Hardening Checklist

- [ ] **First of all:** move real SSH to a non-standard port (e.g., a random high port)
- [ ] Configure fail2ban for real SSH, exclude honeypot ports
- [ ] Enable UFW and only allow necessary ports
- [ ] Disable password auth for real SSH
- [ ] Run HoneyAI as a non-root user
- [ ] Keep iptables rules persistent
- [ ] Set up log rotation for `logs/` directory
- [ ] Monitor disk space (`logs/` and the captured samples in `logs/downloads/`)
