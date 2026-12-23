# 📰 HoneyAI Threat Intelligence Blog

**A dual-purpose website: public threat blog + web honeypot in one.**

Live at: [honey-ai.dev](https://honey-ai.dev)

---

## What Is This?

This is **not just a blog**. It serves two purposes simultaneously:

### 1. 📊 Threat Intelligence Blog
- Daily auto-generated attack reports
- AI-analyzed threat summaries (Claude API, falls back to a local Ollama model)
- Historical data, charts, RSS feed
- Anyone can browse the real reports at `/blog` and `/reports`

### 2. 🪤 Web Honeypot (Catch-All Trap)
The blog itself acts as a **web honeypot**:

- **Canary Trap Pages**: `/wp-admin`, `/phpmyadmin`, `/cpanel`, `/login`, `/admin/dashboard` — realistic fake admin panels that log every visitor
- **Canary Files**: `/.env`, `/backup.sql`, `/config.json` — fake credentials that attackers steal and try to use → you get alerted
- **Catch-All Proxy**: ANY request that doesn't match a real page gets forwarded to a Galah-style AI proxy that generates convincing fake responses
- **API Honeypot Endpoints**: `/api/v1/users`, `/api/v1/config`, `/api/v1/export` — fake REST APIs that serve bait data (user lists, database configs, CSV exports)
- **Canary Webhooks**: `/api/canary-webhook` receives alerts when canary tokens are triggered

Hits are logged and sent to Telegram (rate-limited per IP). An IP is only reported to the public blocklists (AbuseIPDB, Blocklist.de, DShield, OTX) when it does something a browser never does by accident: submitting credentials to `/admin`, a non-GET request to a tarpit path, or using a canarytoken. Page loads and GETs are never reported, and reports carry a fixed text per category (never the path, User-Agent or body).

---

## Architecture

```
Internet
    │
    ├── Real visitors → /blog, /reports, /stats, /rss.xml
    │                    (Astro SSG static pages)
    │
    ├── Attackers scanning → /wp-admin, /phpmyadmin, /cpanel, /.env, /backup.sql
    │                         (Canary trap pages + files → logged + Telegram alert)
    │
    ├── Bots/scanners → /any/unknown/path
    │                    (Catch-all → galah-proxy.js → AI-generated response)
    │
    └── API probes → /api/v1/users, /api/v1/config, /api/v1/export
                      (Fake REST API → bait data with canary credentials)
```

### How the Catch-All Works

In `vercel.json`, a rewrite rule sends ALL unmatched requests to `galah-proxy.js`:

```json
{
  "rewrites": [
    { "source": "/api/:path*", "destination": "/api/:path*" },
    { "source": "/(.*)", "destination": "/api/galah-proxy" }
  ]
}
```

The proxy generates convincing fake responses for whatever path the attacker requests (WordPress, Laravel, phpMyAdmin, Jenkins, etc.), using the AI engine or static templates.

---

## Deployment Options

### Option A: Vercel (Recommended)

Deploy the blog to Vercel for free. The serverless functions handle the honeypot catch-all.

```bash
cd blog
pnpm install
vercel deploy --prod
```

Set these environment variables in Vercel Dashboard → Settings → Environment Variables:

```env
# Optional — for Telegram notifications when traps trigger
TELEGRAM_TOKEN=your_bot_token
TELEGRAM_CHAT_ID=your_chat_id

# Optional — HoneyAI HTTP honeypot that answers the catch-all (default http://localhost:8081)
GALAH_URL=http://your-honeyai-host:8081

# Required for /api/canary-webhook (requests without it get 403).
# In canarytokens.org set the webhook URL to https://<blog>/api/canary-webhook?token=<same value>
CANARY_WEBHOOK_SECRET=any_long_random_string

# Optional — only if a proxy of yours sits in front of the functions: it must send this
# value in the x-proxy-secret header, otherwise X-Forwarded-For is ignored
TRUSTED_PROXY_SECRET=

# Optional — reporting
ABUSEIPDB_KEY=your_key
BLOCKLIST_DE_EMAIL=your_email
DSHIELD_USER_ID=your_id
DSHIELD_API_KEY=your_key
OTX_API_KEY=your_key
OTX_PULSE_ID=your_pulse_id
```

The client IP comes from `x-vercel-forwarded-for` / `x-real-ip` (set by Vercel, not by the client), then from `X-Forwarded-For` only with `TRUSTED_PROXY_SECRET`, then from the socket. See `api/_lib/client-ip.js`.

Point your domain's DNS to Vercel.

### Option B: Self-Hosted with Caddy

If you run HoneyAI on a VPS or Raspberry Pi and want the blog on the same machine:

#### 1. Build the static site

```bash
cd blog
pnpm install
pnpm build    # Generates dist/
```

#### 2. Configure Caddy

Add to your Caddyfile:

```caddyfile
honey-ai.dev {
    # Serve static blog
    root * /opt/honeyai/blog/dist
    file_server

    # Catch-all: forward unknown paths to HoneyAI's HTTP honeypot
    @notfound {
        not file
        not path /blog/* /reports/* /stats /rss.xml /favicon.* /og-*
    }
    reverse_proxy @notfound localhost:8081

    # Serve canary files directly
    handle /.env {
        root * /opt/honeyai/blog/public
        file_server
    }
    handle /backup.sql {
        root * /opt/honeyai/blog/public
        file_server
    }
    handle /config.json {
        root * /opt/honeyai/blog/public
        file_server
    }

    # Security headers
    header {
        X-Content-Type-Options nosniff
        X-Frame-Options DENY
        Referrer-Policy strict-origin-when-cross-origin
        Permissions-Policy "camera=(), microphone=(), geolocation=()"
    }
}
```

#### 3. Open ports

```bash
# If Caddy handles TLS (port 443):
sudo ufw allow 443/tcp

# Or with iptables:
sudo iptables -A INPUT -p tcp --dport 443 -j ACCEPT
```

#### 4. DNS

Point `honey-ai.dev` (or your domain) to your server's public IP. Caddy auto-provisions Let's Encrypt TLS.

### Option C: Nginx

```nginx
server {
    listen 443 ssl;
    server_name honey-ai.dev;

    root /opt/honeyai/blog/dist;
    index index.html;

    # Real blog pages
    location /blog { try_files $uri $uri/ =404; }
    location /reports { try_files $uri $uri/ =404; }

    # Canary files (served directly)
    location = /.env { root /opt/honeyai/blog/public; }
    location = /backup.sql { root /opt/honeyai/blog/public; }
    location = /config.json { root /opt/honeyai/blog/public; }

    # Catch-all → HoneyAI HTTP honeypot
    location / {
        try_files $uri $uri/ @honeypot;
    }
    location @honeypot {
        proxy_pass http://127.0.0.1:8081;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

---

## Auto-Publishing Pipeline

Four scripts automate the daily report lifecycle:

```
┌─────────────────────────────────────────────────────────┐
│  Cron Schedule (on honeypot server):                    │
│                                                         │
│  10  3 * * *  honeypot-publish.sh     # Collect stats   │
│  30  3 * * *  honeypot-blog-ai.sh     # AI analysis     │
│   0 22 * * *  honeypot-report.sh      # Telegram summary│
│  15  * * * *  honeypot-graduate.sh    # IP graduation   │
└─────────────────────────────────────────────────────────┘
```

### scripts/honeypot-publish.sh
Collects the attack data of the previous UTC day (already closed, so run it after 00:00 UTC) from HoneyAI logs (events.json), Suricata alerts, and community report stats. Generates a Markdown report in `src/content/reports/YYYY-MM-DD.md` with frontmatter stats. Severity compares the day with the median of the previous 30 reports; Suricata alerts are not part of that sum. It also refreshes the 30-day country stats and the IoC feed (`public/ioc-data.json`), which is left as it was if any entry holds a private address, the own IP or a term from `.opsec-terms`.

### scripts/honeypot-blog-ai.sh
Takes the stats report and sends it to Claude (`ANTHROPIC_API_KEY`), or to Ollama if that fails, to write the blog post in `src/content/blog/YYYY-MM-DD.md`. HTML in the model output is neutralised outside code blocks before writing, and the site renders raw HTML in Markdown as text anyway. Then deploys to Vercel. `DRY=1` writes the post without cleaning up or deploying.

### scripts/honeypot-report.sh
Sends a summary of the last 24 hours to Telegram: total attacks, unique IPs, top protocols, top IPs and attack types, plus an optional AI summary. It never includes passwords or text typed by attackers. `NOTG=1` prints the messages instead of sending them. With `CROWDSEC_CTI_KEY` it adds a CrowdSec CTI lookup of the top 3 IPs (`parse-cti.py`).

### scripts/suricata-stats.py and scripts/parse-cti.py
Helpers called by `honeypot-publish.sh` (Suricata alert counts from `eve.json`) and `honeypot-report.sh` (CrowdSec CTI).

### Script paths
Every path is an environment variable with a default, so the scripts run unchanged on another layout:

| Variable | Default | Used by |
|----------|---------|---------|
| `SCRIPTS_DIR` | `/opt/honeyai/scripts` | all (state files, helpers) |
| `ENV_FILE` | `$SCRIPTS_DIR/.env` | all |
| `HONEYAI_DIR` | `/opt/honeyai` | publish, report, graduate (`logs/events.json`, `honeyai-stats.py`) |
| `BLOG_DIR` | `/mnt/ssd/www/honeypot-blog` | publish, blog-ai |
| `LOG` | `/opt/honeyai/honeypot-publish.log` (publish), `$SCRIPTS_DIR/honeypot-publish.log` (blog-ai) | publish, blog-ai |
| `LOG_FILE` | `/opt/honeyai/honeypot-graduate.log` | graduate |
| `EVENTS_FILE` / `HONEYAI_EVENTS_FILE` / `HONEYAI_JSON_FILE` | `$HONEYAI_DIR/logs/events.json` | report / graduate / publish |
| `HONEYAI_STATS_SCRIPT`, `HONEYAI_LOG_FILE` | `$HONEYAI_DIR/honeyai-stats.py`, `$HONEYAI_DIR/logs/honeyai.log` | publish |
| `CANARY_JSON` | `$SCRIPTS_DIR/.canarytoken-triggers.json` | publish, blog-ai |
| `SURICATA_LOG` | `/var/log/suricata/eve.json` | publish, suricata-stats.py |
| `COUNTRY_STATS_SCRIPT` | `$SCRIPTS_DIR/generate-country-stats.sh` (step skipped if missing) | publish |
| `COMEDY_FILE` | `$BLOG_DIR/src/data/comedy.json` (attacker inputs worth a joke: `{"daily": {"passwords": {"<password>": "<joke>"}, "commands": [{"match": "<substring>", "text": "<shown>", "joke": "<joke>"}]}}`; none picked if missing) | publish |
| `GRADUATED_FILE` | `$SCRIPTS_DIR/honeypot-graduated.txt` | graduate |
| `WHITELIST_FILE` | `$SCRIPTS_DIR/graduate-whitelist.txt` (own IPs that must never be graduated) | graduate |
| `IPSET_SAVE` | `$SCRIPTS_DIR/honeypot-graduated.ipset` (saved set, restored if the ipset is missing) | graduate |
| `QUARANTINE_DIR` | `$SCRIPTS_DIR/blog-quarantine` (post moved here if the deploy fails twice with it and works without it) | publish, blog-ai |
| `DEPLOY_RETRY_WAIT` | `60` (seconds to wait before retrying the deploy once with the post in place) | publish, blog-ai |
| `HONEYPOT_PORTS` | `21 22 23 25 80 139 161 445 1433 2222 2224 3306 3389 5900 6379 8000 8081 8085 9418` (space-separated; only alerts to these destination ports, or replies from them to a public address, count) | suricata-stats.py |
| `AI_MODEL`, `OLLAMA_MODEL`, `OLLAMA_URL` | `claude-haiku-5-5`, `qwen2.5:1.5b`, `http://localhost:11434` | blog-ai |

### scripts/honeypot-graduate.sh
Monitors repeat offenders. When an IP exceeds a threshold of attacks, it gets "graduated" to a temporary blocklist: an ipset (`honeypot-graduated`) whose entries expire after 24 days (the longest timeout ipset allows). Private, loopback and `WHITELIST_FILE` IPs, and `cross_protocol` / `event_flood` events, are never graduated. Only IPv4 is graduated (IPv6 is skipped). The firewall rule is `-m set --match-set honeypot-graduated src -m conntrack --ctdir ORIGINAL -j DROP`: packets the graduated IP sends are dropped, also on connections already open, while replies to connections this host opens still pass. The rule needs the `ip_set` and `xt_set` kernel modules and the `ipset` tool; if rules are saved with `netfilter-persistent` they also need `ipset-persistent`, or the restore at boot fails. Bad lines in `WHITELIST_FILE` are logged and skipped.

### Setting Up the Pipeline

1. Copy scripts to your server:
   ```bash
   cp blog/scripts/*.sh blog/scripts/*.py /opt/honeyai/scripts/
   chmod +x /opt/honeyai/scripts/*.sh /opt/honeyai/scripts/*.py
   ```

2. Create a `.env` file with your API keys:
   ```bash
   cat > /opt/honeyai/scripts/.env << 'EOF'
   TELEGRAM_TOKEN=your_bot_token
   TELEGRAM_CHAT_ID=your_chat_id
   ANTHROPIC_API_KEY=your_key      # Optional, blog post + report summary
   CROWDSEC_CTI_KEY=your_key       # Optional, CTI lookup in the report
   OWN_DDNS_HOST=home.example.org  # Optional, your own public IP (resolved each run) stays out of the report and the post
   VERCEL_TOKEN=your_vercel_token  # For auto-deploy
   BLOG_DIR=/opt/honeyai/blog      # Where the blog lives (the default is another path)
   EOF
   ```

3. Add to crontab:
   ```bash
   crontab -e
   # Add:
   10  3 * * * /opt/honeyai/scripts/honeypot-publish.sh    # previous UTC day
   30  3 * * * /opt/honeyai/scripts/honeypot-blog-ai.sh    # after publish
    0 22 * * * /opt/honeyai/scripts/honeypot-report.sh     # last 24 hours
   15  * * * * /opt/honeyai/scripts/honeypot-graduate.sh
   ```

4. Verify the pipeline:
   ```bash
   # Test stats collection
   /opt/honeyai/scripts/honeypot-publish.sh

   # Check generated report
   ls -la /opt/honeyai/blog/src/content/reports/
   ```

---

## Canary Trap Files

The `public/` directory contains intentional honeypot files:

| File | What Attackers See | Purpose |
|------|-------------------|---------|
| `.env` | Fake DB passwords, AWS keys, Stripe keys | Credential bait |
| `backup.sql` | Fake MySQL dump with user table | Database bait |
| `config.json` | Fake app config with API keys | Configuration bait |

**⚠️ These are NOT real credentials.** They contain fake data designed to lure attackers. When stolen credentials are used, you can detect the breach via canary token services like [canarytokens.org](https://canarytokens.org/).

---

## Canary Trap Pages

| Page | Mimics | Trigger |
|------|--------|---------|
| `/wp-admin` | WordPress admin login | Static decoy (no beacon on load) |
| `/phpmyadmin` | phpMyAdmin login | Same |
| `/cpanel` | cPanel login | Same |
| `/login` | Generic login form | Same |
| `/admin` | Admin panel entry | Login attempts POST to `/api/trap`; reported only with user + password |
| `/admin/dashboard` | Full fake admin dashboard with users, stats | Clicks POST to `/api/trap` (Telegram only) |

---

## API Honeypot Endpoints

| Endpoint | Returns | Purpose |
|----------|---------|---------|
| `GET /api/v1/users` | Fake user list with emails + API keys | Credential harvesting trap |
| `GET /api/v1/config` | Fake server config with DB passwords | Config leak trap |
| `GET /api/v1/export` | Fake CSV export of "customer" data | Data exfiltration trap |
| `GET /api/v1/ioc` | IoC (Indicators of Compromise) feed | Real data for defenders |
| `POST /api/canary-webhook` | Webhook receiver for canary alerts | Canarytoken integration (needs `CANARY_WEBHOOK_SECRET`) |
| `POST /api/trap` | Beacon from the decoy pages | Same-origin only (403 cross-site, 405 on GET) |

---

## Local Development

```bash
cd blog
pnpm install
pnpm dev          # http://localhost:4321
```

Note: The catch-all proxy (`galah-proxy.js`) only works in production (Vercel serverless functions). In local dev, only the static pages are served.

---

## Tech Stack

- **[Astro](https://astro.build)** — Static site generator (zero JS by default)
- **Vanilla CSS** — No frameworks
- **[Chart.js](https://www.chartjs.org/)** — Stats visualizations
- **Vercel Serverless Functions** — API endpoints and catch-all proxy
- **Markdown** — Content in `src/content/blog/` and `src/content/reports/`
