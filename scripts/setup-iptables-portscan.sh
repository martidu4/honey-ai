#!/usr/bin/env bash
# ==============================================================================
# HoneyAI — Host iptables & Portscan Setup
# Configures portscan logging in iptables and restricts egress traffic for HoneyAI.
# Execute this script as root on the host machine.
# ==============================================================================

set -euo pipefail

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "ERROR: Please run this script as root (sudo)." >&2
    exit 1
fi

HONEYAI_IP="172.30.50.10"
PORTS_TO_LOG="21,22,23,25,80,443,445,1433,3306,6379,9418,5900,3389"

echo "=== HoneyAI iptables & Portscan Setup ==="
echo "[*] Target HoneyAI IP: $HONEYAI_IP"
echo "[*] Monitoring ports: $PORTS_TO_LOG"

# 1. Setup Portscan Logging in INPUT chain
echo "[+] Configuring INPUT chain portscan logging..."
# Create a dedicated log chain for portscan to avoid duplicate rules
if ! iptables -L HONEYAI-PORTSCAN &>/dev/null; then
    iptables -N HONEYAI-PORTSCAN
fi

# Clear existing rules in the logging chain
iptables -F HONEYAI-PORTSCAN
iptables -A HONEYAI-PORTSCAN -j LOG --log-prefix "PORTSCAN: " --log-level 4
iptables -A HONEYAI-PORTSCAN -j RETURN # Log only: never change what the host accepts

# Direct SYN packets on targeted ports to our logging chain.
# NEVER flush INPUT: it holds rules owned by other tools (CrowdSec, tailscale,
# graduated blocks) and the policy is ACCEPT, so a flush would open the host.
# We only create and flush OUR OWN sub-chain, and link it from INPUT once.
if ! iptables -L HONEYAI-INPUT -n &>/dev/null; then
    iptables -N HONEYAI-INPUT
fi
iptables -F HONEYAI-INPUT
# Log SYN scans on designated ports. Adjust ports if needed.
iptables -A HONEYAI-INPUT -p tcp -m multiport --dports "$PORTS_TO_LOG" --syn -j HONEYAI-PORTSCAN
# Link the sub-chain from INPUT only if it is not already there (idempotent)
iptables -C INPUT -j HONEYAI-INPUT 2>/dev/null || iptables -I INPUT 1 -j HONEYAI-INPUT

# 2. Setup Egress Firewall rules for HoneyAI in DOCKER-USER chain
echo "[+] Configuring egress firewall rules for HoneyAI ($HONEYAI_IP)..."
if ! iptables -L HONEYAI-EGRESS &>/dev/null; then
    iptables -N HONEYAI-EGRESS
fi

# Clear and rebuild egress chain
iptables -F HONEYAI-EGRESS
# A. Allow established / related connections (replies to incoming scanner actions)
iptables -A HONEYAI-EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
# B. Allow DNS queries (outgoing port 53 UDP/TCP)
iptables -A HONEYAI-EGRESS -p udp --dport 53 -j ACCEPT
# C. Allow HTTPS (outgoing port 443 TCP) - required for AbuseIPDB, OTX, Telegram, VirusTotal reporting
iptables -A HONEYAI-EGRESS -p tcp --dport 443 -j ACCEPT

# Allow outgoing traffic to Ollama if configured externally
CONFIG_FILE="$(dirname "$(readlink -f "$0")")/../config.yaml"
if [ -f "$CONFIG_FILE" ]; then
    echo "[*] Parsing config.yaml for external Ollama URL..."
    OLLAMA_URL=$(grep -A 2 "^ai:" "$CONFIG_FILE" | grep "url:" | sed 's/.*url: *["'\'']*\([^"'\'' ]*\).*/\1/' || echo "")
    if [ -n "$OLLAMA_URL" ]; then
        TEMP_URL="${OLLAMA_URL#http://}"
        TEMP_URL="${TEMP_URL#https://}"
        OLLAMA_HOST="${TEMP_URL%%:*}"
        OLLAMA_PORT="${TEMP_URL##*:}"
        if [ "$OLLAMA_HOST" = "$OLLAMA_PORT" ]; then
            OLLAMA_PORT="11434"
        fi
        if [ -n "$OLLAMA_HOST" ] && [[ "$OLLAMA_HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$OLLAMA_HOST" != "127.0.0.1" ]; then
            echo "[+] Allowing egress to external Ollama at $OLLAMA_HOST:$OLLAMA_PORT"
            iptables -A HONEYAI-EGRESS -d "$OLLAMA_HOST" -p tcp --dport "$OLLAMA_PORT" -j ACCEPT
        fi
    fi
fi

# D. Drop all other egress traffic
iptables -A HONEYAI-EGRESS -j DROP

# Link HONEYAI-EGRESS chain to DOCKER-USER chain if not already linked
if ! iptables -C DOCKER-USER -s "$HONEYAI_IP" -j HONEYAI-EGRESS 2>/dev/null; then
    echo "[+] Linking HoneyAI egress chain to DOCKER-USER..."
    iptables -I DOCKER-USER 1 -s "$HONEYAI_IP" -j HONEYAI-EGRESS
else
    echo "[*] Egress rule link already exists in DOCKER-USER."
fi

# 3. Check syslog permissions on Host (read-only check, nothing is changed)
echo "[+] Checking syslog log file permissions..."
# Check where kernel/syslog writes (Debian uses /var/log/syslog, RedHat uses /var/log/messages)
SYSLOG_PATH="/var/log/syslog"
if [ ! -f "$SYSLOG_PATH" ]; then
    SYSLOG_PATH="/var/log/messages"
fi

if [ -f "$SYSLOG_PATH" ]; then
    # The syslog stays root:adm 0640. The container reads it through
    # group_add (adm GID of THIS host) in docker-compose.yml instead.
    echo "[*] $SYSLOG_PATH mode: $(stat -c '%a %U:%G' "$SYSLOG_PATH")"
    echo "[*] Host 'adm' GID (set it as ADM_GID in .env if it is not 4): $(getent group adm | cut -d: -f3)"
    if [ "$(( 0$(stat -c '%a' "$SYSLOG_PATH") & 4 ))" -ne 0 ]; then
        echo "WARNING: $SYSLOG_PATH is world-readable. If it was opened by an older version" >&2
        echo "         of this script, restore it with: chmod 640 $SYSLOG_PATH" >&2
    fi
    if grep -q "HoneyAI: Allow reading logs" /etc/rsyslog.conf 2>/dev/null; then
        echo "WARNING: /etc/rsyslog.conf still has the old '\$FileCreateMode 0644' line added by" >&2
        echo "         an older version of this script. Remove it so new logs are not world-readable." >&2
    fi
else
    echo "WARNING: Could not find standard syslog file. Make sure HoneyAI can read kernel logs." >&2
fi

echo "=============================================================================="
echo "SUCCESS: Host iptables and egress rules configured!"
echo "Honeypot IP: $HONEYAI_IP"
echo "Blocked all outbound traffic from honeypot except: ESTABLISHED, DNS, HTTPS"
echo "Ensure your docker-compose.yml maps: $SYSLOG_PATH:/var/log/syslog:ro (container reads it via group_add: adm)"
echo "=============================================================================="
