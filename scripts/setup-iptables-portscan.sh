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
# Subnet of the public_honeypot network (docker-compose.yml). Rules match the container
# by source subnet, not by bridge name: Docker names the bridge br-<hash>.
HONEYAI_SUBNET="${HONEYAI_SUBNET:-172.30.50.0/24}"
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
iptables -A HONEYAI-PORTSCAN -m limit --limit 20/min --limit-burst 40 -j LOG --log-prefix "PORTSCAN: " --log-level 4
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

# Clear and rebuild egress chain. It is a DENYLIST (like the one the host runs):
# the honeypot must still reach arbitrary public hosts (malware downloads on any
# port), but never the LAN, the router, the VPN or the host itself.
iptables -F HONEYAI-EGRESS
# A. Allow established / related connections (replies to incoming scanner actions)
iptables -A HONEYAI-EGRESS -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
# B0. Replies inside the container's own subnet are never filtered
iptables -A HONEYAI-EGRESS -d "$HONEYAI_SUBNET" -j RETURN
# B. Explicit exceptions to the denylist, each to ONE host: the DNS resolver(s)
#    the container uses (HONEYAI_DNS="192.0.2.53 192.0.2.54", default: from resolv.conf) and
#    an external Ollama (taken from config.yaml below).
# Default: the host's own non-loopback resolvers (Docker hands them to the container).
# With only loopback in /etc/resolv.conf (systemd-resolved) use the real upstreams.
if [ -z "${HONEYAI_DNS:-}" ]; then
    for resolv in "${RESOLV_CONF:-/etc/resolv.conf}" "${RESOLV_CONF_SYSTEMD:-/run/systemd/resolve/resolv.conf}"; do
        [ -r "$resolv" ] || continue
        HONEYAI_DNS=$(awk '$1 == "nameserver" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && $2 !~ /^127\./ {print $2}' "$resolv" | tr '\n' ' ')
        [ -n "${HONEYAI_DNS// /}" ] && break
    done
    if [ -z "${HONEYAI_DNS// /}" ]; then
        echo "WARNING: no HONEYAI_DNS given and no non-loopback nameserver found: the container" >&2
        echo "         may be left WITHOUT DNS (private ranges are dropped). Set HONEYAI_DNS=\"ip ip\"." >&2
    else
        echo "[*] HONEYAI_DNS not set, using host resolvers: $HONEYAI_DNS"
    fi
fi
DNS_ALLOWED=""
OLLAMA_ALLOWED=""
for dns_ip in ${HONEYAI_DNS:-}; do
    if [[ "$dns_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        DNS_ALLOWED="$DNS_ALLOWED $dns_ip"
        echo "[+] Allowing egress to DNS resolver $dns_ip:53"
        iptables -A HONEYAI-EGRESS -d "$dns_ip" -p udp --dport 53 -j ACCEPT
        iptables -A HONEYAI-EGRESS -d "$dns_ip" -p tcp --dport 53 -j ACCEPT
    else
        echo "WARNING: ignoring invalid HONEYAI_DNS entry: $dns_ip" >&2
    fi
done

# Allow outgoing traffic to Ollama if configured externally
CONFIG_FILE="$(dirname "$(readlink -f "$0")")/../config.yaml"
if [ -f "$CONFIG_FILE" ]; then
    echo "[*] Parsing config.yaml for external Ollama URL..."
    OLLAMA_URL=$(grep -A 6 "^ai:" "$CONFIG_FILE" | grep -m1 "url:" | sed 's/.*url: *["'\'']*\([^"'\'' ]*\).*/\1/' || echo "")
    if [ -n "$OLLAMA_URL" ]; then
        TEMP_URL="${OLLAMA_URL#http://}"
        TEMP_URL="${TEMP_URL#https://}"
        TEMP_URL="${TEMP_URL%%/*}"
        OLLAMA_HOST="${TEMP_URL%%:*}"
        OLLAMA_PORT="${TEMP_URL##*:}"
        if [ "$OLLAMA_HOST" = "$OLLAMA_PORT" ]; then
            OLLAMA_PORT="11434"
        fi
        if [ -n "$OLLAMA_HOST" ] && [[ "$OLLAMA_HOST" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] && [ "$OLLAMA_HOST" != "127.0.0.1" ]; then
            echo "[+] Allowing egress to external Ollama at $OLLAMA_HOST:$OLLAMA_PORT"
            iptables -A HONEYAI-EGRESS -d "$OLLAMA_HOST" -p tcp --dport "$OLLAMA_PORT" -j ACCEPT
            OLLAMA_ALLOWED="$OLLAMA_HOST $OLLAMA_PORT"
        fi
    fi
fi

# C. Drop everything private: loopback, RFC1918 (LAN, Docker), CGNAT/Tailscale,
#    link-local, multicast/reserved. This comes AFTER the exceptions above.
for net in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 224.0.0.0/3; do
    iptables -A HONEYAI-EGRESS -d "$net" -j DROP
done
# D. Public destinations are not restricted here: hand back to DOCKER-USER
iptables -A HONEYAI-EGRESS -j RETURN

# Link HONEYAI-EGRESS chain to DOCKER-USER the way the host already has it:
# by source subnet, new connections only (so an existing link is recognised, never duplicated)
if ! iptables -C DOCKER-USER -s "$HONEYAI_SUBNET" -m conntrack --ctstate NEW -j HONEYAI-EGRESS 2>/dev/null; then
    echo "[+] Linking HoneyAI egress chain to DOCKER-USER..."
    iptables -I DOCKER-USER 1 -s "$HONEYAI_SUBNET" -m conntrack --ctstate NEW -j HONEYAI-EGRESS
else
    echo "[*] Egress rule link already exists in DOCKER-USER."
fi

# Tailscale's own ts-forward chain (first in filter FORWARD, ends in "-o tailscale0 -j ACCEPT")
# accepts container traffic to the tailnet before DOCKER-USER is reached, and Tailscale
# re-inserts that jump first on every start. The mangle table runs before filter, so this
# drop does not depend on chain order. It keeps the same single-host exceptions as
# HONEYAI-EGRESS (DNS resolvers, external Ollama). Harmless if the interface does not exist.
TS_IF="${HONEYAI_TAILSCALE_IF:-tailscale0}"
iptables -t mangle -N HONEYAI-TAILNET 2>/dev/null || true
iptables -t mangle -F HONEYAI-TAILNET
for dns_ip in $DNS_ALLOWED; do
    iptables -t mangle -A HONEYAI-TAILNET -d "$dns_ip" -p udp --dport 53 -j RETURN
    iptables -t mangle -A HONEYAI-TAILNET -d "$dns_ip" -p tcp --dport 53 -j RETURN
done
if [ -n "$OLLAMA_ALLOWED" ]; then
    read -r ollama_host ollama_port <<< "$OLLAMA_ALLOWED"
    iptables -t mangle -A HONEYAI-TAILNET -d "$ollama_host" -p tcp --dport "$ollama_port" -j RETURN
fi
iptables -t mangle -A HONEYAI-TAILNET -j DROP
if ! iptables -t mangle -C FORWARD -s "$HONEYAI_SUBNET" -o "$TS_IF" -m conntrack --ctstate NEW -j HONEYAI-TAILNET 2>/dev/null; then
    echo "[+] Linking HONEYAI-TAILNET (mangle FORWARD: $HONEYAI_SUBNET -> $TS_IF)..."
    iptables -t mangle -A FORWARD -s "$HONEYAI_SUBNET" -o "$TS_IF" -m conntrack --ctstate NEW -j HONEYAI-TAILNET
fi
# Migration: remove the direct DROP rule an earlier version of this script added
# (only now that the chain is linked, so there is no gap without a drop)
if iptables -t mangle -C FORWARD -s "$HONEYAI_SUBNET" -o "$TS_IF" -m conntrack --ctstate NEW -j DROP 2>/dev/null; then
    iptables -t mangle -D FORWARD -s "$HONEYAI_SUBNET" -o "$TS_IF" -m conntrack --ctstate NEW -j DROP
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
echo "Honeypot egress: private/VPN/link-local ranges dropped; public hosts allowed; exceptions: ESTABLISHED, HONEYAI_DNS, external Ollama; same exceptions apply to $TS_IF in mangle chain HONEYAI-TAILNET"
echo "Ensure your docker-compose.yml maps: $SYSLOG_PATH:/var/log/syslog:ro (container reads it via group_add: adm)"
echo "=============================================================================="
