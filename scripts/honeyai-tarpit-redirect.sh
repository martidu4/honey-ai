#!/usr/bin/env bash
# honeyai-tarpit-redirect.sh
# Host-level active defense script for OpenClaw HoneyAI.
# Redirects offending IPs logged in events.json to a local Endlessh tarpit.
# Run on the host (e.g. via crontab as root) to dynamically block attackers.
#
# Requirements:
#   - jq (recommended) or grep/sed (fallback)
#   - iptables with sudo/root privileges (NOPASSWD recommended for cron)
#   - Example sudoers entry: honeyai ALL=(root) NOPASSWD: /usr/sbin/iptables

set -euo pipefail

# Configuration (can be overridden by environment variables)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVENTS_FILE="${HONEYAI_EVENTS_FILE:-$SCRIPT_DIR/../logs/events.json}"
TARPIT_PORT="${HONEYAI_TARPIT_PORT:-2224}"
STATE_FILE="${HONEYAI_STATE_FILE:-$SCRIPT_DIR/../logs/.tarpited-ips.txt}"

# Ensure state file exists
touch "$STATE_FILE"

# One run at a time: if the previous cron run is still reading a big events file,
# skip this one instead of piling up processes and double-adding rules.
if command -v flock >/dev/null 2>&1; then
    exec 9>"$STATE_FILE.lock"
    flock -n 9 || exit 0
fi

if [ ! -f "$EVENTS_FILE" ]; then
    exit 0
fi

# Extract unique IPs with action: "tarpit" or severity: "critical"
# events.json is JSONL (one JSON object per line), not a single JSON array.
if command -v jq >/dev/null 2>&1; then
    ips=$(jq -r 'select((.action == "tarpit" or .severity == "critical") and .via_proxy != true and .protocol != "snmp" and .protocol != "portscan") | .ip // empty' "$EVENTS_FILE" 2>/dev/null | sort -u)
else
    ips=$(grep -E '"action"\s*:\s*"tarpit"|"severity"\s*:\s*"critical"' "$EVENTS_FILE" | grep -vE '"via_proxy":true|"protocol":"(snmp|portscan)"' | grep -oE '"ip"\s*:\s*"[0-9.]+"' | sed -E 's/.*"([0-9.]+)".*/\1/' | sort -u)
fi

for ip in $ips; do
    # Validate IP format (IPv4 only)
    if [[ ! "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
        continue
    fi

    # Each octet must be 0-255
    valid=1
    IFS=. read -r o1 o2 o3 o4 <<< "$ip"
    for o in "$o1" "$o2" "$o3" "$o4"; do
        if (( 10#$o > 255 )); then valid=0; fi
    done
    [ "$valid" -eq 1 ] || continue

    # Skip loopback, link-local, private, CGNAT/tailscale and unspecified/multicast ranges.
    # The IP comes from logged traffic (can be spoofed via X-Forwarded-For), so never
    # let it redirect our own LAN, gateway or VPN peers.
    if [[ "$ip" =~ ^127\. ]] || [[ "$ip" =~ ^169\.254\. ]] || [[ "$ip" =~ ^10\. ]] \
        || [[ "$ip" =~ ^192\.168\. ]] || [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[01])\. ]] \
        || [[ "$ip" =~ ^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\. ]] \
        || [[ "$ip" =~ ^0\. ]] || (( 10#$o1 >= 224 )); then
        continue
    fi

    # Check if already processed to save execution time
    if grep -qFx "$ip" "$STATE_FILE"; then
        continue
    fi

    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Offending IP detected: $ip"

    # Check if the iptables rule already exists
    if sudo iptables -t nat -C PREROUTING -s "$ip" -p tcp -j REDIRECT --to-ports "$TARPIT_PORT" >/dev/null 2>&1; then
        echo "  iptables rule already exists for $ip"
    else
        echo "  Adding iptables REDIRECT rule for $ip -> port $TARPIT_PORT"
        sudo iptables -t nat -A PREROUTING -s "$ip" -p tcp -j REDIRECT --to-ports "$TARPIT_PORT"
    fi

    # Append to state file
    echo "$ip" >> "$STATE_FILE"
done
