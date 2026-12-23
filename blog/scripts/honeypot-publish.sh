#!/usr/bin/env bash
# =============================================================================
# HONEYPOT PUBLISH — Genera post diario en Astro + deploy a Vercel
# Cron: 10 3 * * *    (informa del día UTC anterior, ya cerrado)
# Uso:  honeypot-publish.sh [YYYY-MM-DD]   (por defecto, ayer en UTC)
# Pi 5: /opt/honeyai/scripts/honeypot-publish.sh
# =============================================================================
set -Eeuo pipefail
shopt -u patsub_replacement 2>/dev/null || true  # bash 5.2+: keep "&" literal in ${x//a/b}

# Paths are overridable from the environment; defaults are a generic install, see blog/README.md.
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/honeyai/scripts}"
HONEYAI_DIR="${HONEYAI_DIR:-/opt/honeyai}"
ENV_FILE="${ENV_FILE:-${SCRIPTS_DIR}/.env}"
LOG="${LOG:-/opt/honeyai/honeypot-publish.log}"
trap 'echo "[ERR] Failed at line $LINENO: $BASH_COMMAND" | tee -a "$LOG"' ERR

source "$ENV_FILE"

# Own public IP (OWN_DDNS_HOST in .env, or OWN_IP directly): left out like 192.168./127.
# No name or no answer = no filter.
OWN_IP="${OWN_IP:-}"
if [[ -z "$OWN_IP" && -n "${OWN_DDNS_HOST:-}" ]]; then
    OWN_IP=$(getent ahostsv4 "$OWN_DDNS_HOST" 2>/dev/null | awk 'NR==1{print $1}') || OWN_IP=""
fi
[[ "$OWN_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || OWN_IP=""

BLOG_DIR="${BLOG_DIR:-/mnt/ssd/www/honeypot-blog}"
CONTENT_DIR="${BLOG_DIR}/src/content/reports"
REPORT_DATE="${1:-${REPORT_DATE:-$(date -u -d yesterday '+%Y-%m-%d')}}"
[[ "$REPORT_DATE" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "Fecha no válida: $REPORT_DATE" >&2; exit 1; }
POST_FILE="${CONTENT_DIR}/${REPORT_DATE}.md"

log() { echo "[$(date '+%H:%M:%S')] $*" | tee -a "$LOG"; }

# Evitar doble ejecución
if [[ -f "$POST_FILE" ]]; then
    log "Post de ese día ya existe: $POST_FILE — saltando."
    exit 0
fi

log "=== HONEYPOT PUBLISH ${REPORT_DATE} ==="

# ============================================================
# 1. HONEYAI DATA
# ============================================================
HONEYAI_JSON_FILE="${HONEYAI_JSON_FILE:-${HONEYAI_DIR}/logs/events.json}"
HONEYAI_STATS_SCRIPT="${HONEYAI_STATS_SCRIPT:-${HONEYAI_DIR}/honeyai-stats.py}"

# Every event since a day (YYYY-MM-DD). events.json rotates by size: also read every rotated file
# (suffix = epoch in ms) closed after that day began.
# Own-IP events never reach the stats; with no OWN_IP the pattern matches nothing
events_since() {
    local start_ms f suffix files=()
    start_ms=$(( $(date -u -d "$1" +%s) * 1000 ))
    for f in "$HONEYAI_JSON_FILE".*; do
        suffix="${f##*.}"
        [[ "$suffix" =~ ^[0-9]+$ ]] && (( suffix >= start_ms )) && files+=("$f")
    done
    cat "${files[@]}" "$HONEYAI_JSON_FILE" | grep -avF "\"ip\":\"${OWN_IP:-none}\""
}

HONEYAI_JSON="{}"
if [[ -f "$HONEYAI_JSON_FILE" && -f "$HONEYAI_STATS_SCRIPT" ]]; then
    log "Parsing HoneyAI events..."
    HONEYAI_JSON=$(COMEDY_FILE="${COMEDY_FILE:-${BLOG_DIR}/src/data/comedy.json}" \
        python3 "$HONEYAI_STATS_SCRIPT" <(events_since "$REPORT_DATE") "$REPORT_DATE" 2>/dev/null || echo "{}")
    
    get_val() {
        echo "$HONEYAI_JSON" | python3 -c "import sys, json; print(json.load(sys.stdin).get('$1', $2))" 2>/dev/null || echo "$2"
    }
    
    get_arr() {
        echo "$HONEYAI_JSON" | python3 -c "import sys, json; print('\n'.join(json.load(sys.stdin).get('$1', [])))" 2>/dev/null || echo ""
    }

    get_json_val() {
        echo "$HONEYAI_JSON" | python3 -c "import sys, json; print(json.dumps(json.load(sys.stdin).get('$1', $2)))" 2>/dev/null || echo "$2"
    }
    
    COWRIE_CONNECTIONS=$(get_val "ssh_connections" 0)
    COWRIE_LOGINS=$(get_val "ssh_logins" 0)
    COWRIE_COMMANDS=$(get_val "ssh_commands" 0)
    COWRIE_IPS=$(get_val "ssh_ips" 0)
    
    OC_EVENTS=$(get_val "opencanary_events" 0)
    OC_IPS=$(get_val "opencanary_ips" 0)
    
    GALAH_REQUESTS=$(get_val "galah_requests" 0)
    GALAH_IPS=$(get_val "galah_ips" 0)
    
    UNIQUE_IPS=$(get_val "unique_ips" 0)
    PASSWORDS_UNIDENTIFIED=$(get_val "passwords_unidentified" 0)

    TOP_IPS_RAW=$(get_arr "top_ips")
    TOP_PASS_RAW=$(get_arr "top_passwords")
    TOP_CMDS_RAW=$(get_arr "top_commands")
    FUNNY_PASS_RAW=$(get_arr "funny_passwords")
    FUNNY_CMDS_RAW=$(get_arr "funny_commands")
    HONEYPOT_FILES_RAW=$(get_arr "honeypot_files_accessed")
    GALAH_PATHS_RAW=$(get_arr "galah_top_paths")
    GALAH_AGENTS_RAW=$(get_arr "galah_top_agents")

    BACKFIRE_SCANS=$(get_val "backfire_scans" 0)
    BACKFIRE_IPS=$(get_val "backfire_ips" 0)
    BACKFIRE_PORTS_TALLY_JSON=$(get_json_val "backfire_ports_tally" "[]")
    BACKFIRE_TARGETS_JSON=$(get_json_val "backfire_targets" "[]")

    # New protocol-specific data
    MCP_REQUESTS=$(get_val "mcp_requests" 0)
    MCP_IPS=$(get_val "mcp_ips" 0)
    MCP_TOOLS_RAW=$(get_arr "mcp_tools_called")
    MSSQL_EVENTS=$(get_val "mssql_events" 0)
    MSSQL_IPS=$(get_val "mssql_ips" 0)
    MSSQL_CREDS_RAW=$(get_arr "mssql_top_credentials")
    SNMP_EVENTS=$(get_val "snmp_events" 0)
    SNMP_IPS=$(get_val "snmp_ips" 0)
    SNMP_COMMUNITIES_RAW=$(get_arr "snmp_top_communities")
    PORTSCAN_EVENTS=$(get_val "portscan_events" 0)
    PORTSCAN_IPS=$(get_val "portscan_ips" 0)
    PORTSCAN_TOP_PORTS_JSON=$(get_json_val "portscan_top_ports" "[]")
    PROTOCOL_BREAKDOWN_JSON=$(get_json_val "protocol_breakdown" "[]")
    PROMPT_INJECTION_BLOCKED=$(get_val "prompt_injection_blocked" 0)
    IDENTITY_LEAK_BLOCKED=$(get_val "identity_leak_blocked" 0)
else
    log "WARNING: HoneyAI files not found. Setting metrics to 0."
    COWRIE_CONNECTIONS=0; COWRIE_LOGINS=0; COWRIE_COMMANDS=0; COWRIE_IPS=0
    UNIQUE_IPS=0; PASSWORDS_UNIDENTIFIED=0
    OC_EVENTS=0; OC_IPS=0
    GALAH_REQUESTS=0; GALAH_IPS=0
    TOP_IPS_RAW=""; TOP_PASS_RAW=""; TOP_CMDS_RAW=""
    FUNNY_PASS_RAW=""; FUNNY_CMDS_RAW=""; HONEYPOT_FILES_RAW=""
    GALAH_PATHS_RAW=""; GALAH_AGENTS_RAW=""
    BACKFIRE_SCANS=0; BACKFIRE_IPS=0
    BACKFIRE_PORTS_TALLY_JSON="[]"
    BACKFIRE_TARGETS_JSON="[]"
    MCP_REQUESTS=0; MCP_IPS=0; MCP_TOOLS_RAW=""
    MSSQL_EVENTS=0; MSSQL_IPS=0; MSSQL_CREDS_RAW=""
    SNMP_EVENTS=0; SNMP_IPS=0; SNMP_COMMUNITIES_RAW=""
    PORTSCAN_EVENTS=0; PORTSCAN_IPS=0
    PORTSCAN_TOP_PORTS_JSON="[]"; PROTOCOL_BREAKDOWN_JSON="[]"
    PROMPT_INJECTION_BLOCKED=0; IDENTITY_LEAK_BLOCKED=0
fi

# 1.5 CANARYTOKEN DATA
CANARY_JSON="${CANARY_JSON:-${SCRIPTS_DIR}/.canarytoken-triggers.json}"
CANARY_TRIGGERS=0
if [[ -f "$CANARY_JSON" ]]; then
    CANARY_TRIGGERS=$(python3 - "$CANARY_JSON" "$REPORT_DATE" << 'CANARYEOF'
import json, sys, re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

def utc_day(ts):
    # Mail Date header to its UTC day; anything else: the date written in it
    try:
        return parsedate_to_datetime(ts).astimezone(timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        m = re.search(r'\d{1,2}\s+[A-Za-z]+\s+\d{4}', ts)
        return datetime.strptime(m.group(0), "%d %b %Y").strftime("%Y-%m-%d") if m else ""

count = 0
try:
    for t in json.load(open(sys.argv[1])):
        try:
            count += utc_day(t.get('timestamp', '')) == sys.argv[2]
        except Exception:
            pass
except Exception:
    pass
print(count)
CANARYEOF
    ) 2>/dev/null || CANARY_TRIGGERS=0
fi

# ============================================================
# 3. ABUSEIPDB COUNT (Grepping from HoneyAI log)
# ============================================================
ABUSE_REPORTED=0
HONEYAI_LOG_FILE="${HONEYAI_LOG_FILE:-${HONEYAI_DIR}/logs/honeyai.log}"
if [[ -f "$HONEYAI_LOG_FILE" ]]; then
    set +o pipefail
    # honeyai.log, honeyai1.log... (winston rotation)
    ABUSE_REPORTED=$(cat "${HONEYAI_LOG_FILE%.log}"*.log 2>/dev/null | grep -a "\"timestamp\":\"${REPORT_DATE}T" | grep -a -c "AbuseIPDB: reported" || true)
    set -o pipefail
    [[ "$ABUSE_REPORTED" =~ ^[0-9]+$ ]] || ABUSE_REPORTED=0
fi

# ============================================================
# 3c. SURICATA IDS DATA
# ============================================================
SURICATA_LOG="${SURICATA_LOG:-/var/log/suricata/eve.json}"
SURICATA_ALERTS=0
SURICATA_IPS=0
SURICATA_TOP_SIGS_RAW=""
SURICATA_CATEGORIES_RAW=""

if [[ -f "$SURICATA_LOG" ]]; then
    SURI_RAW=$(SURICATA_LOG="$SURICATA_LOG" python3 "${SCRIPTS_DIR}/suricata-stats.py" "$REPORT_DATE" 2>/dev/null || echo "0|0||")
    SURICATA_ALERTS=$(echo "$SURI_RAW" | cut -d'|' -f1)
    SURICATA_IPS=$(echo "$SURI_RAW" | cut -d'|' -f2)
    # "ET DYN_DNS ... *.duckdns" would tell the world which dynamic DNS the house uses
    SURICATA_TOP_SIGS_RAW=$(echo "$SURI_RAW" | cut -d'|' -f3 | tr ';;' '\n' | grep -vi 'duckdns' || true)
    SURICATA_CATEGORIES_RAW=$(echo "$SURI_RAW" | cut -d'|' -f4 | tr ';;' '\n')
fi

# ============================================================
# 4. DETERMINAR SEVERIDAD
# ============================================================
# Suricata stays out: it alerts on the same traffic, and until 13-nov-2026 it also counted the LAN's own
TOTAL_EVENTS=$((COWRIE_CONNECTIONS + OC_EVENTS + MCP_REQUESTS + PORTSCAN_EVENTS))

# Compared with the median of the last 30 reports before this day (same sum of fields):
# critical >= 2x, high >= 1.25x, low <= 0.5x, medium in between or with no history
SEVERITY=$(python3 - "$CONTENT_DIR" "$REPORT_DATE" "$TOTAL_EVENTS" << 'SEVEOF' 2>/dev/null || echo medium
import os, re, statistics, sys
content_dir, day, total = sys.argv[1], sys.argv[2], int(sys.argv[3])
keys = ("cowrie_connections", "opencanary_events", "mcp_requests", "portscan_events")
names = sorted(n for n in os.listdir(content_dir) if re.fullmatch(r"\d{4}-\d{2}-\d{2}\.md", n) and n[:10] < day)
history = []
for n in names[-30:]:
    with open(os.path.join(content_dir, n), errors="replace") as f:
        head = f.read().split("\n---", 1)[0]
    history.append(sum(int(v) for k, v in re.findall(r"^(\w+): (\d+)\s*$", head, re.M) if k in keys))
median = statistics.median(history) if history else 0
ratio = total / median if median else 1
print("quiet" if total == 0 else "critical" if ratio >= 2 else "high" if ratio >= 1.25 else "low" if ratio <= 0.5 else "medium")
SEVEOF
)

# ============================================================
# 5. BUILD YAML ARRAYS
# ============================================================
build_yaml_array() {
    local items="$1"
    if [[ -z "$items" ]]; then echo "[]"; return; fi
    local result="["
    local first=true
    while IFS= read -r item; do
        [[ -z "$item" ]] && continue
        # Escape backslash and double-quote for YAML string safety
        item="${item//\\/\\\\}"
        item="${item//\"/\\\"}"
        $first || result+=", "
        result+="\"${item}\""
        first=false
    done <<< "$items"
    result+="]"
    echo "$result"
}

TOP_IPS_YAML=$(build_yaml_array "$TOP_IPS_RAW")
TOP_PASS_YAML=$(build_yaml_array "$TOP_PASS_RAW")
TOP_CMDS_YAML=$(build_yaml_array "$TOP_CMDS_RAW")
FUNNY_PASS_YAML=$(build_yaml_array "$FUNNY_PASS_RAW")
FUNNY_CMDS_YAML=$(build_yaml_array "$FUNNY_CMDS_RAW")
GALAH_PATHS_YAML=$(build_yaml_array "$GALAH_PATHS_RAW")
GALAH_AGENTS_YAML=$(build_yaml_array "$GALAH_AGENTS_RAW")
HONEYPOT_FILES_YAML=$(build_yaml_array "$HONEYPOT_FILES_RAW")
SURICATA_SIGS_YAML=$(build_yaml_array "$SURICATA_TOP_SIGS_RAW")
SURICATA_CATS_YAML=$(build_yaml_array "$SURICATA_CATEGORIES_RAW")
MCP_TOOLS_YAML=$(build_yaml_array "$MCP_TOOLS_RAW")
MSSQL_CREDS_YAML=$(build_yaml_array "$MSSQL_CREDS_RAW")
SNMP_COMMUNITIES_YAML=$(build_yaml_array "$SNMP_COMMUNITIES_RAW")

# ============================================================
# 6. GENERAR MARKDOWN
# ============================================================
log "Generando ${POST_FILE}..."

HUMAN_DATE=$(LC_ALL=C date -u -d "$REPORT_DATE" '+%-d %B %Y')

cat > "$POST_FILE" << MDEOF
---
date: ${REPORT_DATE}
cowrie_connections: ${COWRIE_CONNECTIONS}
cowrie_logins: ${COWRIE_LOGINS}
cowrie_commands: ${COWRIE_COMMANDS}
cowrie_ips: ${COWRIE_IPS}
opencanary_events: ${OC_EVENTS}
opencanary_ips: ${OC_IPS}
canarytoken_triggers: ${CANARY_TRIGGERS}
top_ips: ${TOP_IPS_YAML}
top_commands: ${TOP_CMDS_YAML}
top_passwords: ${TOP_PASS_YAML}
passwords_unidentified: ${PASSWORDS_UNIDENTIFIED}
unique_ips: ${UNIQUE_IPS}
abuseipdb_reported: ${ABUSE_REPORTED}
galah_requests: ${GALAH_REQUESTS}
galah_ips: ${GALAH_IPS}
galah_top_paths: ${GALAH_PATHS_YAML}
galah_top_agents: ${GALAH_AGENTS_YAML}
severity: ${SEVERITY}
funny_passwords: ${FUNNY_PASS_YAML}
funny_commands: ${FUNNY_CMDS_YAML}
honeypot_files_accessed: ${HONEYPOT_FILES_YAML}
suricata_alerts: ${SURICATA_ALERTS}
suricata_ips: ${SURICATA_IPS}
suricata_top_signatures: ${SURICATA_SIGS_YAML}
suricata_categories: ${SURICATA_CATS_YAML}
backfire_scans: ${BACKFIRE_SCANS}
backfire_ips: ${BACKFIRE_IPS}
backfire_ports_tally: ${BACKFIRE_PORTS_TALLY_JSON}
backfire_targets: ${BACKFIRE_TARGETS_JSON}
mcp_requests: ${MCP_REQUESTS}
mcp_ips: ${MCP_IPS}
mcp_tools_called: ${MCP_TOOLS_YAML}
mssql_events: ${MSSQL_EVENTS}
mssql_ips: ${MSSQL_IPS}
mssql_top_credentials: ${MSSQL_CREDS_YAML}
snmp_events: ${SNMP_EVENTS}
snmp_ips: ${SNMP_IPS}
snmp_top_communities: ${SNMP_COMMUNITIES_YAML}
portscan_events: ${PORTSCAN_EVENTS}
portscan_ips: ${PORTSCAN_IPS}
portscan_top_ports: ${PORTSCAN_TOP_PORTS_JSON}
protocol_breakdown: ${PROTOCOL_BREAKDOWN_JSON}
prompt_injection_blocked: ${PROMPT_INJECTION_BLOCKED}
identity_leak_blocked: ${IDENTITY_LEAK_BLOCKED}
---

Automated report for ${HUMAN_DATE} (UTC day). **${UNIQUE_IPS}** unique IPs were seen across all protocols.
MDEOF

# A section only when there is something to tell: "0 events from 0 IPs" says nothing
section() {  # count, title, text
    (( $1 > 0 )) || return 0
    printf '\n## %s\n\n%s\n' "$2" "$3" >> "$POST_FILE"
}
SSH_TEXT="**${COWRIE_CONNECTIONS}** SSH events, **${COWRIE_LOGINS}** of them authentication attempts, from **${COWRIE_IPS}** unique IPs.
The honeypot accepts any password, so an accepted login does not mean a password was guessed."
(( COWRIE_COMMANDS > 0 )) && SSH_TEXT+="
Attackers sent **${COWRIE_COMMANDS}** commands to the simulated system."
(( PASSWORDS_UNIDENTIFIED > 0 )) && SSH_TEXT+="
Password attempts (all services) not matched against the password dictionary, and therefore not listed: **${PASSWORDS_UNIDENTIFIED}**."
section "$COWRIE_CONNECTIONS" "SSH Activity (HoneyAI)" "$SSH_TEXT"
section "$OC_EVENTS" "Multi-Protocol Decoys (HoneyAI)" "**${OC_EVENTS}** events from **${OC_IPS}** distinct IPs on the simulated FTP, Telnet, SMTP, MySQL, MSSQL, Redis, Git, VNC, RDP, SNMP and MCP services."
section "$GALAH_REQUESTS" "HTTP Web Service (HoneyAI)" "The web service received **${GALAH_REQUESTS}** HTTP requests from **${GALAH_IPS}** unique IPs."
section "$MCP_REQUESTS" "MCP Agent Trap" "The MCP decoy server received **${MCP_REQUESTS}** requests from **${MCP_IPS}** unique IPs."
section "$MSSQL_EVENTS" "MSSQL Honeypot" "The MSSQL decoy received **${MSSQL_EVENTS}** authentication events from **${MSSQL_IPS}** IPs."
section "$SNMP_EVENTS" "SNMP Honeypot" "The SNMP trap received **${SNMP_EVENTS}** queries from **${SNMP_IPS}** IPs probing community strings and OIDs."
section "$PORTSCAN_EVENTS" "Portscan Detection" "Detected **${PORTSCAN_EVENTS}** incoming port scan events from **${PORTSCAN_IPS}** unique IPs."
section "$((PROMPT_INJECTION_BLOCKED + IDENTITY_LEAK_BLOCKED))" "AI Defense Stats" "Blocked **${PROMPT_INJECTION_BLOCKED}** prompt injection attempts and **${IDENTITY_LEAK_BLOCKED}** identity leak attempts."
section "$BACKFIRE_SCANS" "Active Defense (Operation Spine)" "Reverse port scans against attacker IPs found open ports on **${BACKFIRE_IPS}** hosts (**${BACKFIRE_SCANS}** scan results)."
section "$SURICATA_ALERTS" "Network IDS (Suricata)" "The network intrusion detection system generated **${SURICATA_ALERTS}** alerts from **${SURICATA_IPS}** unique source IPs.
Suricata monitors all traffic on the primary network interface using Emerging Threats + AlienVault OTX rulesets."
section "$ABUSE_REPORTED" "Community Reporting" "**${ABUSE_REPORTED}** reports were sent automatically to the AbuseIPDB community database."

log "Post generado OK: ${POST_FILE}"

# ============================================================
# 7. GENERATE COUNTRY STATS (geolocation data for /stats page)
# ============================================================
COUNTRY_STATS_SCRIPT="${COUNTRY_STATS_SCRIPT:-${SCRIPTS_DIR}/generate-country-stats.sh}"
# The geo cache stays in logs/ and not in /tmp (tmpfs: lost on every reboot). The container can write
# in logs/, so a symlink planted as the cache is not followed.
GEO_CACHE="$(dirname "$HONEYAI_JSON_FILE")/.geo-cache.json"
if [[ -f "$COUNTRY_STATS_SCRIPT" && -f "$HONEYAI_JSON_FILE" && ! -L "$GEO_CACHE" ]]; then
    log "Generating country stats..."
    # The 30 days up to the report day, rotated files included (one file alone starts from 0 at each rotation)
    LAST_DAY="$REPORT_DATE" WINDOW_DAYS=30 GEO_CACHE_FILE="$GEO_CACHE" \
        bash "$COUNTRY_STATS_SCRIPT" <(events_since "$(date -u -d "$REPORT_DATE -29 days" +%F)") \
        "${BLOG_DIR}/src/data/country-stats.json" >> "$LOG" 2>&1 || log "WARNING: country stats failed (non-blocking)"
else
    log "Skipping country stats (script or events not found)"
fi

# ============================================================
# 7b. IoC FEED (read by api/v1/ioc.js from public/ioc-data.json)
# ============================================================
# Built from the report day, complete. It used to be a copy of the dashboard's "today", empty at 03:10
OPSEC_TERMS_FILE="${OPSEC_TERMS_FILE:-$(dirname "$HONEYAI_STATS_SCRIPT")/.opsec-terms}"
python3 - <(printf '%s' "$HONEYAI_JSON") "${BLOG_DIR}/public/ioc-data.json" "$OPSEC_TERMS_FILE" "$OWN_IP" "$REPORT_DATE" "$GEO_CACHE" << 'IOCEOF' >> "$LOG" 2>&1 || log "WARNING: IoC feed not updated (non-blocking)"
# Published only if there is data, and with no private address nor internal term in it
import ipaddress, json, os, re, sys
src, dst, terms_file, own, day, geo_file = sys.argv[1:7]

def skip(why):
    sys.exit(f"IoC feed not updated: {why}")

terms = [own] + [t.strip().lower() for t in os.environ.get("OPSEC_FILTER_TERMS", "").split(",")]
if os.path.isfile(terms_file):
    terms += [l.strip().lower() for l in open(terms_file) if not l.startswith("#")]

def leaks(value):
    text = json.dumps(value, ensure_ascii=False).lower()
    if any(t and t in text for t in terms):
        return True
    for token in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|[0-9a-f]*:[0-9a-f]*:[0-9a-f:]*", text):
        try:
            if not ipaddress.ip_address(token).is_global:
                return True
        except ValueError:
            pass
    return False

try:
    stats = json.load(open(src, encoding="utf-8"))
except ValueError:
    stats = {}
ips = [x for x in stats.get("feed_ips", []) if not leaks(x)]
if not ips:
    skip("no indicators for this day")
try:
    geo = json.load(open(geo_file, encoding="utf-8"))
except (OSError, ValueError):
    geo = {}
cc = lambda ip: geo.get(ip, {}).get("cc", "??").replace("??", "")
countries = {}
for x in ips:
    if cc(x["ip"]):
        countries[cc(x["ip"])] = countries.get(cc(x["ip"]), 0) + 1
data = {
    "version": "1.1",
    "generated": day,
    "stats": {
        "total_attacks": sum(p["events"] for p in stats.get("protocol_breakdown", [])),
        "http_probes": stats.get("galah_requests", 0),
        "unique_ips": stats.get("unique_ips", 0),
    },
    "indicators": [{"type": "ipv6" if ":" in x["ip"] else "ipv4", "value": x["ip"], "country": cc(x["ip"]), "events": x["events"]}
                   for x in ips],
    "geo_summary": [{"country": c, "count": n} for c, n in sorted(countries.items(), key=lambda x: -x[1])],
    "cve_detections": [c for c in stats.get("cve_scanner", {}).get("cve_detections", []) if not leaks(c)],
    "mitre_tactics": stats.get("cve_scanner", {}).get("mitre_tactics", []),
}
if leaks(data):
    skip("contains an internal term, the own IP or a private address")
with open(dst + ".tmp", "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
os.replace(dst + ".tmp", dst)
print(f"IoC feed updated ({len(data['indicators'])} indicators)")
IOCEOF

# ============================================================
# 8. DEPLOY A VERCEL (build en cloud)
# ============================================================
cd "$BLOG_DIR"

tg() {
    curl -s -X POST "https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage" \
        --data-urlencode "chat_id=${TELEGRAM_CHAT_ID}" \
        --data-urlencode "text=$1" \
        -d parse_mode="HTML" > /dev/null 2>&1 || true
}

log "Deploying a Vercel..."
export VERCEL_TELEMETRY_DISABLED=1
# Si la build falla, el post del día va a cuarentena (fuera del blog) y se reintenta sin él:
# un post malo no puede congelar el blog. Si tampoco sale sin él, el post no era la causa: vuelve.
# Antes se reintenta una vez con el post puesto (un fallo pasajero de vercel no debe condenar un post bueno).
DEPLOY_RETRY_WAIT="${DEPLOY_RETRY_WAIT:-60}"
QUARANTINE_DIR="${QUARANTINE_DIR:-${SCRIPTS_DIR}/blog-quarantine}"
if ! vercel --prod --yes >> "$LOG" 2>&1 && { log "Deploy falló: reintentando con el post en ${DEPLOY_RETRY_WAIT}s..."; sleep "$DEPLOY_RETRY_WAIT"; ! vercel --prod --yes >> "$LOG" 2>&1; }; then
    mkdir -p "$QUARANTINE_DIR"
    mv "$POST_FILE" "${QUARANTINE_DIR}/report-${REPORT_DATE}.md"
    log "Deploy falló: post en cuarentena (${QUARANTINE_DIR}/report-${REPORT_DATE}.md), reintentando sin él..."
    if vercel --prod --yes >> "$LOG" 2>&1; then
        tg "⚠️ <b>Honeypot Blog</b>: la build falló con el reporte ${REPORT_DATE}. Post en cuarentena en ${QUARANTINE_DIR}, blog publicado sin él."
        log "Deploy completado sin el post del día."
        exit 1
    fi
    mv "${QUARANTINE_DIR}/report-${REPORT_DATE}.md" "$POST_FILE"
    tg "❌ <b>Honeypot Blog</b>: deploy fallido también sin el reporte ${REPORT_DATE}. Revisar ${LOG}."
    log "ERROR: deploy fallido también sin el post; post restaurado."
    exit 1
fi

log "Deploy completado."

# ============================================================
# 8. NOTIFICAR TELEGRAM
# ============================================================
MSG=$(printf '🌐 <b>Honeypot Blog actualizado</b>\n📅 %s — Severidad: %s\n🔗 <a href="https://honey-ai.dev/reports/%s">Ver reporte →</a>' "$REPORT_DATE" "$SEVERITY" "$REPORT_DATE")

# Success message off (2026-11-17); failures above still notify
# tg "$MSG"

# ============================================================
# 9. AUTO-POST MASTODON — disabled, set MASTODON_TOKEN to enable
# ============================================================
log "Mastodon: MASTODON_TOKEN not set, skipping."


log "=== DONE ==="
