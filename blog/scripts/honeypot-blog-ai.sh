#!/usr/bin/env bash
# =============================================================================
# honeypot-blog-ai.sh — Generates AI threat analysis blog post
# Runs AFTER honeypot-publish.sh (which generates the data report .md)
# Uses local Ollama model to write the blog post
# =============================================================================
set -euo pipefail
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Paths are overridable from the environment; defaults are a generic install, see blog/README.md.
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/honeyai/scripts}"
ENV_FILE="${ENV_FILE:-${SCRIPTS_DIR}/.env}"
source "$ENV_FILE"

# === CONFIG ===
TODAY="${TODAY:-$(date '+%Y-%m-%d')}"
BLOG_DIR="${BLOG_DIR:-/mnt/ssd/www/honeypot-blog}"
REPORT_FILE="${BLOG_DIR}/src/content/reports/${TODAY}.md"
BLOG_FILE="${BLOG_FILE:-${BLOG_DIR}/src/content/blog/${TODAY}.md}"
LOG="${LOG:-${SCRIPTS_DIR}/honeypot-publish.log}"
AI_MODEL="${AI_MODEL:-claude-haiku-5-5}"
OLLAMA_MODEL="${OLLAMA_MODEL:-qwen2.5:1.5b}"  # fallback if the Claude API fails
OLLAMA_URL="${OLLAMA_URL:-http://localhost:11434}"
DRY="${DRY:-0}"  # DRY=1: skip daily summary cleanup and Vercel deploy (testing)

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] BLOG-AI: $1" >> "$LOG" 2>/dev/null || true; }

log "=== AI BLOG GENERATION START ==="

# Check report exists
if [[ ! -f "$REPORT_FILE" ]]; then
    log "ERROR: Report not found: $REPORT_FILE — run honeypot-publish.sh first"
    exit 1
fi

# Don't regenerate if blog already exists
if [[ -f "$BLOG_FILE" ]]; then
    log "Blog post already exists: $BLOG_FILE — skipping"
    exit 0
fi

# Ensure blog content directory exists
mkdir -p "${BLOG_DIR}/src/content/blog"

# === Extract data from report frontmatter ===
FRONTMATTER=$(sed -n '/^---$/,/^---$/p' "$REPORT_FILE" | sed '1d;$d')

get_val() { echo "$FRONTMATTER" | grep "^${1}:" | head -1 | cut -d: -f2- | tr -d ' ' || echo "0"; }

COWRIE_CONN=$(get_val cowrie_connections)
COWRIE_LOGINS=$(get_val cowrie_logins)
COWRIE_CMDS=$(get_val cowrie_commands)
COWRIE_IPS=$(get_val cowrie_ips)
OC_EVENTS=$(get_val opencanary_events)
OC_IPS=$(get_val opencanary_ips)
GALAH_REQ=$(get_val galah_requests)
GALAH_IPS=$(get_val galah_ips)
SEVERITY=$(get_val severity)
ABUSE_REPORTED=$(get_val abuseipdb_reported)
CANARY_TRIGGERS=$(get_val canarytoken_triggers)
SURI_ALERTS=$(get_val suricata_alerts)
SURI_IPS=$(get_val suricata_ips)
SURI_SIGS=$(echo "$FRONTMATTER" | grep '^suricata_top_signatures:' | head -1 | cut -d: -f2- | tr -d '\r' | xargs || echo "[]")
SURI_CATS=$(echo "$FRONTMATTER" | grep '^suricata_categories:' | head -1 | cut -d: -f2- | tr -d '\r' | xargs || echo "[]")
BACKFIRE_SCANS=$(get_val backfire_scans)
BACKFIRE_IPS=$(get_val backfire_ips)
BACKFIRE_TARGETS=$(echo "$FRONTMATTER" | grep '^backfire_targets:' | head -1 | cut -d: -f2- | tr -d '\r' | xargs || echo "[]")

# New protocol data
MCP_REQ=$(get_val mcp_requests)
MCP_IPS_COUNT=$(get_val mcp_ips)
MCP_TOOLS=$(echo "$FRONTMATTER" | grep '^mcp_tools_called:' | cut -d: -f2-)
MSSQL_EVENTS_COUNT=$(get_val mssql_events)
MSSQL_IPS_COUNT=$(get_val mssql_ips)
SNMP_EVENTS_COUNT=$(get_val snmp_events)
SNMP_IPS_COUNT=$(get_val snmp_ips)
PORTSCAN_EVENTS_COUNT=$(get_val portscan_events)
PORTSCAN_IPS_COUNT=$(get_val portscan_ips)
PROMPT_INJECTION_BLOCKED=$(get_val prompt_injection_blocked)
IDENTITY_LEAK_BLOCKED=$(get_val identity_leak_blocked)

# Canary token details from IMAP reader
CANARY_DETAILS="No canary tokens triggered"
CANARY_JSON="${CANARY_JSON:-${SCRIPTS_DIR}/.canarytoken-triggers.json}"
if [[ -f "$CANARY_JSON" ]] && [[ "${CANARY_TRIGGERS:-0}" -gt 0 ]]; then
    export CANARY_JSON
    CANARY_DETAILS=$(python3 <<'CANARY_PY'
import json, os, re
# Attacker-controlled text going into the prompt: plain characters only, capped
clean = lambda v, n: re.sub(r"[^\w .,;:/()+=-]", "", str(v))[:n]
cj = os.environ.get("CANARY_JSON", "")
if cj and os.path.isfile(cj):
    d = json.load(open(cj))
    for t in d[-5:]:
        tt = clean(t.get("token_type", "?"), 30)
        ip = clean(t.get("source_ip", "?"), 45)
        ua = clean(t.get("user_agent", "?"), 100)
        print(f"  {tt} token from {ip} - user-agent: {ua}")
CANARY_PY
    )
fi

# For arrays, extract differently
TOP_IPS=$(echo "$FRONTMATTER" | grep '^top_ips:' | cut -d: -f2-)
TOP_PASS=$(echo "$FRONTMATTER" | grep '^top_passwords:' | cut -d: -f2-)
GALAH_PATHS=$(echo "$FRONTMATTER" | grep '^galah_top_paths:' | cut -d: -f2-)

TOTAL_IPS=$((${COWRIE_IPS:-0} + ${OC_IPS:-0} + ${GALAH_IPS:-0}))
TOTAL_EVENTS=$((${COWRIE_CONN:-0} + ${OC_EVENTS:-0} + ${GALAH_REQ:-0}))

# === Malware capture data ===
MALWARE_SUMMARY="No malware captured today"
MALWARE_COUNT=0
MALWARE_FILE="${SCRIPTS_DIR}/.malware-daily-summary"
if [[ -f "$MALWARE_FILE" ]]; then
    MALWARE_COUNT=$(wc -l < "$MALWARE_FILE")
    MALWARE_DETAILS=$(cat "$MALWARE_FILE" | head -5)
    MALWARE_SUMMARY="Malware samples captured: $MALWARE_COUNT. Details: $MALWARE_DETAILS"
fi

# === Endlessh tarpit data ===
ENDLESSH_SUMMARY="No tarpit data"
E_FILE="${SCRIPTS_DIR}/.endlessh-daily-summary"
[[ -f "$E_FILE" ]] && { IFS="|" read -r E_TRAPPED E_IPS E_TIME < "$E_FILE"; ENDLESSH_SUMMARY="Trapped $E_TRAPPED connections from $E_IPS IPs, wasted $E_TIME"; }

# === GeoIP country data ===
GEOIP_DATA="No GeoIP data"
[[ -f "${SCRIPTS_DIR}/.geoip-daily-summary" ]] && GEOIP_DATA=$(cat "${SCRIPTS_DIR}/.geoip-daily-summary")

# === TTY attacker commands ===
TTY_DATA="No TTY sessions"
[[ -f "${SCRIPTS_DIR}/.tty-daily-summary" ]] && TTY_DATA=$(cat "${SCRIPTS_DIR}/.tty-daily-summary")

# === Truncate long data fields to prevent prompt bloat ===
# (SSH keys in top_commands can be 500+ chars alone)
truncate_field() { local val="$1"; local max="${2:-200}"; [[ ${#val} -gt $max ]] && { echo "${val:0:$max}..." | iconv -c -f UTF-8 -t UTF-8; } || echo "$val"; }
TOP_IPS=$(truncate_field "$TOP_IPS" 200)
TOP_PASS=$(truncate_field "$TOP_PASS" 200)
GALAH_PATHS=$(truncate_field "$GALAH_PATHS" 200)
TTY_DATA=$(truncate_field "$TTY_DATA" 300)
GEOIP_DATA=$(truncate_field "$GEOIP_DATA" 300)
CANARY_DETAILS=$(truncate_field "$CANARY_DETAILS" 200)
MALWARE_SUMMARY=$(truncate_field "$MALWARE_SUMMARY" 200)
ENDLESSH_SUMMARY=$(truncate_field "$ENDLESSH_SUMMARY" 200)
BACKFIRE_TARGETS=$(truncate_field "$BACKFIRE_TARGETS" 200)
MCP_TOOLS=$(truncate_field "${MCP_TOOLS:-}" 200)
# Remove Suricata sigs/cats arrays (too verbose for prompt, just use alert counts)
SURI_SIGS=""
SURI_CATS=""


PROMPT=$(cat << 'PROMPTEOF'
Cybersecurity analyst writing daily threat blog for honey-ai.dev (Raspberry Pi 5 honeypot, Spain). Write 400-600 word analysis for DATE_PLACEHOLDER. English, factual, ## headers. No YAML frontmatter.

Data: SSH COWRIE_CONN_PH conn/COWRIE_LOGINS_PH logins/COWRIE_CMDS_PH cmds/COWRIE_IPS_PH IPs. Multi-protocol(FTP/Telnet/SMTP/MySQL/Redis/Git/VNC/RDP): OC_EVENTS_PH events/OC_IPS_PH IPs. HTTP: GALAH_REQ_PH req/GALAH_IPS_PH IPs. Suricata IDS: SURI_ALERTS_PH alerts/SURI_IPS_PH IPs. Severity: SEVERITY_PH. Total ~TOTAL_IPS_PH attackers. AbuseIPDB: ABUSE_PH reported.
Top IPs: TOP_IPS_PH
Top passwords: TOP_PASS_PH
HTTP paths: GALAH_PATHS_PH
GeoIP: GEOIP_PH
Tarpit: ENDLESSH_PH
Malware: MALWARE_PH
Canarytokens: CANARY_PH triggers. CANARY_DETAILS_PH
Backfire scans: BACKFIRE_SCANS_PH scans/BACKFIRE_IPS_PH open. Targets: BACKFIRE_TARGETS_PH
MCP trap: MCP_REQ_PH req/MCP_IPS_PH IPs. Tools: MCP_TOOLS_PH
MSSQL: MSSQL_EVENTS_PH/MSSQL_IPS_PH. SNMP: SNMP_EVENTS_PH/SNMP_IPS_PH. Portscans: PORTSCAN_EVENTS_PH/PORTSCAN_IPS_PH.
AI defense: PROMPT_INJECTION_PH injection blocked, IDENTITY_LEAK_PH leak blocked.
TTY commands: TTY_PH

Sections (skip if data=0): Threat Overview, Geographic Analysis, SSH Brute Force, Post-Exploitation, Web Scanning, IDS & Scan Intel, Malware, Tarpit, Canarytokens, MCP Trap, Portscans, AI Defense, Community Defense.
Rules: use only provided numbers, no invented data, end with Pi5/Spain/open-source note.
PROMPTEOF
)

# Replace placeholders
PROMPT="${PROMPT//DATE_PLACEHOLDER/$TODAY}"
PROMPT="${PROMPT//COWRIE_CONN_PH/$COWRIE_CONN}"
PROMPT="${PROMPT//COWRIE_LOGINS_PH/$COWRIE_LOGINS}"
PROMPT="${PROMPT//COWRIE_CMDS_PH/$COWRIE_CMDS}"
PROMPT="${PROMPT//COWRIE_IPS_PH/$COWRIE_IPS}"
PROMPT="${PROMPT//OC_EVENTS_PH/$OC_EVENTS}"
PROMPT="${PROMPT//OC_IPS_PH/$OC_IPS}"
PROMPT="${PROMPT//GALAH_REQ_PH/$GALAH_REQ}"
PROMPT="${PROMPT//GALAH_IPS_PH/$GALAH_IPS}"
PROMPT="${PROMPT//SURI_ALERTS_PH/$SURI_ALERTS}"
PROMPT="${PROMPT//SURI_IPS_PH/$SURI_IPS}"
PROMPT="${PROMPT//SURI_SIGS_PH/$SURI_SIGS}"
PROMPT="${PROMPT//SURI_CATS_PH/$SURI_CATS}"
PROMPT="${PROMPT//SEVERITY_PH/$SEVERITY}"
PROMPT="${PROMPT//TOTAL_IPS_PH/$TOTAL_IPS}"
PROMPT="${PROMPT//ABUSE_PH/$ABUSE_REPORTED}"
PROMPT="${PROMPT//TOP_IPS_PH/$TOP_IPS}"
PROMPT="${PROMPT//TOP_PASS_PH/$TOP_PASS}"
PROMPT="${PROMPT//GALAH_PATHS_PH/$GALAH_PATHS}"
PROMPT="${PROMPT//CANARY_PH/$CANARY_TRIGGERS}"
PROMPT="${PROMPT//CANARY_DETAILS_PH/$CANARY_DETAILS}"
PROMPT="${PROMPT//MALWARE_PH/$MALWARE_SUMMARY}"
PROMPT="${PROMPT//ENDLESSH_PH/$ENDLESSH_SUMMARY}"
PROMPT="${PROMPT//GEOIP_PH/$GEOIP_DATA}"
PROMPT="${PROMPT//TTY_PH/$TTY_DATA}"
PROMPT="${PROMPT//BACKFIRE_SCANS_PH/$BACKFIRE_SCANS}"
PROMPT="${PROMPT//BACKFIRE_IPS_PH/$BACKFIRE_IPS}"
PROMPT="${PROMPT//BACKFIRE_TARGETS_PH/$BACKFIRE_TARGETS}"
PROMPT="${PROMPT//MCP_REQ_PH/$MCP_REQ}"
PROMPT="${PROMPT//MCP_IPS_PH/$MCP_IPS_COUNT}"
PROMPT="${PROMPT//MCP_TOOLS_PH/$MCP_TOOLS}"
PROMPT="${PROMPT//MSSQL_EVENTS_PH/$MSSQL_EVENTS_COUNT}"
PROMPT="${PROMPT//MSSQL_IPS_PH/$MSSQL_IPS_COUNT}"
PROMPT="${PROMPT//SNMP_EVENTS_PH/$SNMP_EVENTS_COUNT}"
PROMPT="${PROMPT//SNMP_IPS_PH/$SNMP_IPS_COUNT}"
PROMPT="${PROMPT//PORTSCAN_EVENTS_PH/$PORTSCAN_EVENTS_COUNT}"
PROMPT="${PROMPT//PORTSCAN_IPS_PH/$PORTSCAN_IPS_COUNT}"
PROMPT="${PROMPT//PROMPT_INJECTION_PH/$PROMPT_INJECTION_BLOCKED}"
PROMPT="${PROMPT//IDENTITY_LEAK_PH/$IDENTITY_LEAK_BLOCKED}"

# Write prompt to temp file to avoid bash expansion issues with special chars ($, >>, quotes)
PROMPT_TMP=$(mktemp)
JSON_TMP=$(mktemp)
printf '%s' "$PROMPT" > "$PROMPT_TMP"

# === Call Claude (Anthropic API, key in .env); if it fails, Ollama on Debian ===
log "Sending prompt to Claude (${AI_MODEL})..."
python3 - "$PROMPT_TMP" "$JSON_TMP" "$AI_MODEL" << 'JSONEOF'
import json, sys
json.dump({'model': sys.argv[3], 'max_tokens': 4000, 'output_config': {'effort': 'low'},
           'messages': [{'role': 'user', 'content': open(sys.argv[1]).read()}]}, open(sys.argv[2], 'w'))
JSONEOF
# The key goes to curl as config on stdin (printf is a builtin): never in a process argv
RESP=$(printf 'header = "x-api-key: %s"\n' "${ANTHROPIC_API_KEY:-}" | curl -s --max-time 180 -K - https://api.anthropic.com/v1/messages \
    -H "anthropic-version: 2023-06-01" -H "content-type: application/json" \
    -d @"$JSON_TMP" 2>/dev/null) || RESP=""
AI_CONTENT=$(printf '%s' "$RESP" | python3 -c "
import sys, json
try:
    d = json.load(sys.stdin)
    if d.get('stop_reason') != 'refusal':
        print(''.join(b.get('text', '') for b in d.get('content', []) if b.get('type') == 'text'))
except Exception:
    pass
" 2>/dev/null) || AI_CONTENT=""

if [[ ${#AI_CONTENT} -lt 200 ]]; then
log "Claude failed (${RESP:0:200}) — fallback to Ollama (${OLLAMA_MODEL})"
AI_MODEL="$OLLAMA_MODEL"
python3 - "$PROMPT_TMP" "$JSON_TMP" "${OLLAMA_MODEL}" << 'JSONEOF'
import json, sys
prompt = open(sys.argv[1]).read()
with open(sys.argv[2], 'w') as f:
    json.dump({
        'model': sys.argv[3],
        'prompt': prompt,
        'stream': False,
        'options': {'temperature': 0.7, 'num_predict': 1500}
    }, f)
JSONEOF

AI_CONTENT=$(curl -s --max-time 180 \
    -H "Content-Type: application/json" \
    -d @"$JSON_TMP" \
    "${OLLAMA_URL}/api/generate" 2>/dev/null \
    | python3 -c "
import sys, json
try:
    data = json.load(sys.stdin)
    print(data.get('response', ''))
except:
    print('')
" 2>/dev/null) || AI_CONTENT=""
fi
rm -f "$PROMPT_TMP" "$JSON_TMP"

if [[ -z "$AI_CONTENT" || ${#AI_CONTENT} -lt 200 ]]; then
    log "ERROR: AI generation failed or too short (${#AI_CONTENT} chars)"
    exit 1
fi


log "Generated ${#AI_CONTENT} chars of raw AI content"

# === SANITIZE AI OUTPUT ===
# Save raw content to temp file for Python to read (heredoc uses stdin for script)
RAW_TMP=$(mktemp)
printf "%s" "$AI_CONTENT" > "$RAW_TMP"

AI_CONTENT=$(python3 - "$RAW_TMP" << 'SANITIZE_EOF'
import re, sys

content = open(sys.argv[1]).read()

# 1. Strip <think>...</think> blocks (qwen3 thinking mode)
content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL)

# 2. Strip "Rules Summary" / "Rules" section and everything after it that looks like prompt leak
content = re.sub(
    r"(?m)^#{2,4}\s*Rules(\s+Summary)?\s*:?\s*$"
    r"([\s\S]*?)(?=^##\s|\Z)",
    "", content, flags=re.MULTILINE
)

# 3. Remove specific known leaked instruction lines
leak_patterns = [
    r"^\s*[-*]\s*Only use provided numbers\.?\s*$",
    r"^\s*[-*]\s*No marketing language\.?\s*$",
    r"^\s*[-*]\s*Keep factual and analytical\.?\s*$",
    r"^\s*[-*]\s*End with.*?honeypot infra.*?$",
    r"^\s*[-*]\s*Do NOT include.*?frontmatter.*?YAML.*?$",
    r"^\s*[-*]\s*Do not include.*?frontmatter.*?$",
    r"^\s*[-*]\s*Write in English only\.?\s*$",
    r"^\s*[-*]\s*No.*?invented.*?data\.?\s*$",
]
for pat in leak_patterns:
    content = re.sub(pat, "", content, flags=re.MULTILINE | re.IGNORECASE)

# 4. Strip any YAML frontmatter the model might generate
content = re.sub(r"^---\s*\n[\s\S]*?\n---\s*\n", "", content, count=1)

# 5. Strip trailing boilerplate that repeats the prompt note about infra
infra_notes = list(re.finditer(
    r"(?m)^.*?Raspberry Pi 5.*?honeypot.*?lab.*?$", content
))
if len(infra_notes) > 1:
    for match in infra_notes[1:]:
        content = content[:match.start()] + content[match.end():]

# 6. Neutralise raw HTML outside code (fenced blocks and inline spans render
#    literally anyway). The model can be steered by attacker data (UA, paths,
#    passwords) into emitting <script> or <img onerror>, so never let it through.
# (\x60 = backtick, written escaped so bash does not see it inside $(...))
parts = re.split(r"(\x60{3}[\s\S]*?(?:\x60{3}|\Z)|\x60[^\x60\n]+\x60)", content)
content = "".join(
    part if i % 2 else part.replace("<", "&lt;").replace(">", "&gt;")
    for i, part in enumerate(parts)
)

# 7. Clean up excessive blank lines
content = re.sub(r"\n{4,}", "\n\n\n", content)
content = content.strip()

print(content)
SANITIZE_EOF
)

rm -f "$RAW_TMP"



CLEAN_LEN=${#AI_CONTENT}
log "Sanitized to ${CLEAN_LEN} chars"

if [[ $CLEAN_LEN -lt 150 ]]; then
    log "ERROR: After sanitization content too short (${CLEAN_LEN} chars) — model may have mostly generated junk"
    exit 1
fi

# === Generate SEO title ===
HUMAN_DATE=$(date -d "$TODAY" '+%B %-d, %Y' 2>/dev/null || date -j -f '%Y-%m-%d' "$TODAY" '+%B %-d, %Y' 2>/dev/null || echo "$TODAY")
TITLE="Honeypot Threat Analysis — ${HUMAN_DATE}"

# Derive description from severity
case "$SEVERITY" in
    quiet)    DESC="Quiet day on the honeypot network with minimal attack activity." ;;
    low)      DESC="Low-level scanning and brute force activity detected across all honeypot services." ;;
    medium)   DESC="Moderate attack activity with sustained brute force campaigns targeting SSH and web services." ;;
    high)     DESC="High-intensity attack day with aggressive scanning from ${TOTAL_IPS} unique IPs." ;;
    critical) DESC="Critical threat level — massive coordinated attack activity across all honeypot services." ;;
    *)        DESC="Daily threat analysis from Raspberry Pi 5 honeypot network." ;;
esac

# === Generate tags from data ===
TAGS="\"ssh-brute-force\", \"honeypot\""
[[ ${GALAH_REQ:-0} -gt 0 ]] && TAGS="${TAGS}, \"web-scanning\""
[[ ${OC_EVENTS:-0} -gt 50 ]] && TAGS="${TAGS}, \"multi-protocol\""
[[ "$SEVERITY" == "high" || "$SEVERITY" == "critical" ]] && TAGS="${TAGS}, \"high-severity\""
[[ ${MALWARE_COUNT:-0} -gt 0 ]] && TAGS="${TAGS}, \"malware-capture\""
[[ ${MCP_REQ:-0} -gt 0 ]] && TAGS="${TAGS}, \"mcp-agent-trap\""
[[ ${PORTSCAN_EVENTS_COUNT:-0} -gt 0 ]] && TAGS="${TAGS}, \"portscan-detection\""
TAGS="${TAGS}, \"threat-intelligence\""
# === Write blog post ===
[[ "$AI_MODEL" == claude-* ]] && AI_WHERE="via the Anthropic API for the Raspberry Pi 5 honeypot lab" \
    || AI_WHERE="running locally on the Raspberry Pi 5 honeypot lab"
cat > "$BLOG_FILE" << MDEOF
---
title: "${TITLE}"
date: ${TODAY}
description: "${DESC}"
severity: ${SEVERITY}
tags: [${TAGS}]
total_ips: ${TOTAL_IPS}
total_events: ${TOTAL_EVENTS}
ai_model: "${AI_MODEL}"
malware_captured: ${MALWARE_COUNT:-0}
report_date: "${TODAY}"
---

${AI_CONTENT}

---

*This analysis was generated by ${AI_MODEL} ${AI_WHERE}. All data comes from real attacks captured in the last 24 hours by HoneyAI. View the [raw data report](/reports/${TODAY}) for complete metrics.*
MDEOF

log "Blog post written: ${BLOG_FILE}"

if [[ "$DRY" == 1 ]]; then
    log "DRY=1: skipping summary cleanup and Vercel deploy"
    exit 0
fi

# Clean up daily summary files (they'll be regenerated tomorrow)
rm -f "$MALWARE_FILE" 2>/dev/null
rm -f "$E_FILE" 2>/dev/null

# === Deploy to Vercel ===
cd "$BLOG_DIR"
log "Deploying blog to Vercel..."
export VERCEL_TELEMETRY_DISABLED=1
tg() {
    curl -s -X POST "https://api.telegram.org/bot${TELEGRAM_TOKEN:-}/sendMessage" \
        --data-urlencode "chat_id=${TELEGRAM_CHAT_ID:-}" --data-urlencode "text=$1" \
        -d parse_mode="HTML" >/dev/null 2>&1 || true
}
# If the build fails, today's post goes to quarantine (outside the blog) and the deploy is
# retried without it: a bad post must not freeze the blog. If it still fails, the post was
# not the cause and goes back. Before that, one retry with the post in place (a passing vercel
# failure must not condemn a good post).
DEPLOY_RETRY_WAIT="${DEPLOY_RETRY_WAIT:-60}"
QUARANTINE_DIR="${QUARANTINE_DIR:-${SCRIPTS_DIR}/blog-quarantine}"
if ! vercel --prod --yes >> "$LOG" 2>&1 && { log "Vercel deploy failed: retrying with the post in ${DEPLOY_RETRY_WAIT}s..."; sleep "$DEPLOY_RETRY_WAIT"; ! vercel --prod --yes >> "$LOG" 2>&1; }; then
    mkdir -p "$QUARANTINE_DIR"
    mv "$BLOG_FILE" "${QUARANTINE_DIR}/blog-${TODAY}.md"
    log "Vercel deploy failed: post quarantined in ${QUARANTINE_DIR}/blog-${TODAY}.md, retrying without it"
    if vercel --prod --yes >> "$LOG" 2>&1; then
        tg "⚠️ <b>Honeypot Blog</b>: build failed with the AI post ${TODAY}. Post quarantined in ${QUARANTINE_DIR}, blog deployed without it."
        log "Deployed without today's post"
        exit 1
    fi
    mv "${QUARANTINE_DIR}/blog-${TODAY}.md" "$BLOG_FILE"
    tg "❌ <b>Honeypot Blog</b>: deploy failed also without the AI post ${TODAY}. Check ${LOG}."
    log "ERROR: deploy failed also without today's post; post restored"
    exit 1
fi

log "=== AI BLOG GENERATION DONE ==="
