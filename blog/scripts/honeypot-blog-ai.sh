#!/usr/bin/env bash
# =============================================================================
# honeypot-blog-ai.sh — Generates AI threat analysis blog post
# Runs AFTER honeypot-publish.sh (which generates the data report .md)
# Writes the post with the Claude API (key in .env); falls back to an Ollama model
# =============================================================================
set -euo pipefail
shopt -u patsub_replacement 2>/dev/null || true  # bash 5.2+: keep "&" literal in ${x//a/b}
export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Paths are overridable from the environment; defaults are a generic install, see blog/README.md.
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/honeyai/scripts}"
ENV_FILE="${ENV_FILE:-${SCRIPTS_DIR}/.env}"
source "$ENV_FILE"

# === CONFIG ===
BLOG_DIR="${BLOG_DIR:-/mnt/ssd/www/honeypot-blog}"
# The day of the post is that of the last published report (a UTC day), not "today"
REPORT_DATE="${1:-${REPORT_DATE:-${TODAY:-}}}"
if [[ -z "$REPORT_DATE" ]]; then
    for f in "${BLOG_DIR}/src/content/reports/"[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].md; do
        [[ -f "$f" ]] && REPORT_DATE=$(basename "$f" .md)
    done
fi
REPORT_FILE="${BLOG_DIR}/src/content/reports/${REPORT_DATE}.md"
BLOG_FILE="${BLOG_FILE:-${BLOG_DIR}/src/content/blog/${REPORT_DATE}.md}"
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
UNIQUE_IPS=$(get_val unique_ips)
PASSWORDS_UNIDENTIFIED=$(get_val passwords_unidentified)
# Reports written before this field existed: do not let the post say "all identified"
grep -q "^passwords_unidentified:" <<< "$FRONTMATTER" || PASSWORDS_UNIDENTIFIED="unknown (do not mention)"
PROMPT_INJECTION_BLOCKED=$(get_val prompt_injection_blocked)
IDENTITY_LEAK_BLOCKED=$(get_val identity_leak_blocked)

# Canary token details from IMAP reader
CANARY_DETAILS="No canary tokens triggered"
CANARY_JSON="${CANARY_JSON:-${SCRIPTS_DIR}/.canarytoken-triggers.json}"
if [[ -f "$CANARY_JSON" ]] && [[ "${CANARY_TRIGGERS:-0}" -gt 0 ]]; then
    export CANARY_JSON REPORT_DATE
    CANARY_DETAILS=$(python3 <<'CANARY_PY'
import json, os, re
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
def utc_day(ts):
    try:
        return parsedate_to_datetime(ts).astimezone(timezone.utc).strftime("%Y-%m-%d")
    except Exception:
        m = re.search(r"\d{1,2}\s+[A-Za-z]+\s+\d{4}", str(ts))
        return datetime.strptime(m.group(0), "%d %b %Y").strftime("%Y-%m-%d") if m else ""
# Attacker-controlled text going into the prompt: plain characters only, capped
clean = lambda v, n: re.sub(r"[^\w .,;:/()+=-]", "", str(v))[:n]
cj = os.environ.get("CANARY_JSON", "")
if cj and os.path.isfile(cj):
    d = [t for t in json.load(open(cj)) if utc_day(t.get("timestamp", "")) == os.environ["REPORT_DATE"]]
    # One line per source IP, so the same visitor repeating is not told as several events
    ips = Counter(clean(t.get("source_ip", "?"), 45) for t in d)
    print(f"  From {len(ips)} distinct IPs. Most active:")
    for ip, n in ips.most_common(5):
        t = next(t for t in reversed(d) if clean(t.get("source_ip", "?"), 45) == ip)
        print(f"  {clean(t.get('token_type', '?'), 30)} token from {ip} ({n}x) - user-agent: {clean(t.get('user_agent', '?'), 100)}")
CANARY_PY
    )
fi

# For arrays, extract differently
TOP_IPS=$(echo "$FRONTMATTER" | grep '^top_ips:' | cut -d: -f2-)
TOP_PASS=$(echo "$FRONTMATTER" | grep '^top_passwords:' | cut -d: -f2-)
GALAH_PATHS=$(echo "$FRONTMATTER" | grep '^galah_top_paths:' | cut -d: -f2-)

TOTAL_IPS=${UNIQUE_IPS:-0}
# Reports written before unique_ips existed
[[ "$TOTAL_IPS" -gt 0 ]] || TOTAL_IPS=$((${COWRIE_IPS:-0} + ${OC_IPS:-0} + ${GALAH_IPS:-0}))
TOTAL_EVENTS=$((${COWRIE_CONN:-0} + ${OC_EVENTS:-0} + ${GALAH_REQ:-0}))

# Daily summaries of other jobs: not tied to the report day, so they stay out of the post.
# Still cleaned up below.
MALWARE_FILE="${SCRIPTS_DIR}/.malware-daily-summary"
E_FILE="${SCRIPTS_DIR}/.endlessh-daily-summary"

# === Truncate long data fields to prevent prompt bloat ===
# (SSH keys in top_commands can be 500+ chars alone)
truncate_field() { local val="$1"; local max="${2:-200}"; [[ ${#val} -gt $max ]] && { echo "${val:0:$max}..." | iconv -c -f UTF-8 -t UTF-8; } || echo "$val"; }
TOP_IPS=$(truncate_field "$TOP_IPS" 200)
TOP_PASS=$(truncate_field "$TOP_PASS" 200)
GALAH_PATHS=$(truncate_field "$GALAH_PATHS" 200)
CANARY_DETAILS=$(truncate_field "$CANARY_DETAILS" 1200)  # five full lines
BACKFIRE_TARGETS=$(truncate_field "$BACKFIRE_TARGETS" 200)
MCP_TOOLS=$(truncate_field "${MCP_TOOLS:-}" 200)
# Remove Suricata sigs/cats arrays (too verbose for prompt, just use alert counts)
SURI_SIGS=""
SURI_CATS=""


PROMPT=$(cat << 'PROMPTEOF'
Cybersecurity analyst writing daily threat blog for honey-ai.dev (Raspberry Pi 5 honeypot, Spain). Write 400-600 word analysis for DATE_PLACEHOLDER. English, factual, ## headers. No YAML frontmatter.

Data (one UTC day): SSH COWRIE_CONN_PH SSH events (events, not connections)/COWRIE_LOGINS_PH auth attempts/COWRIE_CMDS_PH cmds/COWRIE_IPS_PH IPs. Multi-protocol(FTP/Telnet/SMTP/MySQL/Redis/Git/VNC/RDP): OC_EVENTS_PH events/OC_IPS_PH IPs. HTTP: GALAH_REQ_PH req/GALAH_IPS_PH IPs. Suricata IDS: SURI_ALERTS_PH alerts/SURI_IPS_PH IPs. Severity: SEVERITY_PH. Unique IPs across all protocols: TOTAL_IPS_PH. AbuseIPDB: ABUSE_PH reports sent.
Top IPs: TOP_IPS_PH
Top identified passwords (cleartext, matched against a dictionary): TOP_PASS_PH
Password attempts not identified (not included above): UNIDENTIFIED_PH
HTTP paths: GALAH_PATHS_PH
Canarytokens: CANARY_PH triggers. CANARY_DETAILS_PH
Reverse port scans: BACKFIRE_SCANS_PH results with open ports, on BACKFIRE_IPS_PH hosts. Targets: BACKFIRE_TARGETS_PH
MCP trap: MCP_REQ_PH req/MCP_IPS_PH IPs. Tools: MCP_TOOLS_PH
MSSQL: MSSQL_EVENTS_PH/MSSQL_IPS_PH. SNMP: SNMP_EVENTS_PH/SNMP_IPS_PH. Portscans: PORTSCAN_EVENTS_PH/PORTSCAN_IPS_PH.
AI defense: PROMPT_INJECTION_PH injection blocked, IDENTITY_LEAK_PH leak blocked.

Sections (skip if data=0): Threat Overview, SSH Brute Force, Post-Exploitation, Web Scanning, IDS & Scan Intel, Canarytokens, MCP Trap, Portscans, AI Defense, Community Defense.
Facts: the honeypot accepts ANY password, so an accepted login is not a compromise and not a guessed password. Severity is only the event volume compared with the median of the last 30 reports.
Rules: use only provided numbers, no invented data. Do not assert causes, motives, campaigns, coordination, botnets, malware families or attribution that are not in the data. Never call SSH events "connections". End with Pi5/Spain/open-source note.
PROMPTEOF
)

# Replace placeholders in a single pass: attacker text that contains "XXX_PH" is not expanded again
PROMPT=$(python3 - "$PROMPT" \
    "DATE_PLACEHOLDER=$REPORT_DATE" \
    "COWRIE_CONN_PH=$COWRIE_CONN" \
    "COWRIE_LOGINS_PH=$COWRIE_LOGINS" \
    "COWRIE_CMDS_PH=$COWRIE_CMDS" \
    "COWRIE_IPS_PH=$COWRIE_IPS" \
    "OC_EVENTS_PH=$OC_EVENTS" \
    "OC_IPS_PH=$OC_IPS" \
    "GALAH_REQ_PH=$GALAH_REQ" \
    "GALAH_IPS_PH=$GALAH_IPS" \
    "SURI_ALERTS_PH=$SURI_ALERTS" \
    "SURI_IPS_PH=$SURI_IPS" \
    "SURI_SIGS_PH=$SURI_SIGS" \
    "SURI_CATS_PH=$SURI_CATS" \
    "SEVERITY_PH=$SEVERITY" \
    "TOTAL_IPS_PH=$TOTAL_IPS" \
    "ABUSE_PH=$ABUSE_REPORTED" \
    "TOP_IPS_PH=$TOP_IPS" \
    "TOP_PASS_PH=$TOP_PASS" \
    "GALAH_PATHS_PH=$GALAH_PATHS" \
    "CANARY_PH=$CANARY_TRIGGERS" \
    "CANARY_DETAILS_PH=$CANARY_DETAILS" \
    "BACKFIRE_SCANS_PH=$BACKFIRE_SCANS" \
    "BACKFIRE_IPS_PH=$BACKFIRE_IPS" \
    "BACKFIRE_TARGETS_PH=$BACKFIRE_TARGETS" \
    "MCP_REQ_PH=$MCP_REQ" \
    "MCP_IPS_PH=$MCP_IPS_COUNT" \
    "MCP_TOOLS_PH=$MCP_TOOLS" \
    "MSSQL_EVENTS_PH=$MSSQL_EVENTS_COUNT" \
    "MSSQL_IPS_PH=$MSSQL_IPS_COUNT" \
    "SNMP_EVENTS_PH=$SNMP_EVENTS_COUNT" \
    "SNMP_IPS_PH=$SNMP_IPS_COUNT" \
    "PORTSCAN_EVENTS_PH=$PORTSCAN_EVENTS_COUNT" \
    "UNIDENTIFIED_PH=$PASSWORDS_UNIDENTIFIED" \
    "PORTSCAN_IPS_PH=$PORTSCAN_IPS_COUNT" \
    "PROMPT_INJECTION_PH=$PROMPT_INJECTION_BLOCKED" \
    "IDENTITY_LEAK_PH=$IDENTITY_LEAK_BLOCKED" << 'PHEOF'
import re, sys
values = dict(a.split("=", 1) for a in sys.argv[2:])
print(re.sub(r"DATE_PLACEHOLDER|[A-Z_]+_PH", lambda m: values.get(m.group(0), m.group(0)), sys.argv[1]), end="")
PHEOF
)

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
HUMAN_DATE=$(date -d "$REPORT_DATE" '+%B %-d, %Y' 2>/dev/null || date -j -f '%Y-%m-%d' "$REPORT_DATE" '+%B %-d, %Y' 2>/dev/null || echo "$REPORT_DATE")
TITLE="Honeypot Threat Analysis — ${HUMAN_DATE}"

DESC="Honeypot activity on ${HUMAN_DATE} (UTC): ${TOTAL_IPS} unique IPs. Severity: ${SEVERITY}, compared with recent days."

# === Generate tags from data ===
TAGS="\"ssh-brute-force\", \"honeypot\""
[[ ${GALAH_REQ:-0} -gt 0 ]] && TAGS="${TAGS}, \"web-scanning\""
[[ ${OC_EVENTS:-0} -gt 50 ]] && TAGS="${TAGS}, \"multi-protocol\""
[[ "$SEVERITY" == "high" || "$SEVERITY" == "critical" ]] && TAGS="${TAGS}, \"high-severity\""
[[ ${MCP_REQ:-0} -gt 0 ]] && TAGS="${TAGS}, \"mcp-agent-trap\""
[[ ${PORTSCAN_EVENTS_COUNT:-0} -gt 0 ]] && TAGS="${TAGS}, \"portscan-detection\""
TAGS="${TAGS}, \"threat-intelligence\""
# === Write blog post ===
[[ "$AI_MODEL" == claude-* ]] && AI_WHERE="via the Anthropic API for the Raspberry Pi 5 honeypot lab" \
    || AI_WHERE="running locally on the Raspberry Pi 5 honeypot lab"
cat > "$BLOG_FILE" << MDEOF
---
title: "${TITLE}"
date: ${REPORT_DATE}
description: "${DESC}"
severity: ${SEVERITY}
tags: [${TAGS}]
total_ips: ${TOTAL_IPS}
total_events: ${TOTAL_EVENTS}
ai_model: "${AI_MODEL}"
report_date: "${REPORT_DATE}"
---

${AI_CONTENT}

---

*This analysis was generated by ${AI_MODEL} ${AI_WHERE}. All data comes from traffic captured by HoneyAI on ${REPORT_DATE} (UTC). View the [raw data report](/reports/${REPORT_DATE}) for complete metrics.*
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
    mv "$BLOG_FILE" "${QUARANTINE_DIR}/blog-${REPORT_DATE}.md"
    log "Vercel deploy failed: post quarantined in ${QUARANTINE_DIR}/blog-${REPORT_DATE}.md, retrying without it"
    if vercel --prod --yes >> "$LOG" 2>&1; then
        tg "⚠️ <b>Honeypot Blog</b>: build failed with the AI post ${REPORT_DATE}. Post quarantined in ${QUARANTINE_DIR}, blog deployed without it."
        log "Deployed without today's post"
        exit 1
    fi
    mv "${QUARANTINE_DIR}/blog-${REPORT_DATE}.md" "$BLOG_FILE"
    tg "❌ <b>Honeypot Blog</b>: deploy failed also without the AI post ${REPORT_DATE}. Check ${LOG}."
    log "ERROR: deploy failed also without today's post; post restored"
    exit 1
fi

log "=== AI BLOG GENERATION DONE ==="
