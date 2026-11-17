#!/usr/bin/env bash
# 🍯 Honeypot Daily Report — HoneyAI Edition
set -Eeo pipefail

# Paths are overridable from the environment; defaults are a generic install, see blog/README.md.
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/honeyai/scripts}"
HONEYAI_DIR="${HONEYAI_DIR:-/opt/honeyai}"
ENV_FILE="${ENV_FILE:-${SCRIPTS_DIR}/.env}"
export EVENTS_FILE="${EVENTS_FILE:-${HONEYAI_DIR}/logs/events.json}"
source "$ENV_FILE"

# Own public IP (OWN_DDNS_HOST in .env, or OWN_IP directly): left out like 192.168./127.
# No name or no answer = no filter.
OWN_IP="${OWN_IP:-}"
if [[ -z "$OWN_IP" && -n "${OWN_DDNS_HOST:-}" ]]; then
    OWN_IP=$(getent ahostsv4 "$OWN_DDNS_HOST" 2>/dev/null | awk 'NR==1{print $1}') || OWN_IP=""
fi
[[ "$OWN_IP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || OWN_IP=""
export OWN_IP

STATS=$(python3 << "PYEOF"
import json, os, shlex, html
from datetime import datetime, timedelta, timezone
from collections import Counter

cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
OWN = os.environ.get("OWN_IP") or None
# rank_ips: the top list leaves out snmp/portscan, whose source IP can be forged, and
# cross_protocol (a browser sent to the wrong port) and event_flood (the core's flood summary)
NO_RANK = ("cross_protocol", "event_flood")
protocols, ips, rank_ips, attack_types = Counter(), Counter(), Counter(), Counter()
total = 0

with open(os.environ["EVENTS_FILE"], "r") as f:
    for line in f:
        try:
            e = json.loads(line.strip())
            ts = e.get("timestamp","")[:19]
            t = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            if t < cutoff: continue
            ip = e.get("ip","")
            if ip.startswith("192.168.") or ip.startswith("127.") or ip == OWN: continue
            total += 1
            protocols[e.get("protocol","?")] += 1
            ips[ip] += 1
            if e.get("protocol") not in ("snmp", "portscan") and e.get("attack_type") not in NO_RANK: rank_ips[ip] += 1
            if e.get("attack_type"): attack_types[e["attack_type"]] += 1
        except: continue

s = "; "
# Shell-quote for eval, HTML-escape for Telegram parse_mode=HTML. No attacker-written text
# (passwords, commands, paths) goes to Telegram: only counts, protocols, IPs and attack types.
q = lambda v: shlex.quote(html.escape(v))
print("TOTAL=" + str(total))
print("UNIQUE_IPS=" + str(len(ips)))
print("PROTOCOLS=" + q(s.join(p+":"+str(c) for p,c in protocols.most_common(8))))
print("TOP_IPS=" + q(s.join(ip+" ("+str(c)+")" for ip,c in rank_ips.most_common(5))))
print("ATTACK_TYPES=" + q(s.join(a+":"+str(c) for a,c in attack_types.most_common())))
PYEOF
)

eval "$STATS"
n=$'\n'

# NOTG=1: print messages instead of sending them to Telegram (testing)
tg() {
    if [[ "${NOTG:-0}" == 1 ]]; then printf '%s\n---\n' "$1"; return; fi
    curl -s -X POST "https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage" \
        --data-urlencode "chat_id=${TELEGRAM_CHAT_ID}" --data-urlencode "text=$1" -d parse_mode="HTML" >/dev/null 2>&1
}

# AI summary: what changed vs the previous 24 h (Claude Haiku; no summary if it fails).
# Only counts, protocols, attack types and IPs go to the model: no attacker-written text.
AI_SUMMARY=""
if [[ -n "${ANTHROPIC_API_KEY:-}" && ${TOTAL:-0} -gt 0 ]]; then
    AI_SUMMARY=$(ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" python3 2>/dev/null << "PYEOF" || true
import json, os, html, urllib.request
from datetime import datetime, timezone
from collections import Counter

now = datetime.now(timezone.utc)
OWN = os.environ.get("OWN_IP") or None
protos, ips, types, rank = [Counter(), Counter()], [Counter(), Counter()], [Counter(), Counter()], [Counter(), Counter()]
with open(os.environ["EVENTS_FILE"]) as f:
    for line in f:
        try:
            e = json.loads(line)
            t = datetime.strptime(e.get("timestamp", "")[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
            d = int((now - t).total_seconds() // 86400)
            ip = e.get("ip", "")
            if not 0 <= d <= 1 or ip.startswith(("192.168.", "127.")) or ip == OWN: continue
            protos[d][e.get("protocol", "?")] += 1
            ips[d][ip] += 1
            if e.get("protocol") not in ("snmp", "portscan") and e.get("attack_type") not in ("cross_protocol", "event_flood"): rank[d][ip] += 1
            if e.get("attack_type"): types[d][e["attack_type"]] += 1
        except Exception:
            continue

block = lambda d: {"eventos": sum(protos[d].values()), "ips_unicas": len(ips[d]), "protocolos": dict(protos[d].most_common(8)),
                   "tipos_ataque": dict(types[d].most_common(8)), "top_ips": dict(rank[d].most_common(5))}
both = set(ips[0]) & set(ips[1])
data = {"hoy": block(0), "ayer": block(1), "ips_que_repiten": len(both), "ips_nuevas_hoy": len(set(ips[0]) - both),
        "top_ips_que_repiten": [ip for ip, _ in rank[0].most_common() if ip in both][:5]}
prompt = ("Datos de un honeypot: 'hoy' = últimas 24 h, 'ayer' = las 24 h anteriores. Escribe 3 líneas cortas en español, "
          "sin markdown ni títulos: qué cambia hoy respecto a ayer (volumen, protocolos o tipos de ataque que suben o bajan, "
          "IPs que repiten). Usa solo estos datos, sin inventar ni dar consejos.\n" + json.dumps(data, ensure_ascii=False))
req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=json.dumps({
    "model": "claude-haiku-5-5", "max_tokens": 1000, "output_config": {"effort": "low"},
    "messages": [{"role": "user", "content": prompt}]}).encode(), headers={
    "x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01", "content-type": "application/json"})
r = json.load(urllib.request.urlopen(req, timeout=60))
if r.get("stop_reason") != "refusal":
    print(html.escape("".join(b.get("text", "") for b in r.get("content", []) if b.get("type") == "text").strip()))
PYEOF
)
fi

CANARY_SECTION=""
CANARY_LOG="${SCRIPTS_DIR}/canarytoken-triggers.log"
if [[ -f "$CANARY_LOG" ]]; then
    TODAY_CANARY=$(grep "$(date "+%Y-%m-%d")" "$CANARY_LOG" 2>/dev/null | wc -l || echo 0)
    [[ $TODAY_CANARY -gt 0 ]] && CANARY_SECTION="🪤 Canarytokens: $TODAY_CANARY"
fi

if [[ ${TOTAL:-0} -gt 0 ]]; then
    MSG="🍯 <b>HONEYAI — Reporte Diario</b>
━━━━━━━━━━━━━━━━━━
📊 Total: ${TOTAL} | IPs: ${UNIQUE_IPS}
📡 ${PROTOCOLS}
💀 ${ATTACK_TYPES}

🌍 <b>Top IPs:</b> ${TOP_IPS}"
    [[ -n "$CANARY_SECTION" ]] && MSG+=$n"$CANARY_SECTION"
    [[ -n "$AI_SUMMARY" ]] && MSG+=$n$n"🤖 <b>Cambios vs ayer:</b>"$n"$AI_SUMMARY"
    tg "$MSG"
else
    tg "🍯 HoneyAI: 0 ataques externos en 24h."
fi

if [[ -n "${CROWDSEC_CTI_KEY:-}" && ${TOTAL:-0} -gt 0 ]]; then
    TOP3=$(python3 -c "
import json, os
from datetime import datetime, timedelta, timezone
from collections import Counter
cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
ips = Counter()
with open(os.environ[\"EVENTS_FILE\"]) as f:
    for line in f:
        try:
            e = json.loads(line.strip())
            ts = datetime.strptime(e.get(\"timestamp\",\"\")[:19], \"%Y-%m-%dT%H:%M:%S\").replace(tzinfo=timezone.utc)
            if ts < cutoff: continue
            ip = e.get(\"ip\",\"\")
            if e.get(\"protocol\") in (\"snmp\", \"portscan\") or e.get(\"attack_type\") in (\"cross_protocol\", \"event_flood\"): continue
            if not ip.startswith(\"192.168.\") and not ip.startswith(\"127.\") and ip != (os.environ.get(\"OWN_IP\") or None): ips[ip] += 1
        except: continue
for ip, _ in ips.most_common(3): print(ip)
" 2>/dev/null)
    if [[ -n "$TOP3" ]]; then
        CTI=$(python3 "${SCRIPTS_DIR}/parse-cti.py" "$TOP3" 2>/dev/null || true)
        [[ -n "$CTI" ]] && tg "🧠 <b>CTI Top atacantes</b>
$CTI"
    fi
fi
exit 0
