#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════
# 🎓 Honeypot Auto-Graduate — "Juega, aprende, y a la calle"
# ═══════════════════════════════════════════════════════════════
# Cuando una IP supera el umbral de eventos en los honeypots,
# se "gradúa": ban total en CrowdSec + bloqueo en un ipset con
# caducidad (24 días, el máximo de ipset) ANTES del bypass de honeypots.
#
# Cron: 0 * * * * /opt/honeyai/scripts/honeypot-graduate.sh
# ═══════════════════════════════════════════════════════════════
set -Eeo pipefail

# Paths are overridable from the environment; defaults are a generic install, see blog/README.md.
SCRIPTS_DIR="${SCRIPTS_DIR:-/opt/honeyai/scripts}"
HONEYAI_DIR="${HONEYAI_DIR:-/opt/honeyai}"
ENV_FILE="${ENV_FILE:-${SCRIPTS_DIR}/.env}"
source "$ENV_FILE"

# === CONFIGURACIÓN ===
THRESHOLD=200                    # Eventos para "graduar" una IP
BAN_DURATION="2160h"             # 90 días de ban (3 meses)
BAN_SECONDS=2147483              # caducidad de cada IP en el ipset: el máximo que admite ipset (24,8 días)

# IPs que NUNCA se deben banear (DNS, CDN, infra conocida)
WHITELIST="1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4 9.9.9.9 149.112.112.112 208.67.222.222 208.67.220.220"
# IPs/redes propias (una por línea, # comenta): fichero fuera del repo, nunca se gradúan
WHITELIST_FILE="${WHITELIST_FILE:-${SCRIPTS_DIR}/graduate-whitelist.txt}"
GRADUATED_FILE="${GRADUATED_FILE:-${SCRIPTS_DIR}/honeypot-graduated.txt}"
IPTABLES_CHAIN="HONEYPOT_GRADUATED"
IPSET_NAME="honeypot-graduated"
# Copia del set (ipset save) para recuperarlo tras un reinicio
IPSET_SAVE="${IPSET_SAVE:-${SCRIPTS_DIR}/honeypot-graduated.ipset}"
OPENCANARY_LOG="/var/lib/docker/volumes/opencanary_opencanary-logs/_data/opencanary.log"
LOG_FILE="${LOG_FILE:-/opt/honeyai/honeypot-graduate.log}"
TMP_COUNTS=$(mktemp)
TMP_WARN=$(mktemp)

touch "$GRADUATED_FILE"

log() {
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$1" | tee -a "$LOG_FILE"
}

send_telegram() {
  local msg="$1"
  curl -s -X POST "https://api.telegram.org/bot${TELEGRAM_TOKEN}/sendMessage" \
    --data-urlencode "chat_id=${TELEGRAM_CHAT_ID}" --data-urlencode "text=$msg" -d parse_mode="HTML" >/dev/null 2>&1 || true
}

# === 1. ipset con caducidad + chain iptables ===
# Tras un reinicio el set se recupera de la copia guardada (cada IP conserva lo que le quedaba).
if ! sudo ipset list -n "$IPSET_NAME" >/dev/null 2>&1; then
  if [ -s "$IPSET_SAVE" ]; then
    if grep -E "^(create|add) $IPSET_NAME " "$IPSET_SAVE" | sudo ipset restore -exist; then
      log "Restored ipset $IPSET_NAME from $IPSET_SAVE"
    else
      log "WARN: could not restore ipset $IPSET_NAME from $IPSET_SAVE"
    fi
  fi
  # No saved copy (first run) or an unusable one: start with an empty set
  if ! sudo ipset list -n "$IPSET_NAME" >/dev/null 2>&1; then
    sudo ipset create "$IPSET_NAME" hash:ip timeout "$BAN_SECONDS" -exist
    log "Created ipset $IPSET_NAME"
  fi
fi

if ! sudo iptables -L "$IPTABLES_CHAIN" -n >/dev/null 2>&1; then
  sudo iptables -N "$IPTABLES_CHAIN"
  log "Created iptables chain $IPTABLES_CHAIN"
fi

# Una sola regla para todas las graduadas. --ctdir ORIGINAL: se cortan los paquetes que manda el
# graduado, también en conexiones ya abiertas; las respuestas a lo que abre la Pi (REPLY) pasan.
# Misma regla en honeypot-graduate-migrate.sh.
GRAD_RULE=(-m set --match-set "$IPSET_NAME" src -m conntrack --ctdir ORIGINAL -j DROP)
# Una versión anterior ponía aquí un ACCEPT de ESTABLISHED,RELATED: dejaba vivas las conexiones abiertas
if sudo iptables -C "$IPTABLES_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null; then
  sudo iptables -D "$IPTABLES_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
fi
if ! sudo iptables -C "$IPTABLES_CHAIN" "${GRAD_RULE[@]}" 2>/dev/null; then
  sudo iptables -A "$IPTABLES_CHAIN" "${GRAD_RULE[@]}"
fi

# Insertar chain ANTES del bypass de honeypots (posición 1)
if ! sudo iptables -C INPUT -j "$IPTABLES_CHAIN" 2>/dev/null; then
  sudo iptables -I INPUT 1 -j "$IPTABLES_CHAIN"
  log "Inserted $IPTABLES_CHAIN as INPUT rule #1 (before honeypot bypass)"
fi

# Container traffic is DNATed and crosses FORWARD, never INPUT, so the same chain
# must also hang off DOCKER-USER or the honeypots keep answering banned IPs.
if sudo iptables -L DOCKER-USER -n >/dev/null 2>&1; then
  if ! sudo iptables -C DOCKER-USER -j "$IPTABLES_CHAIN" 2>/dev/null; then
    sudo iptables -I DOCKER-USER 1 -j "$IPTABLES_CHAIN"
    log "Inserted $IPTABLES_CHAIN as DOCKER-USER rule #1 (container traffic)"
  fi
fi

# === 2. Recoger IPs con conteo de eventos (últimas 24h) ===
# Usar fichero temporal para evitar problemas con subshells
: > "$TMP_COUNTS"

# HoneyAI events
HONEYAI_EVENTS_FILE="${HONEYAI_EVENTS_FILE:-${HONEYAI_DIR}/logs/events.json}"
if [ -f "$HONEYAI_EVENTS_FILE" ]; then
  python3 -c "
import glob, ipaddress, json, re, sys
from datetime import datetime, timedelta
from collections import Counter
cutoff = datetime.now() - timedelta(hours=24)
ips = Counter()
own = []
try:
    for n, l in enumerate(open(sys.argv[2]), 1):
        t = l.split('#')[0].strip()
        if not t: continue
        try: own.append(ipaddress.ip_network(t, strict=False))
        except ValueError: print('WARN: whitelist line %d is not an IP or network, ignored: %r' % (n, t[:60]), file=sys.stderr)
except OSError: pass
# Also the newest rotated file (events.json.<ms>): a flood that forces a rotation must not hide events
rotated = sorted(f for f in glob.glob(glob.escape(sys.argv[1]) + '.*') if f.rsplit('.', 1)[1].isdigit())
# An HTTP request line sent to Redis (not Redis' own GET): 'GET /path HTTP/1.1'
http_request = re.compile(r'(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE) \S+ HTTP/')
for path in rotated[-1:] + [sys.argv[1]]:
  try:
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            try:
                e = json.loads(line.strip())
                ts_str = e.get('timestamp','')
                if not ts_str: continue
                # Parse ISO timestamp securely
                ts_str_clean = ts_str.rstrip('Z').split('.')[0]
                ts = datetime.strptime(ts_str_clean, '%Y-%m-%dT%H:%M:%S')
                if ts < cutoff: continue
                # SNMP/portscan are UDP/probe-based and spoofable; proxied events carry a forwarded IP
                if e.get('protocol') in ('snmp', 'portscan') or e.get('via_proxy') is True: continue
                # Another protocol spoken to the wrong port (a browser sending HTTP to Redis) is not an attack;
                # event_flood is the core's summary when a connection or IP passes the event cap, not more events
                if e.get('attack_type') in ('cross_protocol', 'event_flood'): continue
                if e.get('protocol') == 'redis' and http_request.match(str(e.get('input', ''))): continue
                # Only real addresses: the value ends up in grep, ipset and Telegram HTML
                try: addr = ipaddress.ip_address(e.get('ip',''))
                except ValueError: continue
                # Never private ranges, loopback or 100.64.0.0/10 (CGNAT, Tailscale), nor our own IPs
                # ipset hash:ip is IPv4 only: a global IPv6 address is skipped, it must not abort the run
                if addr.version != 4 or not addr.is_global or any(addr in n for n in own): continue
                ips[str(addr)] += 1
            except: pass
  except: pass
for ip, c in ips.items():
    print(f'{ip} {c}')
" "$HONEYAI_EVENTS_FILE" "$WHITELIST_FILE" 2>"$TMP_WARN" >> "$TMP_COUNTS" || true
  grep '^WARN: ' "$TMP_WARN" | while read -r w; do log "$w"; done || true
fi

# Consolidar: sumar conteos por IP
CONSOLIDATED=$(mktemp)
awk '{ip[$1]+=$2} END {for(i in ip) print i, ip[i]}' "$TMP_COUNTS" | sort -k2 -rn > "$CONSOLIDATED"

# === 3. Graduar IPs que superan el umbral ===
NEW_GRADS=0
GRAD_MSG=""
TOTAL_ACTIVE=0

while read -r ip count; do
  [ -z "$ip" ] && continue
  TOTAL_ACTIVE=$((TOTAL_ACTIVE + 1))

  # ¿Ya en el set? Al caducar (24 días) puede volver a graduarse
  sudo ipset test "$IPSET_NAME" "$ip" >/dev/null 2>&1 && continue

  # ¿Whitelist?
  echo "$WHITELIST" | grep -qw "$ip" && continue

  if [ "$count" -ge "$THRESHOLD" ] 2>/dev/null; then
    log "🎓 GRADUATING $ip — $count events in 24h (threshold: $THRESHOLD)"

    # Ban en CrowdSec (90 días)
    sudo cscli decisions add -i "$ip" -d "$BAN_DURATION" \
      -R "honeypot:auto-graduated ($count events)" -t ban 2>/dev/null || true

    # Bloquear ANTES del bypass de honeypots, con caducidad
    sudo ipset add "$IPSET_NAME" "$ip" timeout "$BAN_SECONDS" -exist

    # Historial de graduadas
    printf '%s\n' "$ip" >> "$GRADUATED_FILE"
    NEW_GRADS=$((NEW_GRADS + 1))
    GRAD_MSG="${GRAD_MSG}  🎓 <code>${ip}</code> — ${count} eventos
"

    log "  ✅ Banned in CrowdSec ($BAN_DURATION) + blocked in ipset $IPSET_NAME"
  fi
done < "$CONSOLIDATED"

# === 4. Guardar el set para recuperarlo tras un reinicio ===
sudo ipset save "$IPSET_NAME" > "$IPSET_SAVE.tmp" && mv "$IPSET_SAVE.tmp" "$IPSET_SAVE"

# === 5. Stats y notificación ===
TOTAL_GRADUATED=$(grep -c '^add ' "$IPSET_SAVE" || true)

if [ "$NEW_GRADS" -gt 0 ]; then
  send_telegram "🎓 <b>HONEYPOT AUTO-GRADUATE</b>

${NEW_GRADS} IP(s) graduadas (umbral: ${THRESHOLD} eventos/24h):
${GRAD_MSG}
📊 Total graduadas: ${TOTAL_GRADUATED}
🍯 IPs activas en honeypots: $((TOTAL_ACTIVE - NEW_GRADS))

Ban: ${BAN_DURATION} | Bloqueadas en ipset (caducan a los 24 días)"
fi

log "Run complete: $NEW_GRADS new graduates, $TOTAL_GRADUATED total, $TOTAL_ACTIVE active IPs"

# Cleanup
rm -f "$TMP_COUNTS" "$TMP_WARN" "$CONSOLIDATED"
