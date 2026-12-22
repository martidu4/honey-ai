#!/usr/bin/env python3
"""
suricata-stats.py — Parse Suricata eve.json for daily stats
Outputs: alerts|unique_ips|top_sigs|top_categories (pipe-delimited)
"""
import ipaddress, json, os, re, sys
from collections import Counter
from datetime import datetime, timedelta, timezone

# Parse date if passed as argument (YYYY-MM-DD)
target_date = sys.argv[1] if len(sys.argv) > 1 else None
if target_date and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", target_date):
    sys.exit("usage: suricata-stats.py [YYYY-MM-DD]")
since = None
if not target_date:
    since = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M")
    today_dt = datetime.now()
    yesterday_dt = today_dt - timedelta(days=1)
    dates_to_search = [yesterday_dt.strftime("%Y-%m-%d"), today_dt.strftime("%Y-%m-%d")]
else:
    # target_date is a UTC day; eve.json carries local time, which may already be on the next date
    next_day = datetime.strptime(target_date, "%Y-%m-%d") + timedelta(days=1)
    dates_to_search = [target_date, next_day.strftime("%Y-%m-%d")]

# Only attacks on the honeypot: inbound from a public address to a port the honeypot listens on
# (docker-compose, Caddy proxy, samba, tarpit). Without it the blog published the LAN's own
# traffic (dynamic DNS, Tailscale STUN, BitTorrent, Tor). A public source alone is not enough.
# Alerts on the reply (source = honeypot port, destination public) count for the destination.
HONEYPOT_PORTS = {int(p) for p in os.environ.get(
    "HONEYPOT_PORTS", "21 22 23 25 80 139 161 445 1433 2222 2224 3306 3389 5900 6379 8000 8081 8085 9418").split()}

alerts = []
src_ips = set()
signatures = Counter()
categories = Counter()

import subprocess
import glob

pattern = "|".join(dates_to_search)
log_files = glob.glob(os.environ.get("SURICATA_LOG", "/var/log/suricata/eve.json") + "*")
uncompressed = [f for f in log_files if not f.endswith('.gz')]
compressed = [f for f in log_files if f.endswith('.gz')]

raw_lines = []

# No shell: file names and the date go to grep as plain arguments.
# Streamed line by line, keeping only alerts: a full day of eve.json is over 1 GB.
try:
    for tool, files in (("grep", uncompressed), ("zgrep", compressed)):
        if files:
            with subprocess.Popen([tool, "-E", "-h", "-e", pattern, *files],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  text=True, errors='ignore') as proc:
                raw_lines.extend(l for l in proc.stdout if '"event_type":"alert"' in l)
except Exception:
    pass

for line in raw_lines:
    try:
        entry = json.loads(line.strip())
        ts = entry.get("timestamp", "")
        if target_date:
            utc = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(timezone.utc)
            if utc.strftime("%Y-%m-%d") != target_date:
                continue
        else:
            if ts[:16] < since:
                continue
        
        alert = entry.get("alert", {})
        sig = alert.get("signature", "unknown")
        cat = alert.get("category", "unknown")
        # The attacker is the public end: the source of inbound traffic to a honeypot port, or the
        # destination of a reply sent from one (Suricata often alerts on the response, e.g. a shell answer)
        def public(ip):
            try:
                return ipaddress.ip_address(ip).is_global
            except ValueError:
                return False
        src = entry.get("src_ip", "unknown")
        if entry.get("dest_port") in HONEYPOT_PORTS and public(src):
            pass
        elif entry.get("src_port") in HONEYPOT_PORTS and public(entry.get("dest_ip", "")):
            src = entry["dest_ip"]
        else:
            continue

        alerts.append(entry)
        src_ips.add(src)
        signatures[sig] += 1
        categories[cat] += 1
    except Exception:
        continue

total = len(alerts)
unique_ips = len(src_ips)
top_sigs = ";;".join([f"{s} ({c})" for s, c in signatures.most_common(5)]) or ""
top_cats = ";;".join([f"{c} ({n})" for c, n in categories.most_common(5)]) or ""

print(f"{total}|{unique_ips}|{top_sigs}|{top_cats}")
