#!/usr/bin/env python3
"""
suricata-stats.py — Parse Suricata eve.json for daily stats
Outputs: alerts|unique_ips|top_sigs|top_categories (pipe-delimited)
"""
import json, os, re, sys
from collections import Counter
from datetime import datetime, timedelta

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
    dates_to_search = [target_date]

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
            if not ts.startswith(target_date):
                continue
        else:
            if ts[:16] < since:
                continue
        
        alert = entry.get("alert", {})
        sig = alert.get("signature", "unknown")
        cat = alert.get("category", "unknown")
        src = entry.get("src_ip", "unknown")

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
