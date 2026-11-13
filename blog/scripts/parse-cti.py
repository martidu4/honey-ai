#!/usr/bin/env python3
"""Parse CrowdSec CTI for top attacker IPs"""
import html, json, urllib.parse, urllib.request, os, sys

cti_key = os.environ.get("CROWDSEC_CTI_KEY", "")
if not cti_key:
    sys.exit(0)

ips = sys.argv[1].strip().split() if len(sys.argv) > 1 else []
lines = []
for ip in ips[:3]:
    try:
        req = urllib.request.Request(f"https://cti.api.crowdsec.net/v2/smoke/{urllib.parse.quote(ip, safe='')}")
        req.add_header("x-api-key", cti_key)
        req.add_header("User-Agent", "homelab-cactus/1.0")
        with urllib.request.urlopen(req, timeout=5) as resp:
            d = json.load(resp)
            country = d.get("location", {}).get("country", "?")
            score = d.get("scores", {}).get("overall", {}).get("total", 0)
            behaviors = [b.get("label", "") for b in d.get("behaviors", [])[:2]]
            beh_str = ", ".join(behaviors) if behaviors else "unknown"
            flag = "🔴" if score >= 3 else "🟡" if score >= 1 else "🟢"
            # Output goes to Telegram with parse_mode=HTML
            lines.append(f"  {flag} {html.escape(ip)} ({html.escape(str(country))}) score:{html.escape(str(score))} — {html.escape(beh_str)}")
    except:
        lines.append(f"  ⚪ {html.escape(ip)} — sin datos CTI")

if lines:
    print("\n".join(lines))
