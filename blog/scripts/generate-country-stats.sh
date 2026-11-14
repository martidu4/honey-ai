#!/usr/bin/env bash
# ─── HoneyAI Stats Generator ──────────────────────────────────────────────────
# Processes events.json → geolocates IPs → generates comprehensive stats JSON
# Run: ./generate-country-stats.sh [events.json] [output.json]
# Part of the honeypot-publish.sh pipeline (daily at 22:00)

set -euo pipefail

EVENTS_FILE="${1:-/opt/honeyai/logs/events.json}"
OUTPUT_FILE="${2:-/mnt/ssd/www/honeypot-blog/src/data/country-stats.json}"
export EVENTS_FILE OUTPUT_FILE   # python heredoc reads them from env, not argv

# Check events file exists
if [[ ! -f "$EVENTS_FILE" ]]; then
    echo "ERROR: Events file not found: $EVENTS_FILE"
    exit 1
fi

echo "📊 Generating comprehensive stats from $(wc -l < "$EVENTS_FILE") events..."

python3 << 'PYTHON_SCRIPT'
import json, sys, os, time
from collections import Counter, defaultdict
from datetime import datetime
import urllib.request

EVENTS_FILE = os.environ.get("EVENTS_FILE", sys.argv[1] if len(sys.argv) > 1 else "/opt/honeyai/logs/events.json")
OUTPUT_FILE = os.environ.get("OUTPUT_FILE", sys.argv[2] if len(sys.argv) > 2 else "/mnt/ssd/www/honeypot-blog/src/data/country-stats.json")

# ─── Load events ─────────────────────────────────────────────────────────────
events = []
with open(EVENTS_FILE) as f:
    for line in f:
        line = line.strip().rstrip(',')
        if line.startswith('{'):
            try:
                events.append(json.loads(line))
            except:
                pass

print(f"  Loaded {len(events)} events")

# ─── Extract unique IPs ─────────────────────────────────────────────────────
PRIVATE_PREFIXES = ('192.168.', '172.16.', '172.17.', '172.18.', '172.19.',
                    '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
                    '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
                    '172.30.', '172.31.', '10.', '127.')

all_ips = set()
ip_hits = Counter()
ip_protocols = defaultdict(set)
ip_days = defaultdict(set)
# Published top-IP list: only direct, non-spoofable sources. Proxied events carry a visitor
# IP forwarded by the blog, and SNMP/portscan sources can be forged, so they stay out of it.
top_hits = Counter()
# top_isps leaves out only snmp/portscan (forgeable source); proxied events still count there
isp_rank_hits = Counter()
top_protocols = defaultdict(set)
top_days = defaultdict(set)

for e in events:
    ip = e.get('ip', '')
    proto = e.get('protocol', 'unknown')
    ts = e.get('timestamp', '')
    day = ts[:10] if ts else ''
    
    if not ip or ip.startswith(PRIVATE_PREFIXES):
        continue
    
    all_ips.add(ip)
    ip_hits[ip] += 1
    ip_protocols[ip].add(proto)
    if day:
        ip_days[ip].add(day)
    if proto not in ('snmp', 'portscan'):
        isp_rank_hits[ip] += 1
    if proto not in ('snmp', 'portscan') and e.get('via_proxy') is not True:
        top_hits[ip] += 1
        top_protocols[ip].add(proto)
        if day:
            top_days[ip].add(day)

print(f"  Unique public IPs: {len(all_ips)}")

# ─── Geolocate IPs via ip-api batch ─────────────────────────────────────────
ip_geo = {}  # ip → {country, countryCode, city, org, isp, as}
all_list = list(all_ips)

GEO_CACHE_FILE = os.path.join(os.path.dirname(EVENTS_FILE), '.geo-cache.json')
if os.path.exists(GEO_CACHE_FILE):
    try:
        with open(GEO_CACHE_FILE) as f:
            ip_geo = json.load(f)
        print(f"  Loaded {len(ip_geo)} cached geolocations")
    except:
        pass

# Only lookup uncached IPs
uncached = [ip for ip in all_list if ip not in ip_geo]
print(f"  Need to geolocate {len(uncached)} new IPs...")

for i in range(0, len(uncached), 100):
    batch = uncached[i:i+100]
    payload = json.dumps([{'query': ip, 'fields': 'query,country,countryCode,city,isp,org,as'} for ip in batch]).encode()
    try:
        req = urllib.request.Request('http://ip-api.com/batch', data=payload, headers={'Content-Type': 'application/json'})
        resp = urllib.request.urlopen(req, timeout=15)
        results = json.loads(resp.read())
        for r in results:
            ip_geo[r['query']] = {
                'country': r.get('country', 'Unknown'),
                'cc': r.get('countryCode', '??'),
                'city': r.get('city', ''),
                'isp': r.get('isp', ''),
                'org': r.get('org', ''),
                'as': r.get('as', '')
            }
    except Exception as ex:
        print(f"  Batch {i} error: {ex}")
    # Rate limit: 15 req/min for batch
    if i + 100 < len(uncached):
        time.sleep(1.5)

# Save cache
try:
    with open(GEO_CACHE_FILE, 'w') as f:
        json.dump(ip_geo, f)
    print(f"  Cached {len(ip_geo)} geolocations")
except:
    pass

# ─── Build stats ─────────────────────────────────────────────────────────────

# 1. Global country ranking (by hits)
country_hits = Counter()
country_ips = Counter()
for ip in all_ips:
    geo = ip_geo.get(ip, {})
    cc = geo.get('cc', '??')
    name = geo.get('country', 'Unknown')
    key = f"{cc}|{name}"
    country_hits[key] += ip_hits[ip]
    country_ips[key] += 1

global_ranking = []
for key, hits in country_hits.most_common(30):
    cc, name = key.split('|', 1)
    global_ranking.append({
        'cc': cc, 'country': name,
        'hits': hits, 'ips': country_ips[key],
        'pct': round(hits / sum(country_hits.values()) * 100, 1)
    })

# 2. Daily country breakdown
daily_country = defaultdict(lambda: Counter())
daily_totals = Counter()
daily_protocols = defaultdict(lambda: Counter())
daily_unique_ips = defaultdict(set)
daily_new_ips = {}
seen_ips_running = set()

for e in events:
    ip = e.get('ip', '')
    proto = e.get('protocol', 'unknown')
    ts = e.get('timestamp', '')
    day = ts[:10] if ts else ''
    
    if not ip or ip.startswith(PRIVATE_PREFIXES) or not day:
        continue
    
    geo = ip_geo.get(ip, {})
    cc = geo.get('cc', '??')
    daily_country[day][cc] += 1
    daily_totals[day] += 1
    daily_protocols[day][proto] += 1
    daily_unique_ips[day].add(ip)

# Calculate new vs returning IPs per day
sorted_days = sorted(daily_unique_ips.keys())
for day in sorted_days:
    day_ips = daily_unique_ips[day]
    new = day_ips - seen_ips_running
    daily_new_ips[day] = {'new': len(new), 'returning': len(day_ips) - len(new), 'total': len(day_ips)}
    seen_ips_running |= day_ips

# Format daily data
daily_data = {}
for day in sorted_days:
    top_countries = daily_country[day].most_common(10)
    daily_data[day] = {
        'total_hits': daily_totals[day],
        'unique_ips': len(daily_unique_ips[day]),
        'new_ips': daily_new_ips[day]['new'],
        'returning_ips': daily_new_ips[day]['returning'],
        'countries': {cc: hits for cc, hits in top_countries},
        'protocols': dict(daily_protocols[day].most_common(15))
    }

# 3. Protocol breakdown (global)
proto_hits = Counter()
proto_ips = defaultdict(set)
for e in events:
    ip = e.get('ip', '')
    proto = e.get('protocol', 'unknown')
    if not ip or ip.startswith(PRIVATE_PREFIXES):
        continue
    proto_hits[proto] += 1
    proto_ips[proto].add(ip)

protocol_stats = []
for proto, hits in proto_hits.most_common():
    protocol_stats.append({
        'protocol': proto,
        'hits': hits,
        'ips': len(proto_ips[proto]),
        'pct': round(hits / sum(proto_hits.values()) * 100, 1)
    })

# 4. Hourly heatmap (hour × day_of_week)
hourly_heatmap = [[0]*7 for _ in range(24)]  # [hour][dow]
hourly_totals = Counter()  # just by hour
for e in events:
    ts = e.get('timestamp', '')
    if len(ts) >= 16:
        try:
            dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
            hourly_heatmap[dt.hour][dt.weekday()] += 1
            hourly_totals[dt.hour] += 1
        except:
            pass

# 5. Top repeat offenders (IPs that attack multiple days)
repeat_offenders = []
for ip, days in sorted(top_days.items(), key=lambda x: len(x[1]), reverse=True)[:15]:
    geo = ip_geo.get(ip, {})
    repeat_offenders.append({
        'ip': ip,
        'days': len(days),
        'total_hits': top_hits[ip],
        'protocols': list(top_protocols[ip]),
        'cc': geo.get('cc', '??'),
        'country': geo.get('country', '?'),
        'isp': geo.get('isp', ''),
        'first_seen': min(days),
        'last_seen': max(days)
    })

# 6. Country × Protocol matrix (top 8 countries × top 6 protocols)
country_proto = defaultdict(lambda: Counter())
for e in events:
    ip = e.get('ip', '')
    proto = e.get('protocol', 'unknown')
    if not ip or ip.startswith(PRIVATE_PREFIXES):
        continue
    geo = ip_geo.get(ip, {})
    cc = geo.get('cc', '??')
    country_proto[cc][proto] += 1

top_countries_list = [entry['cc'] for entry in global_ranking[:8]]
top_protos_list = [p['protocol'] for p in protocol_stats[:6]]
proto_matrix = {}
for cc in top_countries_list:
    proto_matrix[cc] = {proto: country_proto[cc].get(proto, 0) for proto in top_protos_list}

# 7. Top ISPs/ASNs
isp_hits = Counter()
for ip in all_ips:
    geo = ip_geo.get(ip, {})
    isp = geo.get('isp', 'Unknown')
    if isp and isp_rank_hits[ip]:
        isp_hits[isp] += isp_rank_hits[ip]
top_isps = [{'isp': isp, 'hits': hits} for isp, hits in isp_hits.most_common(10)]

# 8. Summary
total_hits = len(events)
total_days = len(sorted_days)
avg_daily = round(total_hits / max(total_days, 1))

# ─── Output ──────────────────────────────────────────────────────────────────
output = {
    'generated': datetime.utcnow().isoformat() + 'Z',
    'summary': {
        'total_events': total_hits,
        'total_unique_ips': len(all_ips),
        'total_countries': len(set(ip_geo[ip].get('cc', '??') for ip in all_ips if ip in ip_geo)),
        'total_days': total_days,
        'avg_daily_hits': avg_daily,
        'date_range': {'from': sorted_days[0] if sorted_days else '', 'to': sorted_days[-1] if sorted_days else ''}
    },
    'country_ranking': global_ranking,
    'daily': daily_data,
    'protocols': protocol_stats,
    'hourly_heatmap': hourly_heatmap,
    'hourly_totals': dict(sorted(hourly_totals.items())),
    'repeat_offenders': repeat_offenders,
    'country_protocol_matrix': proto_matrix,
    'top_isps': top_isps,
    'days_list': sorted_days
}

os.makedirs(os.path.dirname(OUTPUT_FILE), exist_ok=True)
with open(OUTPUT_FILE, 'w') as f:
    json.dump(output, f, indent=2)

print(f"\n✅ Stats written to {OUTPUT_FILE}")
print(f"   {total_hits} events | {len(all_ips)} IPs | {len(set(ip_geo[ip].get('cc','??') for ip in all_ips if ip in ip_geo))} countries | {total_days} days")
print(f"   Top: {global_ranking[0]['cc']} {global_ranking[0]['country']} ({global_ranking[0]['pct']}%)" if global_ranking else "")

PYTHON_SCRIPT
