#!/usr/bin/env python3
"""Turn the two replays into one table.

Fail2ban numbers come from f2b_replay.py (firewall emulated line by line).
CrowdSec read the whole file in its replay mode, so its firewall is applied
afterwards: an alert from a scenario that bans starts a ban, attempts that
arrive while that ban is active count as blocked, and alerts raised inside
an active ban are ignored because the server would not have seen those lines.

usage: compare_replay.py LOG out/replay
"""
import json, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone

log, d = sys.argv[1], sys.argv[2]
YEAR = datetime.now(timezone.utc).year
ATTEMPT = re.compile(r"Failed password for .* from (\d{1,3}(?:\.\d{1,3}){3})")
REPEAT = re.compile(r"message repeated (\d+) times: \[ Failed password")

attempts = defaultdict(list)  # ip -> [(t, n)]
total = 0
for line in open(log, errors="replace"):
    a = ATTEMPT.search(line)
    if not a:
        continue
    t = datetime.strptime(f"{YEAR} {line[:15]}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    r = REPEAT.search(line)
    n = int(r.group(1)) if r else 1
    attempts[a.group(1)].append((t, n))
    total += n

alerts = defaultdict(list)
# The engine's own log is the complete record: the local API keeps only the
# newest 5,000 alerts. Scenarios marked remediation: false never ban.
NO_BAN = ("ssh-time-based-bf", "ssh-generic-test")
PERFORMED = re.compile(r"Ip (\S+) performed '([^']+)' \(\d+ events over [^)]+\) at (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)")
for line in open(f"{d}/cs-replay.log", errors="replace"):
    m = PERFORMED.search(line)
    if not m or any(x in m.group(2) for x in NO_BAN):
        continue
    t = datetime.strptime(m.group(3), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    alerts[m.group(1)].append((t, m.group(2)))

def crowdsec(duration):
    blocked = bans = 0
    first = Counter()
    for ip, al in alerts.items():
        al.sort()
        until, j, ev = 0, 0, sorted(attempts.get(ip, []))
        windows = []
        for t, s in al:
            if t < until:
                continue
            until = t + duration
            windows.append((t, until))
            bans += 1
            first[s] += 1
        for t, n in ev:
            if any(a < t <= b for a, b in windows):
                blocked += n
    return {"blocked": blocked, "bans": bans, "banned_ips": len(alerts), "by_scenario": dict(first)}


out = {"attempts": total, "attacking_ips": len(attempts)}
for bt in (600, 14400):
    f = json.load(open(f"{d}/f2b-replay-{bt}.json"))
    out[f"fail2ban_{bt}"] = {"blocked": f["blocked"], "bans": len(f["bans"]), "banned_ips": f["banned_ips"],
                             "share": round(100 * f["blocked"] / total, 2)}
    c = crowdsec(bt)
    c["share"] = round(100 * c["blocked"] / total, 2)
    out[f"crowdsec_{bt}"] = c
fips = {b["ip"] for b in json.load(open(f"{d}/f2b-replay-600.json"))["bans"]}
cips = set(alerts)
out["ips"] = {"both": len(fips & cips), "only_fail2ban": len(fips - cips), "only_crowdsec": len(cips - fips)}


def profile(ips):  # attempts and active span of the addresses in a set
    rows = []
    for ip in ips:
        ev = attempts.get(ip, [])
        n = sum(x[1] for x in ev)
        span = (max(x[0] for x in ev) - min(x[0] for x in ev)) if ev else 0
        rows.append((n, round(span / 3600, 1)))
    rows.sort(reverse=True)
    return {"count": len(rows), "attempts": sum(r[0] for r in rows), "top": rows[:8]}


out["only_fail2ban_profile"] = profile(fips - cips)
out["only_crowdsec_profile"] = profile(cips - fips)
out["never_banned"] = profile(set(attempts) - fips - cips)
json.dump(out, open(f"{d}/comparison.json", "w"), indent=1)
print(json.dumps(out, indent=1))
