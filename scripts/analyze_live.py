#!/usr/bin/env python3
"""Compare ban decisions of both tools against the feeder's ledger.
usage: analyze_live.py out/live
"""
import json, re, sys
from collections import defaultdict
from datetime import datetime

d = sys.argv[1]


def ts(s):  # docker logs -t timestamp, nanoseconds
    return datetime.fromisoformat(s[:26] + "+00:00").timestamp()


ledger = [json.loads(l) for l in open(f"{d}/ledger.jsonl")]
by_scen = defaultdict(list)
for e in ledger:
    by_scen[e["scenario"]].append(e)

f2b = defaultdict(list)
for l in open(f"{d}/f2b.log", errors="replace"):
    m = re.search(r"^(\S+) .*NOTICE\s+\[sshd\] Ban (\S+)", l)
    if m:
        f2b[m.group(2)].append(ts(m.group(1)))
cs = defaultdict(list)
for l in open(f"{d}/cs.log", errors="replace"):
    m = re.search(r"^(\S+) .*by ip (\S+)\s*:\s*(\S+) ban on Ip", l) or \
        re.search(r"^(\S+) .*msg=\"Ip (\S+) performed '([^']+)'", l)
    if m:
        cs[m.group(2)].append((ts(m.group(1)), m.group(3), "ban on Ip" in l))

rows = []
for scen, evs in by_scen.items():
    ips = sorted({e["ip"] for e in evs})
    first = min(e["t"] for e in evs)
    row = {"scenario": scen, "ips": len(ips), "attempts": len(evs)}
    for name, bans in (("f2b", f2b), ("cs", cs)):
        hit = [ip for ip in ips if ip in bans]
        row[name + "_banned_ips"] = len(hit)
        if len(ips) == 1 and hit:
            b = bans[ips[0]][0]
            t = b if name == "f2b" else b[0]
            before = [e for e in evs if e["t"] <= t]
            row[name + "_attempts_before_ban"] = len(before)
            row[name + "_s_from_first"] = round(t - first, 2)
            row[name + "_s_after_last_seen"] = round(t - before[-1]["t"], 3) if before else None
            if name == "cs":
                row["cs_scenario"] = next((x[1] for x in bans[ips[0]] if not x[2]), b[1])
    rows.append(row)
json.dump(rows, open(f"{d}/summary.json", "w"), indent=1)
for r in rows:
    print(json.dumps(r))
