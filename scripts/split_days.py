#!/usr/bin/env python3
"""Split a syslog file into one file per calendar day (day-01.log, ...).
usage: split_days.py LOG OUTDIR"""
import os, sys
src, out = sys.argv[1], sys.argv[2]
os.makedirs(out, exist_ok=True)
cur, f, n = None, None, 0
for line in open(src, errors="replace"):
    day = line[:6]
    if day != cur:
        cur, n = day, n + 1
        if f:
            f.close()
        f = open(f"{out}/day-{n:02d}.log", "w")
    f.write(line)
f.close()
print(n, "days")
