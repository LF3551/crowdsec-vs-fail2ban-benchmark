#!/usr/bin/env python3
"""Move the LogHub OpenSSH log 40 days back so it stays inside one year.

Classic syslog timestamps have no year. The original runs from 10 December
to 7 January, and a tool that guesses the year would sort January before
December. Shifted, it runs from 31 October to 28 November.
usage: shift_log.py SSH.log out.log
"""
import sys
from datetime import datetime, timedelta

src, dst = sys.argv[1], sys.argv[2]
with open(src, errors="replace") as f, open(dst, "w") as out:
    for line in f:
        stamp = line[:15]
        try:
            year = 2016 if stamp.startswith("Dec") else 2017
            t = datetime.strptime(f"{year} {stamp}", "%Y %b %d %H:%M:%S") - timedelta(days=40)
        except ValueError:
            continue
        out.write(t.strftime("%b %e %H:%M:%S") + line[15:])
