#!/usr/bin/env python3
"""Replay a finished log through Fail2ban's own classes with the log's clock.

fail2ban-server ignores lines older than findtime, so it cannot replay a
month-old file. This script loads the stock sshd filter exactly as the
server does, then feeds the lines to Fail2ban's Filter and FailManager
while setting Fail2ban's clock (MyTime) to each line's timestamp. The
matching and the "maxretry within findtime" decision are Fail2ban's code.
The only thing added here is the firewall: once an address is banned,
its lines are dropped until the ban ends, as they would be on a server.

usage: f2b_replay.py LOG BANTIME_SECONDS OUT.json
"""
import json, re, sys, time
from datetime import datetime, timezone

from fail2ban.client.filterreader import FilterReader
from fail2ban.server.filter import Filter
from fail2ban.server.mytime import MyTime
from fail2ban.tests.dummyjail import DummyJail

log, bantime, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
YEAR = datetime.now(timezone.utc).year

jail = DummyJail()
flt = Filter(jail)
reader = FilterReader("sshd", "sshd", {}, basedir="/etc/fail2ban", share_config={})
reader.read()
reader.getOptions(None)
for cmd in reader.convert():
    key = cmd[2]
    val = cmd[3] if cmd[0] == "multi-set" else cmd[3:]
    if key == "prefregex":
        flt.prefRegex = val[0]
    elif key == "addfailregex":
        for v in val:
            flt.addFailRegex(v)
    elif key == "addignoreregex":
        for v in val:
            flt.addIgnoreRegex(v)
    elif key == "maxlines":
        flt.setMaxLines(val[0])
    elif key == "datepattern":
        flt.setDatePattern(val[0])
flt.setMaxRetry(5)       # jail.conf default
flt.setFindTime(600)     # jail.conf default, 10m
flt.checkFindTime = True

IP = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
ATTEMPT = re.compile(r"Failed password for .* from (\d{1,3}(?:\.\d{1,3}){3})")
REPEAT = re.compile(r"message repeated (\d+) times: \[ Failed password")

banned_until, bans = {}, []
attempts = blocked = lines = 0
t0 = time.time()
for line in open(log, errors="replace"):
    lines += 1
    try:
        t = datetime.strptime(f"{YEAR} {line[:15]}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        continue
    m = IP.search(line)
    ip = m.group(1) if m else None
    a = ATTEMPT.search(line)
    n = 0
    if a:
        r = REPEAT.search(line)
        n = int(r.group(1)) if r else 1
        attempts += n
    if ip and banned_until.get(ip, 0) > t:
        blocked += n
        continue
    MyTime.setTime(t)
    flt.processLineAndAdd(line.rstrip("\n"))
    while True:
        ticket = jail.getFailTicket()
        if not ticket:
            break
        bip = str(ticket.getID())
        banned_until[bip] = t + bantime
        bans.append({"ip": bip, "t": t})
json.dump({"lines": lines, "attempts": attempts, "blocked": blocked, "bans": bans,
           "banned_ips": len({b["ip"] for b in bans}), "bantime": bantime,
           "seconds": round(time.time() - t0, 1)}, open(out, "w"))
print(f"lines={lines} attempts={attempts} blocked={blocked} bans={len(bans)} "
      f"ips={len({b['ip'] for b in bans})} in {time.time() - t0:.0f}s")
