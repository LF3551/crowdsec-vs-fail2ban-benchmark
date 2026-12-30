#!/usr/bin/env python3
"""Two extra live cases: a person who mistypes a password, and a flood.

MODE=typo   one address, two connections, three wrong passwords in each,
            typed four seconds apart (what a default ssh client allows).
MODE=flood  the first N lines of a real log written at full speed with
            current timestamps, to load both tools with the same input.
MODE=rate   lines of the same log written at RATE lines a second for
            SECONDS seconds.
"""
import json, os, sys, time
from datetime import datetime, timezone

LOG = "/logs/auth.log"
mode = os.environ.get("MODE", "typo")


def stamp():
    return datetime.now(timezone.utc).strftime("%b %e %H:%M:%S")


with open(LOG, "a", buffering=1) as log, open("/logs/ledger.jsonl", "w", buffering=1) as led:
    if mode == "typo":
        ip = "198.51.100.90"
        for conn in range(2):
            pid, port = 31000 + conn, 50000 + conn
            for k in range(3):
                log.write(f"{stamp()} bench sshd[{pid}]: Failed password for alice from {ip} port {port} ssh2\n")
                led.write(json.dumps({"t": time.time(), "scenario": "typo", "ip": ip, "attempt": conn * 3 + k + 1, "lines": 1}) + "\n")
                time.sleep(4)
            log.write(f"{stamp()} bench sshd[{pid}]: Connection closed by authenticating user alice {ip} port {port} [preauth]\n")
            time.sleep(5)
    elif mode == "rate":
        rate, secs = int(os.environ.get("RATE", "100")), int(os.environ.get("SECONDS", "120"))
        t0 = time.time()
        with open("/data/ssh.log", errors="replace") as src:
            for sec in range(secs):
                s = stamp()
                for _ in range(rate):
                    log.write(s + src.readline()[15:])
                time.sleep(max(0, t0 + sec + 1 - time.time()))
        led.write(json.dumps({"t0": t0, "t1": time.time(), "lines": rate * secs}) + "\n")
    else:
        n = int(os.environ.get("N", "300000"))
        t0 = time.time()
        with open("/data/ssh.log", errors="replace") as src:
            for i, line in enumerate(src):
                if i >= n:
                    break
                if i % 5000 == 0:
                    s = stamp()
                log.write(s + line[15:])
        led.write(json.dumps({"t0": t0, "t1": time.time(), "lines": n}) + "\n")
        print(f"wrote {n} lines in {time.time() - t0:.1f}s", file=sys.stderr)
