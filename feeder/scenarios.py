#!/usr/bin/env python3
"""Write synthetic sshd log lines to one file that both tools tail.

Every attacker address comes from the documentation ranges (RFC 5737,
RFC 3849), so no real host is ever named. Each written line is also
recorded in a ledger with the wall-clock time of the write, which is what
the analysis compares ban times against.
"""
import heapq, json, os, random, sys, time
from datetime import datetime, timezone

LOG = os.environ.get("LOG", "/logs/auth.log")
LEDGER = os.environ.get("LEDGER", "/logs/ledger.jsonl")
HOST = "bench"
random.seed(7)
_pid = [20000]


def pid():
    _pid[0] += 1
    return _pid[0]


def failed_root(ip, tag="sshd"):
    p, port = pid(), random.randint(20000, 60000)
    return [f"{tag}[{p}]: Failed password for root from {ip} port {port} ssh2",
            f"{tag}[{p}]: Connection closed by authenticating user root {ip} port {port} [preauth]"]


def failed_invalid(ip, user):
    p, port = pid(), random.randint(20000, 60000)
    return [f"sshd[{p}]: Invalid user {user} from {ip} port {port}",
            f"sshd[{p}]: Failed password for invalid user {user} from {ip} port {port} ssh2",
            f"sshd[{p}]: Connection closed by invalid user {user} {ip} port {port} [preauth]"]


def keyonly_root(ip):
    # What a server with PasswordAuthentication no logs for a password bot.
    p, port = pid(), random.randint(20000, 60000)
    return [f"sshd[{p}]: Connection closed by authenticating user root {ip} port {port} [preauth]"]


def keyonly_invalid(ip, user):
    p, port = pid(), random.randint(20000, 60000)
    return [f"sshd[{p}]: Invalid user {user} from {ip} port {port}",
            f"sshd[{p}]: Connection closed by invalid user {user} {ip} port {port} [preauth]"]


def accepted(ip):
    p, port = pid(), random.randint(20000, 60000)
    return [f"sshd[{p}]: Accepted password for root from {ip} port {port} ssh2"]


def max_auth(ip):
    # One connection, six passwords, then sshd gives up on the client.
    p, port = pid(), random.randint(20000, 60000)
    out = [f"sshd[{p}]: Failed password for root from {ip} port {port} ssh2" for _ in range(6)]
    out.append(f"sshd[{p}]: error: maximum authentication attempts exceeded for root from {ip} port {port} ssh2 [preauth]")
    out.append(f"sshd[{p}]: Disconnecting authenticating user root {ip} port {port}: Too many authentication failures [preauth]")
    return out


USERS = ["admin", "test", "oracle", "ubuntu", "postgres", "git", "deploy", "ftpuser"]
events = []  # (offset_seconds, order, scenario, ip, attempt_no, lines)
_n = [0]


def add(t, scen, ip, k, lines):
    _n[0] += 1
    events.append((t, _n[0], scen, ip, k, lines))


def series(scen, ip, start, count, gap, make):
    for k in range(count):
        add(start + k * gap, scen, ip, k + 1, make(k))


# Five repetitions of the plain fast attack give a latency spread.
for r in range(5):
    ip = f"198.51.100.{10 + r}"
    series(f"fast-{r + 1}", ip, 5 + 60 * r, 30, 0.2, lambda k, ip=ip: failed_root(ip))
series("steady-12s", "198.51.100.20", 10, 8, 12, lambda k: failed_root("198.51.100.20"))
series("medium-25s", "198.51.100.21", 10, 20, 25, lambda k: failed_root("198.51.100.21"))
series("slow-100s", "198.51.100.22", 10, 6, 100, lambda k: failed_root("198.51.100.22"))
series("user-enum", "198.51.100.30", 20, 8, 1, lambda k: failed_invalid("198.51.100.30", USERS[k]))
for k in range(120):  # forty addresses, three tries each
    ip = f"203.0.113.{1 + k % 40}"
    add(30 + k * 0.5, "distributed", ip, k // 40 + 1, failed_root(ip))
series("ipv6-fast", "2001:db8::bad:1", 100, 30, 0.2, lambda k: failed_root("2001:db8::bad:1"))
series("keyonly-root", "198.51.100.40", 130, 30, 0.2, lambda k: keyonly_root("198.51.100.40"))
series("keyonly-invalid", "198.51.100.41", 160, 30, 0.2, lambda k: keyonly_invalid("198.51.100.41", "admin"))
series("hit-after-4", "198.51.100.50", 200, 4, 1, lambda k: failed_root("198.51.100.50"))
add(204, "hit-after-4", "198.51.100.50", 5, accepted("198.51.100.50"))
add(220, "max-auth-one-conn", "198.51.100.51", 1, max_auth("198.51.100.51"))
series("sshd-session-tag", "198.51.100.60", 230, 30, 0.2, lambda k: failed_root("198.51.100.60", tag="sshd-session"))

heapq.heapify(events)
t0 = time.time()
with open(LOG, "a", buffering=1) as log, open(LEDGER, "w", buffering=1) as led:
    while events:
        t, _, scen, ip, k, lines = heapq.heappop(events)
        delay = t0 + t - time.time()
        if delay > 0:
            time.sleep(delay)
        now = time.time()
        stamp = datetime.fromtimestamp(now, timezone.utc).strftime("%b %e %H:%M:%S")
        for line in lines:
            log.write(f"{stamp} {HOST} {line}\n")
        led.write(json.dumps({"t": now, "scenario": scen, "ip": ip, "attempt": k, "lines": len(lines)}) + "\n")
print(f"done in {time.time() - t0:.0f}s", file=sys.stderr)
