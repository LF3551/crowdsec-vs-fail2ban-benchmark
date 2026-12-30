#!/usr/bin/env bash
# Load test: the same 300,000 real log lines appended at full speed while
# both daemons tail the file. CPU time and peak memory come from each
# container's cgroup. usage: flood.sh /abs/path/to/ssh-shifted.log
set -euo pipefail
cd "$(dirname "$0")/.."
LOG=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
OUT=${OUT:-out/flood}; mkdir -p "$OUT"
docker rm -f f2b cs >/dev/null 2>&1 || true
docker volume rm benchlogs >/dev/null 2>&1 || true; docker volume create benchlogs >/dev/null
docker run --rm -v benchlogs:/logs python:3.13-slim sh -c ': > /logs/auth.log'
docker run -d --name f2b -v benchlogs:/logs f2b-bench:1.1.1 >/dev/null
docker run -d --name cs -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -e COLLECTIONS="crowdsecurity/linux" -v benchlogs:/logs \
  -v "$PWD/crowdsec/acquis.yaml:/etc/crowdsec/acquis.yaml:ro" crowdsecurity/crowdsec:v1.8.3 >/dev/null
sleep 60
usage() { docker exec "$1" sh -c 'head -1 /sys/fs/cgroup/cpu.stat' | awk '{print $2}'; }
F0=$(usage f2b); C0=$(usage cs); T0=$(python3 -c 'import time;print(time.time())')
echo "t0 $T0 f2b $F0 cs $C0" > "$OUT/samples.txt"
docker run --rm -e MODE=flood -e N="${N:-300000}" -v benchlogs:/logs -v "$LOG:/data/ssh.log:ro" \
  -v "$PWD/feeder:/feeder:ro" python:3.13-slim python /feeder/followup.py
# Sample CPU counters every second until both have been quiet for 8 seconds.
python3 - "$OUT/samples.txt" <<'PY'
import subprocess, sys, time
def usage(c):
    o = subprocess.run(["docker", "exec", c, "sh", "-c", "head -1 /sys/fs/cgroup/cpu.stat"], capture_output=True, text=True).stdout
    return int(o.split()[1])
quiet, prev = 0, None
with open(sys.argv[1], "a") as f:
    while quiet < 8:
        cur = (usage("f2b"), usage("cs"))
        f.write(f"{time.time()} {cur[0]} {cur[1]}\n"); f.flush()
        if prev and cur[0] - prev[0] < 30000 and cur[1] - prev[1] < 30000:
            quiet += 1
        else:
            quiet = 0
        prev = cur
        time.sleep(1)
PY
for c in f2b cs; do docker exec $c cat /sys/fs/cgroup/memory.peak > "$OUT/$c-memory-peak.txt"; done
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' f2b cs > "$OUT/after-stats.txt"
docker logs f2b 2>&1 | grep -c "NOTICE  \[sshd\] Ban" > "$OUT/f2b-bans.txt" || true
docker logs f2b 2>&1 | grep -c "INFO    \[sshd\] Found" > "$OUT/f2b-found.txt" || true
docker exec cs cscli metrics show acquisition -o json > "$OUT/cs-acquisition.json" || true
docker exec cs cscli alerts list -l 0 -o json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)))' > "$OUT/cs-alerts-count.txt" || true
docker rm -f f2b cs >/dev/null
echo "flood finished"
