#!/usr/bin/env bash
# Steady load: RATE real log lines a second for DURATION seconds, CPU time
# of each daemon read from its cgroup before and after (plus 20 s to settle).
# usage: RATE=100 DURATION=120 rate.sh /abs/path/to/ssh-shifted.log
set -euo pipefail
cd "$(dirname "$0")/.."
LOG=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
RATE=${RATE:-100}; DURATION=${DURATION:-120}; OUT=${OUT:-out/rate-$RATE}; mkdir -p "$OUT"
docker rm -f f2b cs >/dev/null 2>&1 || true
docker volume rm benchlogs >/dev/null 2>&1 || true; docker volume create benchlogs >/dev/null
docker run --rm -v benchlogs:/logs python:3.13-slim sh -c ': > /logs/auth.log'
docker run -d --name f2b -v benchlogs:/logs f2b-bench:1.1.1 >/dev/null
docker run -d --name cs -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -e COLLECTIONS="crowdsecurity/linux" -v benchlogs:/logs \
  -v "$PWD/crowdsec/acquis.yaml:/etc/crowdsec/acquis.yaml:ro" crowdsecurity/crowdsec:v1.8.3 >/dev/null
sleep 60
usage() { docker exec "$1" sh -c 'head -1 /sys/fs/cgroup/cpu.stat' | awk '{print $2}'; }
F0=$(usage f2b); C0=$(usage cs)
docker run --rm -e MODE=rate -e RATE="$RATE" -e SECONDS="$DURATION" -v benchlogs:/logs \
  -v "$LOG:/data/ssh.log:ro" -v "$PWD/feeder:/feeder:ro" python:3.13-slim python /feeder/followup.py
sleep 20
F1=$(usage f2b); C1=$(usage cs)
{
  echo "rate $RATE seconds $DURATION"
  echo "fail2ban_cpu_seconds $(python3 -c "print(($F1-$F0)/1e6)")"
  echo "crowdsec_cpu_seconds $(python3 -c "print(($C1-$C0)/1e6)")"
  echo "fail2ban_memory_peak $(docker exec f2b cat /sys/fs/cgroup/memory.peak)"
  echo "crowdsec_memory_peak $(docker exec cs cat /sys/fs/cgroup/memory.peak)"
  docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' f2b cs
  echo "crowdsec_read $(docker exec cs cscli metrics show acquisition -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["acquisition"])')"
  echo "fail2ban_found $(docker logs f2b 2>&1 | grep -c "INFO    \[sshd\] Found")"
} | tee "$OUT/result.txt"
docker rm -f f2b cs >/dev/null
