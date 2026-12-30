#!/usr/bin/env bash
# Both tools tail the same file while the feeder plays the attack scenarios.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-out/live}
mkdir -p "$OUT"
docker rm -f f2b cs feeder >/dev/null 2>&1 || true
docker volume rm benchlogs >/dev/null 2>&1 || true
docker volume create benchlogs >/dev/null
docker run --rm -v benchlogs:/logs python:3.13-slim sh -c ': > /logs/auth.log'

docker run -d --name f2b -v benchlogs:/logs f2b-bench:1.1.1 >/dev/null
docker run -d --name cs \
  -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -e COLLECTIONS="crowdsecurity/linux" \
  -v benchlogs:/logs -v "$PWD/crowdsec/acquis.yaml:/etc/crowdsec/acquis.yaml:ro" \
  crowdsecurity/crowdsec:v1.8.3 >/dev/null

echo "waiting 60 s for both to settle"; sleep 60
docker stats --no-stream --format '{{.Name}} {{.MemUsage}} {{.CPUPerc}}' f2b cs | tee "$OUT/idle-stats.txt"
for c in f2b cs; do docker exec $c cat /sys/fs/cgroup/memory.current /sys/fs/cgroup/cpu.stat > "$OUT/$c-cgroup-before.txt"; done

docker run --rm --name feeder -v benchlogs:/logs -v "$PWD/feeder:/feeder:ro" python:3.13-slim python /feeder/scenarios.py
sleep 20
for c in f2b cs; do docker exec $c cat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.peak /sys/fs/cgroup/cpu.stat > "$OUT/$c-cgroup-after.txt"; done
docker logs -t f2b > "$OUT/f2b.log" 2>&1
docker logs -t cs > "$OUT/cs.log" 2>&1
docker exec cs cscli alerts list -l 0 -o json > "$OUT/cs-alerts.json"
docker exec cs cscli decisions list -a -o json > "$OUT/cs-decisions.json" || true
docker exec cs cscli metrics show acquisition parsers scenarios -o json > "$OUT/cs-metrics.json" || true
docker run --rm -v benchlogs:/logs python:3.13-slim cat /logs/ledger.jsonl > "$OUT/ledger.jsonl"
docker run --rm -v benchlogs:/logs python:3.13-slim cat /logs/auth.log > "$OUT/auth.log"
echo "live run finished"
