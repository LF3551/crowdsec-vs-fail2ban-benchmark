#!/usr/bin/env bash
# CrowdSec replay of the real log, one calendar day per run, events in order.
# usage: replay_crowdsec.sh /abs/dir/with/day-NN.log
set -euo pipefail
cd "$(dirname "$0")/.."
DAYS=$1; OUT=${OUT:-out/replay}; mkdir -p "$OUT"
docker rm -f cs-replay >/dev/null 2>&1 || true
docker run -d --name cs-replay --tmpfs /var/lib/crowdsec/data -e DISABLE_ONLINE_API=true \
  -e COLLECTIONS="crowdsecurity/linux" -v "$DAYS:/data/days:ro" \
  -v "$PWD/crowdsec/replay.yaml.local:/etc/crowdsec/config.yaml.local:ro" crowdsecurity/crowdsec:v1.8.3 >/dev/null
sleep 30
: > "$OUT/cs-replay.log"
START=$(date +%s)
for f in "$DAYS"/day-*.log; do
  docker exec cs-replay crowdsec -c /etc/crowdsec/config.yaml -dsn "file:///data/days/$(basename "$f")" \
    -type syslog -no-api -order-event >> "$OUT/cs-replay.log" 2>&1
done
echo "seconds $(( $(date +%s) - START ))" > "$OUT/cs-replay-time.txt"
docker exec cs-replay cat /sys/fs/cgroup/memory.peak > "$OUT/cs-memory-peak.txt"
docker rm -f cs-replay >/dev/null
grep -E "dropped [0-9]+|[1-9][0-9]* overflow\(s\) lost" "$OUT/cs-replay.log" > "$OUT/cs-replay-losses.txt" || true
echo "crowdsec replay finished, loss lines: $(wc -l < "$OUT/cs-replay-losses.txt")"
