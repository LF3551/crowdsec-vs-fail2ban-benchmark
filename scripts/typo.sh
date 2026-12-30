#!/usr/bin/env bash
# One person, two connections, three wrong passwords in each, four seconds apart.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-out/typo}; mkdir -p "$OUT"
docker rm -f f2b cs >/dev/null 2>&1 || true
docker volume rm benchlogs >/dev/null 2>&1 || true; docker volume create benchlogs >/dev/null
docker run --rm -v benchlogs:/logs python:3.13-slim sh -c ': > /logs/auth.log'
docker run -d --name f2b -v benchlogs:/logs f2b-bench:1.1.1 >/dev/null
docker run -d --name cs -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true \
  -e COLLECTIONS="crowdsecurity/linux" -v benchlogs:/logs \
  -v "$PWD/crowdsec/acquis.yaml:/etc/crowdsec/acquis.yaml:ro" crowdsecurity/crowdsec:v1.8.3 >/dev/null
sleep 45
docker run --rm -e MODE=typo -v benchlogs:/logs -v "$PWD/feeder:/feeder:ro" python:3.13-slim python /feeder/followup.py
sleep 5
docker logs f2b 2>&1 | grep -E "Ban|Found" > "$OUT/f2b.txt" || true
docker logs cs 2>&1 | grep -E "performed|ban on" > "$OUT/cs.txt" || true
docker run --rm -v benchlogs:/logs python:3.13-slim cat /logs/ledger.jsonl > "$OUT/ledger.jsonl"
docker rm -f f2b cs >/dev/null
echo "typo finished"
