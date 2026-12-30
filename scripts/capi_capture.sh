#!/usr/bin/env bash
# Record exactly what a default engine sends to the Central API after one
# brute-force alert. The "Central API" here is capi-capture/mock_capi.py.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-out/capi}; mkdir -p "$OUT"
docker rm -f mockcapi cs-capi >/dev/null 2>&1 || true
docker network create capinet >/dev/null 2>&1 || true
docker volume rm capilogs >/dev/null 2>&1 || true; docker volume create capilogs >/dev/null
docker run --rm -v capilogs:/logs python:3.13-slim sh -c ': > /logs/auth.log'
docker run -d --name mockcapi --network capinet -v "$PWD/capi-capture:/m:ro" python:3.13-slim python -u /m/mock_capi.py >/dev/null
docker run -d --name cs-capi --network capinet \
  -e DISABLE_ONLINE_API=true -e CROWDSEC_BYPASS_DB_VOLUME_CHECK=true -e COLLECTIONS="crowdsecurity/linux" \
  -v capilogs:/logs -v "$PWD/crowdsec/acquis.yaml:/etc/crowdsec/acquis.yaml:ro" \
  -v "$PWD/capi-capture/config.yaml.local:/etc/crowdsec/config.yaml.local:ro" \
  -v "$PWD/capi-capture/mock_capi_credentials.yaml:/etc/crowdsec/mock_capi_credentials.yaml:ro" \
  crowdsecurity/crowdsec:v1.8.3 >/dev/null
sleep 40
# Ten failed root logins from one documentation address.
docker run --rm -v capilogs:/logs python:3.13-slim python -c '
import time
from datetime import datetime, timezone
with open("/logs/auth.log", "a", buffering=1) as f:
    for i in range(10):
        s = datetime.now(timezone.utc).strftime("%b %e %H:%M:%S")
        f.write(f"{s} bench sshd[{3000+i}]: Failed password for root from 198.51.100.77 port {40000+i} ssh2\n")
        time.sleep(0.3)
'
sleep "${WAIT:-90}"
docker logs mockcapi > "$OUT/capi-requests.jsonl" 2>&1
docker logs cs-capi 2>&1 | grep -i -E "capi|central|signal|online" | tail -20 > "$OUT/cs-capi.log" || true
docker rm -f mockcapi cs-capi >/dev/null; docker network rm capinet >/dev/null
echo "capture finished: $(wc -l < "$OUT/capi-requests.jsonl") requests"
