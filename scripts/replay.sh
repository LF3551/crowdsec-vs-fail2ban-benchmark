#!/usr/bin/env bash
# Replay the real log through Fail2ban with the log's own clock.
# usage: replay.sh /abs/path/to/ssh-shifted.log
set -euo pipefail
cd "$(dirname "$0")/.."
LOG=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
OUT=${OUT:-out/replay}; mkdir -p "$OUT"; OUTABS=$(cd "$OUT" && pwd)

# Fail2ban: parser only (fail2ban-regex), then the ban logic with two ban lengths.
docker run --rm -v "$LOG:/data/ssh.log:ro" f2b-bench:1.1.1 \
  sh -c '/usr/bin/time -v fail2ban-regex /data/ssh.log sshd 2>&1 | grep -E "^Lines:|Failregex: |Elapsed|Maximum resident|User time|System time"' | tee "$OUT/f2b-regex.txt"
for BT in 600 14400; do
  docker run --rm -v "$LOG:/data/ssh.log:ro" -v "$PWD/scripts:/scripts:ro" -v "$OUTABS:/out" f2b-bench:1.1.1 \
    sh -c "/usr/bin/time -v python /scripts/f2b_replay.py /data/ssh.log $BT /out/f2b-replay-$BT.json 2>&1 | grep -E 'lines=|Elapsed|Maximum resident'" | tee "$OUT/f2b-replay-$BT.txt"
done

echo "fail2ban replay finished; run replay_crowdsec.sh next"
