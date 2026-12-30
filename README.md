# crowdsec-vs-fail2ban-benchmark

Scripts behind the article [CrowdSec vs Fail2ban on One Real Attack Log](https://www.alekseialeinikov.com/en/blog/topics/security/crowdsec-vs-fail2ban-same-attack-log-measured).

Fail2ban 1.1.1 and CrowdSec 1.8.3 read the same SSH log, with stock settings, and the scripts record who bans what, when, and at what cost.

## What is measured

| Script | Question |
| --- | --- |
| `scripts/live.sh` + `scripts/analyze_live.py` | Sixteen scripted attackers write to one file while both tools follow it: who is banned, after how many tries, after how many seconds |
| `scripts/typo.sh` | A person mistyping a password six times, four seconds apart |
| `scripts/replay.sh`, `scripts/replay_crowdsec.sh`, `scripts/compare_replay.py` | A real 28-day SSH log replayed on its own clock through each engine, with a 10-minute and a 4-hour ban |
| `scripts/rate.sh` | CPU time at a steady rate of log lines |
| `scripts/flood.sh` | CPU time and peak memory for 300,000 lines appended at once |
| `scripts/capi_capture.sh` | Every request a default CrowdSec engine sends to its central API, recorded by a local stand-in |

## Safety

- The scripted attackers use documentation addresses only: `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`.
- CrowdSec runs with `DISABLE_ONLINE_API=true` in every detection run, so nothing is reported to its network.
- In `capi_capture.sh` the engine talks to `capi-capture/mock_capi.py` on a private Docker network. No request leaves the machine.
- No real firewall is touched. Fail2ban uses its `dummy` action and CrowdSec runs without a bouncer.

## Requirements

Docker, Python 3, about 3 GB of free memory for the burst test.

## Run

```bash
docker build -t f2b-bench:1.1.1 fail2ban
docker pull crowdsecurity/crowdsec:v1.8.3

# 1. Live attack cases (about 10 minutes)
./scripts/live.sh
python3 scripts/analyze_live.py out/live
./scripts/typo.sh

# 2. Real log. Download the OpenSSH set from Loghub (Zenodo record 8196385, SSH.tar.gz)
#    and unpack SSH.log into ./data
python3 scripts/shift_log.py data/SSH.log data/ssh-shifted.log
python3 scripts/split_days.py data/ssh-shifted.log data/days
./scripts/replay.sh "$PWD/data/ssh-shifted.log"
./scripts/replay_crowdsec.sh "$PWD/data/days"
python3 scripts/compare_replay.py data/ssh-shifted.log out/replay

# 3. Load
RATE=20 ./scripts/rate.sh "$PWD/data/ssh-shifted.log"
RATE=200 ./scripts/rate.sh "$PWD/data/ssh-shifted.log"
./scripts/flood.sh "$PWD/data/ssh-shifted.log"

# 4. What the engine sends out (about 6 minutes)
WAIT=345 ./scripts/capi_capture.sh
```

Results land in `out/`, which is not part of the repository: the replay output contains the addresses from the public log.

## How the replay works

- **Fail2ban**: `scripts/f2b_replay.py` loads the stock `sshd` filter through Fail2ban's own `FilterReader`, feeds every line to its `Filter` class and sets Fail2ban's clock to the line's timestamp. `maxretry = 5`, `findtime = 600`. After a ban, the lines of that address are dropped until the ban ends, as a firewall would do.
- **CrowdSec**: `crowdsec -dsn file://... -type syslog -order-event`, one calendar day per run. Bans are applied afterwards in `compare_replay.py` from the engine's own alert lines; scenarios marked `remediation: false` do not ban.
- Syslog lines carry no year and the log crosses New Year, so `shift_log.py` moves all timestamps 40 days back.

A replay of the whole file in one run dropped several thousand alerts ("postoverflow queue full"). `crowdsec/replay.yaml.local` raises the number of output workers and turns on the SQLite write-ahead log, and the script puts the database on tmpfs. Check `out/replay/cs-replay-losses.txt` after a run.

## Limits

No real firewall and no bouncer, SSH logs only, Docker on one machine, the replay and the burst ran once. The community blocklist is not tested, because that needs an engine registered with the real central API.

## License

MIT, see [LICENSE](LICENSE). To cite, see [CITATION.cff](CITATION.cff).
