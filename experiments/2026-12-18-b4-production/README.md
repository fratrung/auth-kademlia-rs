# B4 with the Server API

[Trace](trace.gz) and [summary](summary.json) for the B4 implementation
on top of `6b3e7b0`. Both modes use the default four active GETs per
server. The driver issues the whole batch together and calls `get` once
per request. Admission, first-contact waiting and retry happen in Server.
The control awaits `bootstrap` first. The other mode starts
`bootstrap_background` and polls the batch alongside `wait_bootstrap`.

The [earlier fixture](../2026-12-18-b4-checks/README.md) supplies 127
loopback nodes, k=20, alpha=3 and three receiver IDs. The first three
rows below pool batches of 1, 4, 16 and 32 distinct DIDs and 32 requests
for one DID. The remaining rows use 16 distinct DIDs. Times are means
from just after listen to the last initial result, including join wait
in the control. Each mode has 54 starts.

| Seeds | Starts per mode | Wait (ms) | Background (ms) | Background successes before join / initial calls |
|---|---:|---:|---:|---:|
| Healthy | 15 | 33.4 | 24.2 | 204/255 |
| One delayed | 15 | 334.9 | 11.7 | 255/255 |
| First isolated, others delayed | 15 | 328.4 | 328.2 | 0/255 |
| One silent | 3 | 4214.8 | 28.2 | 48/48 |
| All silent | 3 | 2501.5 | 2502.0 | 0/48 |
| One returns after 4 s | 3 | 2501.6 | 2501.4 | 0/48 |

All 1,626 connected reads returned the expected bytes, including every
isolated-first case. All 192 initially disconnected reads returned None.
In the return case the driver issued 96 new reads after maintenance
rejoined and synchronization finished. All succeeded. Failed joins do
not trigger automatic replay. There were no receiver socket drops,
local copies or pending RPCs after stop. Four active GETs can generate
many RPCs alongside join and synchronization (peak 57). The summary
includes process memory and UDP payload across the run, including
recovery where applicable. These small Linux samples share a host with
other workloads and do not establish WAN latency or embedded limits.

## Configuration refactor check

The [second trace](config-trace.gz) and [summary](config-summary.json)
repeat all 108 starts using ServerConfig and AuthKademliaConfig. Compare
with the first run at `8578268`. All 1,626 connected requests and 96 new
requests after recovery succeeded. All 192 requests without a route
returned None. There were no socket drops, writes or pending RPCs after
stop. The background group finished 491 of 813 connected reads before
join (507 originally). With one silent seed the last result took 25.83 ms
in background mode and 4,216.09 ms waiting for join. Peak pending RPCs
reached 61 (57 originally). The host also ran builds and tests. The
comparison checks outcomes and does not establish timing equivalence.

## Reproduce from the repository root

Audit the archived rows and regenerate the summary with Python 3.

```sh
d=experiments/2026-12-18-b4-production
python3 "$d/evaluate.py" "$d/trace.gz" | diff - "$d/summary.json"
python3 "$d/evaluate.py" "$d/config-trace.gz" | diff - "$d/config-summary.json"
```

For a fresh Linux run, install the fixture in a disposable copy. The
preparation script reads the neighboring B3, B4 and B4 follow-up sources.

```sh
set -e
d=experiments/2026-12-18-b4-production
o=$(mktemp -d)
mkdir "$o/tree"
cp -r Cargo.toml Cargo.lock src scripts testbed examples tests "$o/tree/"
python3 "$d/prepare.py" "$o/tree"
(cd "$o/tree" && cargo test --offline --locked --release --features testbed \
    --lib protocol::b4::checks -- --nocapture) > "$o/log" 2>&1
sed -n 's/^B4 //p' "$o/log" | gzip -n > "$o/trace.gz"
python3 "$d/evaluate.py" "$o/trace.gz"
```
