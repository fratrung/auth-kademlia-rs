# Stable network before any restart, 16 December 2026

One Docker run on one Linux host. The testbed image was built from
`bf87ed7cae4195f7c2e1bf0d73aa7b9558dd48ee`. Changes in the checkout
since that revision to the library concerned comments, tests and Python
bindings, outside the testbed execution path. The exact image ID, network
settings, node IDs and startup traces are in [setup](raw/setup.json.gz).

All 127 nodes completed their startup pulls with empty storage before any
publication. Three seeds, k = 20, alpha = 3, 6.8 ms added per direction,
no added jitter or loss. Each node published one fresh ML-DSA-65 DID
document at position zero (7,024 bytes), sequentially. Every node then
read every DID once, in shuffled order. Four readers ran concurrently,
each with at most one GET outstanding. The timings come from the Rust
node and exclude the Docker control channel.

| Measurement | Correct / attempted | Mean ms | Median ms | p95 ms | p99 ms | Max ms |
|---|---:|---:|---:|---:|---:|---:|
| All GETs | 16,129 / 16,129 | 13.10 | 15.1 | 15.7 | 29.9 | 44.1 |
| Local GET | 2,540 / 2,540 | 0.45 | 0.4 | 0.6 | 0.7 | 2.3 |
| Remote GET | 13,589 / 13,589 | 15.46 | 15.2 | 15.8 | 30.0 | 44.1 |
| Node's value lookup within remote GET | 13,589 / 13,589 | 15.35 | 15.058 | 15.705 | 29.876 | 43.978 |

The 40,990 logical requests match the 40,990 FindValue datagrams.
13,419 lookups asked three peers, 119 asked four, 49 asked five and
two asked six. Mean 3.016, p95 three. Requests can overlap. No lookup
was cut short, no log overflowed and no request was resent during reads.

The oracle decodes each DID suffix and ranks all 127 node IDs by full
XOR distance. All 2,540 expected pairs matched in both storage snapshots,
with no additional copies. Equality uses the testbed record description
(DID, position, short signing key fingerprint and length). The publisher
reports and local storage snapshots are independent checks. The experiment
has one version per DID, no missing responsible replica and no restart.
It cannot establish freshness after a rotation or recovery after downtime.

Host softnet drops stayed at zero. The [final UDP counters](raw/udp.json.gz)
from /proc/net/snmp in all containers show zero receive and send buffer
errors and three NoPorts events over their lifetime (one on node-2 and two
on node-3). There is no timestamp for those events. Every read request is
accounted for by a reply sent (244,590 hit fragments at six per reply plus
225 neighbour replies). This does not measure delivery of each fragment.

## Reproduce

From the repository root, with the [host settings](../../testbed/README.md#more-than-about-30-nodes-on-one-machine)
including a receive backlog of 65,536. Use a fresh testbed. Wait until
startup synchronization has finished. The driver checks this before
publishing. The reference run used the local image below. Rebuild that
revision if needed. New runs generate new DIDs.

```sh
d=experiments/2026-12-16-baseline
python3 "$d/summary.py" "$d/raw" | diff -u "$d/summary.json" -
out=$(mktemp -d)
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image auth-kademlia-testbed:full-bf87ed7
python3 "$d/run.py" "$out/raw"
python3 "$d/summary.py" "$out/raw" > "$out/summary.json"
python3 testbed/testbed.py down
```

The optional per-container UDP snapshot was taken separately after the
driver exited, before teardown. The [summary](summary.json) uses the
driver's own snapshots only.
