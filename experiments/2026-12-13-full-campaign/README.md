# Measurements of 2026-12-13: the whole campaign again

The raw data behind `EXPERIMENTS.md`, section 20: every experiment of
`EXPERIMENTS.md` that runs in Docker, run again on one image built from
`7053285`, 80 commits after the last whole campaign
(`experiments/2026-11-26-adr0007/`, on `9faef5c`, the results to compare
with). It adds the attacks on a replica restarted empty with no node
synchronizing at start (A1, A4 and A5 with `up --no-sync`), written in
`experiments/2026-11-27-join-and-check/` and not run until now: the check
of an empty replica at a later position, under attack, on the code that
fetches each claimed record as soon as it is claimed (`644d205`).

## Image

| Tag | Code |
|---|---|
| `auth-kademlia-testbed:full-7053285` | branch `feat/merkle-committed-rotation-keys` at `7053285`, built by `build.sh` from a clean clone of that commit, labelled with it |

`build.log` is the build's output. The lock file, not tracked, is that of
the working tree (SHA-256 `af495fbc…124f`); the node binary's SHA-256 is
`a6a7a4b2…acb`, the attacker's `81efc19d…7d6`. The drivers (`testbed/*.py`)
are those of `7053285`, as `runner.log` records.

All sign records with ML-DSA-65 and use 256-bit ids; the signature cache is
off. Host limits as `testbed/README.md` requires, with a receive backlog of
65536 (`EXPERIMENTS.md`, section 19): `run_experiments.sh` refuses others.

## Runs

| Folder | What ran |
|---|---|
| `pilot/` | Every step with 2 rounds (4 under loss), 60 s of churn and one round per count of lost replicas, to find a step that fails: 143 steps, 17:10 to 17:37. Counted nowhere |
| `full/` | `compare`, `attacks`, then `check` up to `check-k20-wan-eu-liars18`: 107 steps, 17:38 to 19:27, when the run stopped |
| `full-2/` | `check` again from its start, then `sync`, `outage` and `data`: 66 steps, 19:29 to 21:07 |

Every step exited 0, the host dropped no datagram, and no node logged an
error or a panic.

**The stop.** The run stops on drops at a node's UDP receive buffer, except
while an attacker's container runs: what it sends is part of what is
measured. In `check-k20-wan-eu-liars18`, 18 of the 19 replicas lie in
`FindHash` and the restarted replica is empty, so it fetches the 18
records they claim at once. In three of 20 rounds the restarted replica
(node-104, node-121, node-56) dropped 6 datagrams after its restart, and
the step counted 10 resends. Every round was correct. The log counts 12
drops, not 18: a node restarted during a step starts its counter again,
and only drops beyond those it had before the step are counted, so in a
network where nodes dropped datagrams earlier (here under the burst) the
count is a lower bound. The rule was then changed to treat nodes that lie
(`--liars`) as an attacker, and the rest ran in `full-2/`; the network of
`full/` was left up, its logs read (`check-k20-wan-eu-logs.txt.gz`, no error
or panic) and its UDP counters kept (`check-k20-wan-eu-udp-at-stop.json.gz`)
before it was taken down. `check` therefore ran twice, the second time
whole; in `full-2/` the same step counted no drop and no resend.

**Drops at the nodes,** all while an adversary acted, counted as above:

| Step | Datagrams | Most at one node |
|---|---|---|
| `attacks-k20-wan-eu-burst` | 5 269 | node-79, 249 |
| `attacks-k20-wan-eu-spoof-guessed`, `-observed` | 80, 37 | node-15, 47; node-50, 37 |
| `check-k20-wan-eu-burst` (`full/`, `full-2/`) | 5 953, 5 155 | node-109, 219; node-65, 328 |
| `check-k20-wan-eu-liars18` (`full/`) | 12 | node-121, 6 |
| `check-k20-wan-eu-spoof-guessed`, `-observed` (`full-2/`) | 40, 149 | node-10, 40; node-114, 149 |
| `reads-wan-eu-outage-reads` | 37 960 | node-1, all of them |

The last ones are the owner's: `measure.py outage` takes it offline with
`docker pause`, so its socket keeps receiving what the others and the
attacker send it, and nobody reads it (`testbed/README.md`). The reads
of that step are those of 2026-11-26.

## Files

The files of every step are compressed (`zcat`), all but `runner.log`. For
each step named `<step>`:

- `<step>.txt.gz`: what the step printed, rounds and summary;
- `<step>.json.gz`: the data of every round, as `testbed/measure.py` or
  `testbed/attack.py` wrote it (only for steps that measure);
- `<network>-logs.txt.gz`: every node's log at the end of the network,
  errors and panics in full, warnings counted
  (`experiments/2026-12-04-lookup-bounds/node_checks.py logs`).

`runner.log` lists the steps in order, with the time each started and
ended, its exit code, the datagrams the host dropped, the drops at the
nodes' UDP receive buffers (marked `under attack` while an adversary
acted), the host's CPU use, load and swap.

Step names:

| Prefix | Network |
|---|---|
| `compare-<profile>` | 127 nodes, `k` = 20, `alpha` = 3, profiles `lan`, `wan-eu`, `wan-atlantic`, and `wan-eu-loss0.5` (WAN Europe with 0.5% loss each way) |
| `attacks-k3-<profile>` | 10 nodes, `k` = 3, every node synchronizing at start |
| `attacks-k20-wan-eu` | 127 nodes, `k` = 20, WAN Europe, every node synchronizing at start |
| `check-k3-<profile>` | 10 nodes, `k` = 3, no node synchronizing at start (`up --no-sync`) |
| `check-k20-wan-eu` | 127 nodes, `k` = 20, WAN Europe, no node synchronizing at start |
| `sync-wan-eu`, `sync-k3-wan-eu` | 127 nodes with `k` = 20 and 10 nodes with `k` = 3, WAN Europe: S1 |
| `outage-wan-eu` | 127 nodes, `k` = 20, WAN Europe: L2 |
| `reads-wan-eu` | 130 nodes, `k` = 20, WAN Europe, a persistent attacker: L3 |
| `data-wan-eu` | 127 nodes, `k` = 20, WAN Europe, every node with its records on disk (`up --data-dir`): D1 |

The suffixes are those of `experiments/2026-11-23-adr0006/README.md` and
`experiments/2026-11-26-adr0007/README.md`. As there,
`reads-wan-eu-attacker-log.txt.gz` keeps the attacker's own lines: the
warning it logs for each unanswered STORE is removed, and counted at the
end of the file.

## Reproduce

From the repository root, with the host limits raised:

```bash
bash experiments/2026-12-13-full-campaign/build.sh
OUT=<new folder> experiments/2026-12-13-full-campaign/run_experiments.sh pilot
OUT=<new folder> experiments/2026-12-13-full-campaign/run_experiments.sh   # or some of: compare attacks check sync outage data
```

The whole campaign takes about three and a half hours. `OUT` must be a
new or empty folder, and no testbed container may be running.
