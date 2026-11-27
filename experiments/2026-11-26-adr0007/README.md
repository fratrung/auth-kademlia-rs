# Measurements of 2026-11-26: ADR 0007

The raw data behind `EXPERIMENTS.md` for ADR 0007 (a node asks its
neighbours for its records when it starts): every step of
`run_experiments.sh`, run once, one network at a time, on the Docker
testbed (`testbed/`), from 2026-11-26 23:45 to 2026-11-27 02:27. It repeats
the campaign of ADR 0006 (`experiments/2026-11-23-adr0006/`, the results to
compare with), with the steps of its `run_data_dir.sh` in the same folder,
and adds the synchronization of a replica restarted empty with nodes around
it lying in `ListKeys` (S1).

## Image

| Tag | Code |
|---|---|
| `auth-kademlia-testbed:adr0007` | branch `feat/merkle-committed-rotation-keys` at `9faef5c`, built from a clean copy of that commit (`git archive`) |

The drivers (`testbed/*.py`) and `run_experiments.sh` are those of
`8a09f45`, which adds the step with `k` = 3 to `sync_liars` and changes
nothing else.

All sign records with ML-DSA-65 and use 256-bit ids. Host limits raised as
`testbed/README.md` requires (neighbour table 4096/16384/32768, receive
backlog 16384).

## Files

For each step named `<step>`:

- `<step>.txt`: what the step printed, rounds and summary;
- `<step>.json`: the data of every round, as `testbed/measure.py` or
  `testbed/attack.py` wrote it (only for steps that measure).

`runner.log` lists the 106 steps in order, with the time each started and
ended, its exit code, and the datagrams the host dropped during it (the
second column of `/proc/net/softnet_stat`, summed over the CPUs, after minus
before): a step with drops measured the host, not the protocol. Every step
exited 0. One step had drops: `reads-wan-eu-outage-reads` (387), under the
persistent attacker.

Step names:

| Prefix | Network |
|---|---|
| `adr0007-<profile>` | 127 nodes, `k` = 20, `alpha` = 3, profiles `lan`, `wan-eu`, `wan-atlantic`, and `wan-eu-loss0.5` (WAN Europe with 0.5% loss each way) |
| `k3-<profile>` | 10 nodes, `k` = 3, `alpha` = 3 |
| `k20-wan-eu` | 127 nodes, `k` = 20, `alpha` = 3, WAN Europe |
| `sync-wan-eu` | 127 nodes, `k` = 20, WAN Europe: S1 |
| `sync-k3-wan-eu` | 10 nodes, `k` = 3, WAN Europe: S1 |
| `outage-wan-eu` | 127 nodes, `k` = 20, WAN Europe: L2 |
| `reads-wan-eu` | 130 nodes, `k` = 20, WAN Europe, a persistent attacker: L3 |
| `data-wan-eu` | 127 nodes, `k` = 20, WAN Europe, every node with its records on disk (`up --data-dir`): D1 |

The suffixes are those of `experiments/2026-11-23-adr0006/README.md`, and:

| Suffix | Step |
|---|---|
| `liars<N>`, after `sync-` | a replica holding the current position restarts empty, with no rotation after it, and the `N` nodes closest to it, never the owner, lie in `ListKeys` (`measure.py sync --liars N --counters`) |

`reads-wan-eu-attacker-log.txt` keeps the attacker's own lines; the warning
it logs for each unanswered STORE is removed, and counted at the end of the
file, as in the campaign of ADR 0006.

## What the synchronization changed in the steps of ADR 0006

A replica restarted empty now asks its neighbours for its records once it
has looked itself up, and holds them again within about 65 ms in WAN
Europe. Every step that restarts a replica and then acts on it found it
refilled: `victim empty before the update` is 0/20 in `race` and `burst`
(20/20 under ADR 0006), and the restarted replica holds the owner's record
in `restart-control` and `persist` (0/20 under ADR 0006). The rotations of
`update`, `liars<N>` and `spoof-*` therefore replaced a lower position at a
replica that held one, and no empty-replica check ran (`checks in all
rounds: accepted 0`, counted around the rotation only): those steps no
longer test the check of a later position at a restarted replica. The check
still runs in every first publication: in `e2` (about 400 per run, all
`accepted`), and in `liars<N>` and `spoof-*`, where the liars and the
attacker answer it; every one of those publications stored 20 replicas.

## Reproduce

From the repository root, with the host limits raised and the image built
from `9faef5c`:

```bash
git archive 9faef5c | tar -x -C <clean dir>
testbed/testbed.py build --tag auth-kademlia-testbed:adr0007 --context <clean dir>
experiments/2026-11-26-adr0007/run_experiments.sh all   # or: compare, attacks, sync, outage, data
```

It writes to `testbed/.generated/adr0007-runs/`.
