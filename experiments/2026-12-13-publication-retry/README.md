# P1. A second STORE after a receipt

The paired comparison of ADR 0012 on the testbed: `6d4d965` (before)
against its child `1ccb034` (a publication sends the record once more to
a replica that sent a receipt and no answer). The question, setup,
results and reading are in `EXPERIMENTS.md`, section 19.

| File | What it holds |
|---|---|
| `build.sh` | Builds `auth-kademlia-testbed:retry-6d4d965` and `retry-1ccb034`, each labelled with its revision, from `git archive` and the lock file of K1 |
| `run.sh` | Checks both labels and that the node binaries differ, then runs the driver of K1 (`experiments/2026-12-04-lookup-bounds/run_experiments.sh`) on 127 nodes, `crash` alone with 20 publications (`pilot`) or every network with 100 (`full`) |
| `summarize.py` | Checks every round of a run and makes its table |
| `full/` | The campaign of 2026-12-13, 316 steps, compressed but `runner.log` |
| `results.md`, `lookups.md` | Its tables, made by `summarize.py` and by `summarize_testbed.py` of K1 |
| `pilot/`, `pilot.md`, `pilot-lookups.md` | The pilot and its tables |
| `excluded-backlog/` | A first attempt, stopped when the host dropped 4,746 datagrams with its backlog at 16384. Counted nowhere |

The host needs the limits of `testbed/README.md`, with a backlog of
65536: `run.sh` refuses another.

```bash
bash experiments/2026-12-13-publication-retry/build.sh
OUT=<new folder> bash experiments/2026-12-13-publication-retry/run.sh full   # or: pilot
python3 experiments/2026-12-13-publication-retry/summarize.py <new folder>   # --pilot for a pilot
python3 experiments/2026-12-04-lookup-bounds/summarize_testbed.py <new folder>
```
