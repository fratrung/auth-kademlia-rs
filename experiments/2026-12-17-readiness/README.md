# 2F · From container start to a remote read and full local placement

17 December 2026. [Summary](summary.json) and [36 restarts](raw/).
The isolated build compares ordinary pulling with an active experimental
filter on an empty recipient. After ListKeys it runs up to three node
lookups concurrently, with 350 ms per key and a shared two-second budget.
Only an exclusion by a completed lookup removes a candidate. Unknown
decisions keep the usual fetch. There is no 2D barrier. This build uses
the 2D diagnostic output to filter the queue. It is specific to empty
restarts and does not implement a production policy for existing records.

## Results

Times in ms from immediately before docker start, including container
startup. Each cell gives the mean and observed maximum. Each row uses
the same receivers, probes and documents as its counterpart.

| Network and mode | Restarts | PONG | Bootstrap returned | Remote GET complete | All expected records observed |
|---|---:|---:|---:|---:|---:|
| Healthy, ordinary | 12 | 227 / 250 | 393 / 418 | 416 / 434 | 486 / 540 |
| Healthy, filtered | 12 | 234 / 258 | 400 / 412 | 422 / 455 | 629 / 701 |
| Peer paused, ordinary | 6 | 234 / 291 | 3286 / 5376 | 3311 / 5391 | 3381 / 5450 |
| Peer paused, filtered | 6 | 226 / 234 | 2865 / 2881 | 2891 / 2924 | 4263 / 4761 |

All 36 first GETs returned the expected remote record before alignment.
The GET itself took 22–25 ms on average by group. All pulls finished
in one pass. These measurements do not cover the retry delay. Bootstrap
precedes filtering, so the shorter observed bootstrap in one degraded
group cannot be credited to the filter. This small sample does not
establish a worst-case bound.

With all peers up, both groups restored 119/119 intended placements.
Five extras were stored without filtering and zero with filtering.
With a suspended peer both groups restored 61/61. Extras relative to
the original 127 IDs fell from four to one. In trial 35 node-71 timed
out on a key ranked 21st globally. Its paused peer was in the top 20,
making node-71 20th among available nodes during the pause. The copy
was outside the original set when the peer resumed. There was no
rotation in this run.

## Method and limitations

The 127 containers share the host clock. A seed sends a ping back
when it receives the bootstrapping node's ping and logs the matching
PONG. This is a demonstrated round trip, not the earliest possible
UDP response. Immediately after bootstrap the node calls GET for a
published DID outside its expected placements and those of the paused
peer. The driver checks the local miss and returned record description.
One successful probe per restart cannot establish availability of
every DID. Probes can themselves influence contact history.

The node polls local presence every two milliseconds plus scheduler
delay. The controller checks stored record descriptions afterwards.
A separate timestamp records when each synchronization pass returns.
Placement is computed independently over all 127 stable IDs. The 63
owners publish once. Each receiver restarts in both modes, alternating
which goes first. The rest of the network retains its history. In the
last 12 trials an owner sharing many placements with the receiver is
paused before restart. Once control is available, the driver resumes
the peer when it observes a completed pass or six seconds have elapsed
since docker start, whichever it observes first. Every measured
pause lasted through the pass. There were no host softnet drops.

## Reproduce

Use the host settings and source prerequisites of the [2D build](../2026-12-17-budget/README.md)
and an empty disposable testbed. The controller stops and starts selected
containers and temporarily pauses one owner in degraded trials.

```sh
set -e
d=experiments/2026-12-17-readiness
out=$(mktemp -d)
image=auth-kademlia-testbed:ready2f
python3 -B "$d/instrument.py" "$out/tree"
docker build -t "$image" -f "$out/tree/testbed/Dockerfile" "$out/tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
sleep 6
python3 -B "$d/run.py" "$out/raw"
python3 -B "$d/evaluate.py" "$out/raw"
python3 testbed/testbed.py down
```

Offline verification uses `python3 -B "$d/evaluate.py" "$d/raw"`.
