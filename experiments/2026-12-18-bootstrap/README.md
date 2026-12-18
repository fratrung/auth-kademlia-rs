# B1 · Where bootstrap waits

18 December 2026. [Summary](summary.json) and [50 restarts](raw/).
The instrumented build uses commit `6b3e7b0` with its ordinary join,
receiver check, synchronization and 2,500 ms RPC deadline.

## Results

Means in milliseconds over ten restarts per row. The three stage
columns measure elapsed time within bootstrap. The last three columns
start at the docker start command and include container startup.

| Paused | Seeds | Own ID | Refresh | Joined | GET done | Aligned |
|---|---:|---:|---:|---:|---:|---:|
| None | 29 | 77 | 95 | 390 | 417 | 613 |
| One seed | 2502 | 330 | 335 | 3351 | 3382 | 3591 |
| One near | 29 | 2556 | 339 | 3111 | 3138 | 3372 |
| One far | 29 | 77 | 343 | 634 | 655 | 854 |
| Three near | 29 | 2576 | 63 | 2851 | 2890 | 3155 |

With all nodes up, listening began at 188 ms and the reverse PONG
arrived at 224 ms on average. The 30 outgoing seed PING calls averaged
28.8 ms each. The ten remote GET calls averaged 26.8 ms.

All timeouts were against paused addresses. In two seed trials the
same address timed out again during FindNode, once during the own-ID
lookup and once during refresh. One near trial timed out in both
lookups. These three bootstraps took 5.1–5.2 s, excluding container
startup. The far peer timed out during refresh in only one trial.
All three near peers timed out within the same own-ID lookup in all
ten trials, with bootstrap averaging 2.67 s. These samples give no
upper bound and the positions differ between near scenarios.

Healthy primary contacts grew from 22.7 to 62.5 on average during
healthy refresh. In the three-peer condition, the primary table
contained 18 or 19 of the nearest 20 online peers after refresh,
compared with 20 in every other condition. The snapshots cannot
establish which IDs were returned by the crawl or known as replacements.
All 50 probes succeeded before observed alignment. All 510 expected
placements were present without extras or retries. No host softnet
drops were observed. Peers resumed after bootstrap, so this does
not test placement under sustained outages.

## Method

The 127-node Docker network uses k = 20, alpha = 3 and wan-eu
(6.8 ms configured one-way delay, no added loss or jitter). The driver
checks exact initial placement for 63 publications. Ten non-seed
receivers each restart with empty storage in five cyclically ordered
conditions. Each pause begins before restart and ends when the driver
sees the control socket after bootstrap. The GET and synchronization
can overlap resumption. Other nodes retain their history between trials.

* Healthy keeps all peers running.
* Seed pauses the second or third seed, alternating by receiver.
* Near pauses one of the first five non-seeds by XOR distance to the receiver.
* Far pauses non-seed rank 30, 39, ..., 111, one per receiver.
* Three pauses non-seed ranks 6 through 8 together.

Each receiver uses the same GET target across conditions, outside
the original placements of the receiver and all its paused peers.
One read per trial checks the returned record and local miss.
Placement uses all 127 stable IDs including temporarily paused peers.
Contact coverage instead compares healthy primary entries with the
nearest 20 active peers while paused nodes are still unavailable.
The snapshots do not change routing. The probes can affect routing.

The driver timestamps immediately before docker start. As in 2F, seed 1
sends an additional PING back upon receiving the bootstrap PING. Its
first observed PONG measures reachability from the start command.
Separately, a monotonic timer around each outgoing call_ping_addr
measures the first RPC including local processing. The three calls
run concurrently. Other timestamps use the shared host wall clock.
Phase boundaries surround seed collection, the lookup for the node's
own ID and the parallel bucket refreshes. Timeout events on the receiver
are grouped by expiration time and checked against paused addresses.
The bootstrap duration includes scheduling synchronization. The
testbed initiates its first GET after bootstrap returns. The alignment
probe samples local presence every 2 ms plus scheduling delay.

## Reproduce

Use the host settings in the [test guide](../../docs/maintenance/testing.md)
and an empty disposable testbed. The driver kills and restarts testbed
containers and temporarily pauses peers. Run from the repository root
with the Cargo.lock used for the Rust build.

```sh
set -e
d=experiments/2026-12-18-bootstrap
out=$(mktemp -d)
image=auth-kademlia-testbed:bootstrap-b1
mkdir "$out/tree"
git archive 6b3e7b0 src testbed Cargo.toml examples scripts tests | tar -x -C "$out/tree"
cp Cargo.lock "$out/tree"
python3 -B "$d/instrument.py" "$out/tree"
docker build -t "$image" -f "$out/tree/testbed/Dockerfile" "$out/tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
sleep 6
python3 -B "$d/run.py" "$out/raw"
python3 -B "$d/evaluate.py" "$out/raw"
python3 testbed/testbed.py down
```

Offline verification uses `python3 -B "$d/evaluate.py" "$d/raw"`.
