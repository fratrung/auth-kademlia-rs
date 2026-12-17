# 2E · A closer contact leaves after join

17 December 2026. [Summary](summary.json) and [48 diagnostic probes](raw/).
We used the [2D image](../2026-12-17-budget/README.md) with 127 honest
nodes on wan-eu, k = 20 and alpha = 3. No documents were published.
We replayed lookup targets from the archived 2B extra copies. Eight
receiver/key pairs started at rank 21 and four at rank 22.

Each pair was tested after four separate restarts. Two were controls
with everyone online. In the other two, a closer peer left after
listing and remained out through the decision. For each membership
we tested the initial post-join table and a table warmed by a GET
for the absent document before departure. The stopped contact was
restored after each trial. The oracle counts only running nodes.
The local count precedes the 350 ms lookup. Both are observed on the
same probe. The lookup ran even when local counting would have excluded
the receiver. No host drops were recorded.

| Starting rank | After departure | Probes | Local exclusions | Lookup timeouts |
|---|---|---:|---:|---:|
| 21 | 20, cold | 8 | 4 | 8 |
| 21 | 20, warm | 8 | 8 | 8 |
| 22 | 21, cold | 4 | 2 | 4 |
| 22 | 21, warm | 4 | 4 | 4 |

All 24 controls returned an exclusion by lookup. After departure the
local rule would wrongly exclude 12/16 intended placements. Falling
back to the ordinary fetch on timeout would preserve all 16 candidates
and allow eight extras. This tests decisions only. The probe supplies
the key regardless of what ListKeys would actually announce. It measures
neither successful transfers nor how often departures occur. A silent
contact can also be temporarily unavailable. The receiver cannot infer
permanent departure from the timeout.

## Reproduce

Build the 2D image as documented there, using its host prerequisites
and an empty disposable testbed. The driver stops and restarts testbed
containers only.

```sh
set -e
d=experiments/2026-12-17-churn
out=$(mktemp -d)
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image auth-kademlia-testbed:budget2d
sleep 6
python3 -B "$d/run.py" "$out/raw"
python3 -B "$d/evaluate.py" "$out/raw"
python3 testbed/testbed.py down
```

Offline verification uses `python3 -B "$d/evaluate.py" "$d/raw"`.
