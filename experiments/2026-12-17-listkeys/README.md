# 2C · Verifying ListKeys candidates at the receiver

17 December 2026. Same network, restart order and rotation procedure as
[2B with corrected welcome](../2026-12-16-rotation/welcome/README.md).
The 63 DIDs are new. The diagnostic build uses the same reference tree
and welcome source as that run. It preserves the fetch queue, storage
rules and GET behaviour. Actual lookups can change contacts and timing.

## Results

In the [live run](summary.json), all 64 pulls completed on their first
pass and restored 646/646 intended placements on the restarted nodes.
The [lookup results](evaluation.json) matched the global closest 20 for
all 646 keys paired with a receiver. No extra key was offered. All
1,260 placements held V1 after rotation and all 8,001 reads returned V1.
There were zero host drops, zero UDP input errors and three NoPorts.
The mean lookup batch took 330 ms (p95 499 ms), 10.09 lookups and
201.88 outbound FindNode datagrams (16.76 KiB) per restart.

The [replay](replay.json) reproduced the global top 20 for 812/812
historical pairs, keeping 682 intended placements and excluding all
130 extras in the decision log. Mean batch time was 394 ms. The local
view already excluded 120 at the time each lookup started. Earlier
lookups and a fresh topology prevent attributing this to the local
check alone. Neither run tested enforced filtering.

An earlier replay attempt using Docker restart with zero grace time
was discarded. Node 71 exited with status 0 for an undetermined reason.
Node 59 repeatedly waited for its address and [hit both 30 second
deadlines](partial.log.txt). The controller timed out after 60 seconds.
The completed replay used a fresh network and the separate kill and
start operations from 2B. Before applying decisions, test a bounded
verification budget that leaves time for fetches when peers are silent.

## Method

After merging lists, before fetching, the receiver runs a separate
publication-style node lookup for every distinct key in order, one at
a time. The ordinary startup deadline still applies. This scenario uses
empty storage and one pass. The evaluator rejects repeated passes,
missing log rows and duplicate decisions. For each answer it adds the
receiver to the returned contacts and compares the closest 20 with the
global order over all 127 IDs. It checks the receiver's membership
separately. A short result, silence or a cut-short lookup is inconclusive.
A complete result excludes the receiver if 20 responders are closer.

The local count is taken immediately before each lookup. Earlier lookups
may have improved it. It cannot measure a local-only strategy. The
FindNode counters bracket the whole batch and measure UDP payload sent
by the restarting node, excluding replies from peers. Observed restart
time includes container startup, bootstrap, synchronization and control
polling. Historical comparisons use different keys and contact histories.

## Reproduce

Use the host settings from 2B and an empty disposable testbed. From the
repository root, with the same Cargo.lock and welcome source as 2B, run

```sh
set -e
p=experiments/2026-12-16-rotation
d=experiments/2026-12-17-listkeys
out=$(mktemp -d)
image=auth-kademlia-testbed:shadow2c-bf87ed7
python3 -B "$d/instrument.py" "$out/tree"
docker build -t "$image" -f "$out/tree/testbed/Dockerfile" "$out/tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
sleep 6
python3 -B "$p/prepare.py" "$out/raw" --shadow
python3 -B "$p/rotate.py" "$out/raw"
python3 -B "$p/audit.py" "$out/raw"
python3 -B "$d/collect.py" "$out/raw"
python3 testbed/testbed.py down
python3 -B "$p/summary.py" "$out/raw"
python3 -B "$d/evaluate.py" "$out/raw"
```

For offline verification use `"$d/raw"` in the last two commands.

## Replay of 2B decisions

The live run had no erroneous offers. To test exclusion, a second build
replaces only the diagnostic lookup inputs. On a fresh network with
the same 127 node IDs, no published documents and the same restart
order, copy the public keys of the DHT entries held immediately after
each historical restart into that node before restarting it. These are
DHT lookup targets, without document bytes or placement labels. The
script checks that each historical copy came from the first pull. The
evaluator requires the exact same keys in archived storage order.
The replay exercises fresh routing and real FIND_NODE requests. It does
not reconstruct historical routing tables, original list order, rotations
or later effects of suppressing a fetch. The installed extras in the
replay evaluation refer to the archived 2B placements.

After tearing down the preceding network, using the same shell variables

```sh
image=auth-kademlia-testbed:replay2c-bf87ed7
python3 -B "$d/instrument.py" "$out/replay-tree" --replay
docker build -t "$image" -f "$out/replay-tree/testbed/Dockerfile" "$out/replay-tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
sleep 6
python3 -B "$d/replay.py" "$out/replay"
python3 -B "$d/collect.py" "$out/replay"
python3 -B "$d/evaluate.py" "$out/replay"
python3 testbed/testbed.py down
```

Use `python3 -B "$d/evaluate.py" "$d/replay"` for offline verification.
