# 2B · Extra replicas after key rotation

The [welcome rerun](welcome/README.md) compares both sender decisions
on the same contacts. The results below describe the original run.

16 December 2026. [Summary](summary.json), [one row per extra copy](pairs.csv)
and [raw snapshots](raw/). One run of 127 Docker nodes, k = 20,
alpha = 3, three seeds, 6.8 ms delay each way, no added loss or jitter.
All nodes were honest. Sixty-three publishers remained up to retain
their owner keys. The other 64 restarted one at a time with stable IDs
and empty memory. Each of the 63 DIDs had exactly 20 copies before
restarts. The independent placement check ranks all 127 node IDs by
256-bit XOR distance to each DID key.

## Why the extras appeared

All 64 pulls completed in one pass. All 1,260 expected placements were
present afterwards, plus 114 copies across 35 nodes and 41 DIDs. Each
extra arrived through ListKeys and a fetch. For 24 of those fetches
the source was itself outside the closest 20.

For each installed record the testbed matches the source by record
hash. We joined that source, requester and key to the source's positive
ListKeys decision and the receiver's view just before installation.
There was one matching decision on each side per extra. Counts include
only nodes closer to the key than the requester.

| View | Minimum | Median | Maximum |
|---|---:|---:|---:|
| All node IDs | 20 | 23 | 32 |
| Sender's decision, itself included | 7 | 16 | 19 |
| Receiver's primary contacts | 6 | 15 | 32 |

The sender consistently applied the local rule. Node-64 counted 19
closer nodes when it listed a key for node-81. Node-81 already knew
32, the actual number. In contrast, node-57 counted 17 for a key
offered to node-51. Node-51 knew only 16 of the actual 30. A receiver
checking its own table could identify 30/114 placements as outside
the closest 20. The other 84 could pass that check. This is a snapshot
calculation. Changing admission can also change later lists and sources.

## What applications read

All 63 V1 rotations reported complete. Every intended holder had V1
two seconds after the last update. All 114 extras still held V0.
Each node read each DID once in shuffled order, with four readers.
The testbed compares DID, seq, signing key fingerprint and record size
against the owner's public description. The normal verifier is unchanged.

| GET after rotation | V1 | V0 | Missing |
|---|---:|---:|---:|
| Local on intended holder | 1,260 | 0 | 0 |
| Local on extra holder | 0 | 114 | 0 |
| Remote | 6,624 | 3 | 0 |
| Total | 7,884 | 117 | 0 |

All three remote V0 reads were by node-82 for different DIDs. GET can
serve a valid old position locally or accept the first valid network
answer. A successful signature check alone cannot establish freshness.
No credential acceptance was tested. The observed remote fraction
(3/6,627) is specific to this run and reader order.

Two new extras appeared at V1 during the sweep. The owners then sent
the same V1 bytes again. All 63 republications reported complete and
all 114 old copies remained at V0.

## What repaired the copies

We shuffled the 41 affected DIDs with a fixed seed and assigned whole
DIDs to groups in turn. No DID crossed groups. The following counts are
for the original 114 stale copies at the next snapshot, approximately
six seconds after starting the interventions.

| Action | DIDs | Updated | Still V0 | Median operation |
|---|---:|---:|---:|---:|
| No direct action | 14 | 1/37 | 36 | — |
| Explicit repair | 14 | 41/41 | 0 | 16.0 ms |
| Extra holder republishes | 13 | 36/36 | 0 | 81.45 ms |

The test controller supplied the owner's V1 position and full SHA-256
of the public key in place of a credential. The test command called
Server::repair with the local V0 it read. This requires a trustworthy
expected key. A DID string alone supplies no such expectation.
For each push the extra holder sent V0 to 20 nodes and got 20 Stale
responses. It fetched a higher record and repaired its copy.
The push exercises the republication path explicitly. The automatic
24-hour schedule and TTL expiry were outside this run.

The [audit](raw/audit.gz) found three other V1 installations via STORE.
Each matched a welcome decision by that peer for that key. Two were
the new extras on node-61 and node-71. The third updated node-59 in
the untreated group. All three recipients ranked 21st. In two cases
the source already counted 20 closer nodes including itself.
[replicate_to](../../src/protocol/welcome.rs) compares the new node
to the farthest of k other contacts while the sender itself is closer.
That can admit rank k+1 even with enough information to exclude it.

The last sweep returned V1 in 7,965 reads and V0 in 36, all local to
the untreated group. No remote V0 appeared in that sweep. The readers'
tables, placement and treatments all changed, so this is not a causal
estimate for a single intervention. No host softnet drops or UDP
buffer errors were observed. End-of-run UDP counters include three
NoPorts events and cover each container's latest network namespace.

## Reproduce

Use the repository root, disposable testbed only, and the same
[host settings](../../testbed/README.md#more-than-about-30-nodes-on-one-machine)
as the restart run (receive backlog 65,536). The drivers reuse
[restart.py](../2026-12-16-restart/restart.py). The temporary image
build uses bf87ed7 with a local Cargo.lock and observation code only
in the temporary tree. It logs the two placement counts, adds the
receiver observation and exposes expected and repair over the loopback
control socket. Logging and the extra router read can affect timing.
No production source or wire message was changed. The raw base snapshot
records the exact local image ID. DIDs and timings vary between runs.

```sh
d=experiments/2026-12-16-rotation
out=$(mktemp -d)
image=auth-kademlia-testbed:rotation2b-bf87ed7
python3 "$d/instrument.py" "$out/tree"
docker build -t "$image" -f "$out/tree/testbed/Dockerfile" "$out/tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
python3 -B "$d/prepare.py" "$out/raw"
python3 -B "$d/rotate.py" "$out/raw"
python3 -B "$d/audit.py" "$out/raw"
python3 -B "$d/summary.py" "$out/raw"
python3 testbed/testbed.py down
```

Offline replay of the archived measurements requires only Python.

```sh
python3 -B "$d/summary.py" "$d/raw" | diff -u "$d/summary.json" -
python3 -B "$d/summary.py" "$d/raw" --pairs | diff -u "$d/pairs.csv" -
```
