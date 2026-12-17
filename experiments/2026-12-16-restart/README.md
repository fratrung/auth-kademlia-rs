# Empty restart with the same node ID, 16 December 2026

## Main run

One Docker network with 127 testbed processes on one host. The image
`auth-kademlia-testbed:full-bf87ed7`, k = 20, alpha = 3, three seeds,
unique addresses, WAN Europe (6.8 ms added per direction, no jitter or
loss), in-memory records and normal startup synchronization match the
[stable run](../2026-12-16-baseline/README.md). New DIDs were generated.
The comparison uses the [same network before restart](before.json).
Each node published one 7,024-byte DID document at position zero.
There were no updates, manual pushes or owner republications.

1. Complete all 16,129 reads on the intact network with four readers.
   Check the 20 closest node IDs for each key by exhaustive XOR ordering.
2. Restart all 127 containers one at a time in a fixed shuffled order.
   Each abrupt stop skips Leave. Each process starts without records
   or routing state and with its original ID, address and seeds.
   Other nodes stay live. The later restarts inherit changes made by
   earlier ones. These are successive restarts on a single network.
3. Wait for the startup trace to finish. Snapshot the local storage and
   the source of each copy before the first application GET. Read all 127
   DIDs on this one node, with any missing responsibilities first, then
   snapshot its storage again. Only then restart the next process.
4. Snapshot the entire network. Repeat the original four-reader workload
   on all nodes in the original per-node order and inspect storage again.

The testbed compares DID, seq, signing key fingerprint and record size.
The node verifies records through the regular protocol. The installation
trace is keyed by the hash of the record. A STORE trace identifies its
sender but does not say why the sender issued it.

## What was restored

- Every startup pull asked ten neighbours and finished in one pass.
  All 2,540 expected replicas were present before the application reads.
  Of these, 2,531 arrived through the pull and nine via STORE.
- From the start of the Docker start command to observing a finished
  trace, the median was 621 ms and p95 was 693 ms. These are upper
  observations including container startup, bootstrap, control channel
  setup and polling. They do not isolate the duration of ListKeys.
- The restarted node knew 63.65 live contacts on average before its
  reads and 65.65 after. Storage contents stayed identical on every
  node across its reads. No lookups were cut short or lost from the
  logs. The 45,004 requests charged by the lookup logs match the
  FindValue datagrams sent by those readers.

## Extra copies

There were zero extra copies before restarts. The final simultaneous
snapshot found 743 additional valid copies on 96 nodes across 125 DIDs,
29.25% over the 2,540 target placements. This adds 5,218,832 bytes of
record payload across the network. The mean was 25.85 copies per DID,
the maximum 32. The extra holders ranked 21st through 34th by XOR
distance from the key.

The traces attribute 735 extras to the first pull and eight to STORE.
Of the 743, 404 were fetched or received from an intended holder and
339 from a node already observed with an extra copy after its restart.
The source is the node that supplied the bytes. Other peers may have
listed the same key. The startup list filter
[`should_hold`](../../src/protocol/sync.rs) counts closer contacts
in the responding node's table. It can count fewer than 20 even when
the whole network has 20 or more. The pull accepts verified records
without a separate placement lookup. The traces establish the paths
of the copies. They do not contain the sender's full routing table
at the instant of the decision.

Each extra copy was current during this run. Whether an extra holder
later serves an old version after rotation needs a separate experiment.
The run did not span a daily republication or TTL expiry.

A second sweep with four readers left 750 extras in total, seven more
than the preceding snapshot. The [origin check](additional.json.gz)
attributes all seven to STORE. GET makes no direct storage writes.
Other network activity can cause replication while reads run. No
record was missing from an intended holder in either sweep.

## Reading an identity

| Phase | Correct / attempted | Remote GETs | Remote GET mean / p95 / p99 ms | Mean lookup ms | Mean requests per lookup |
|---|---:|---:|---:|---:|---:|
| Before, four readers | 16,129 / 16,129 | 13,589 | 15.23 / 15.5 / 16.2 | 15.12 | 3.008 |
| Each node just restarted, one reader | 16,129 / 16,129 | 12,846 | 15.70 / 15.8 / 44.2 | 15.62 | 3.503 |
| After all restarts, four readers | 16,129 / 16,129 | 12,845 | 15.79 / 16.7 / 30.2 | 15.69 | 3.003 |

All timings are from the node and exclude Docker control latency.
The first read sweep per restarted node runs before restarting the next
node. It includes a colder routing table and uses one reader at a time.
The two four-reader sweeps match concurrency. The set of remote reads
changes as copies spread. For the 12,846 pairs remote both before and
immediately after restart, mean GET was 15.23 and 15.70 ms respectively.
This is one network and one order of restarts. These observations do
not establish a general latency bound.

No host softnet drops were observed. The final [UDP snapshot](udp.json.gz)
covers only the most recent lifetime of each container network namespace.

## A known DID absent from its own replica

The 127-node run left no missing responsibility for a GET to exercise.
The [separate control](control.json.gz) uses 154 nodes, the same protocol
and network profile, one restart and one published DID. These fixed
node names produce sibling three-bit prefixes with 21 and 19 nodes.
The driver selects a real DID with the twentieth holder outside the
other nineteen holders' prefix and verifies the actual placement on
all nodes. The second generated DID qualified. This is a deliberately
selected case, excluded from every rate above.

Node-99 was twentieth by distance to the DID. The other holders ranked
21 to 39 by distance to node-99. All ten peers asked by its normal
startup pull were among its twenty nearest. The pass completed with
zero keys listed and zero records taken. Once given the DID, node-99
returned the published document in 15.2 ms with three requests.
Two seconds later another GET again used three requests (14.7 ms).
Its storage remained empty after each read. A known DID could be
resolved while the replica stayed incomplete. The experiment does not
test when a subsequent republication will supply the missing copy.

## Reproduce

From the repository root use the [testbed host settings](../../testbed/README.md#more-than-about-30-nodes-on-one-machine)
with a receive backlog of 65,536. Use a fresh, disposable testbed only.
The driver kills and restarts its containers. New DIDs and timings vary.
The initial controls require finished startup pulls and empty stores.
The archived drivers record high-level document descriptions only.

```sh
d=experiments/2026-12-16-restart
b=experiments/2026-12-16-baseline
out=$(mktemp -d)
image=auth-kademlia-testbed:full-bf87ed7
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
python3 "$b/run.py" "$out/before"
python3 "$b/summary.py" "$out/before" > "$out/before.json"
python3 "$d/restart.py" "$out"
python3 "$d/repeat.py" "$out"
python3 "$d/summary.py" "$out" > "$out/summary.json"
python3 testbed/testbed.py down
python3 testbed/testbed.py up --nodes 154 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
python3 "$d/control_case.py" "$out/control.json.gz"
python3 testbed/testbed.py down
```

For offline analysis of the archived data use
`python3 "$d/summary.py" "$d" | diff -u "$d/summary.json" -`.
The [restart trials](trials.json.gz) are the individual JSON checkpoints
combined in chronological order. The per-node UDP snapshot and extra
origin checks were collected separately before teardown using
`/proc/net/snmp` and `ctl NODE sync DID` on the changed pairs.
