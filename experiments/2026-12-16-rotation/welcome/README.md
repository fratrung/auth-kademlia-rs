# Welcome sender included in replica placement

16 December 2026. A repeat of [2B](../README.md) with the same 127
node IDs, 63 owners and 64 restarts, using fresh DIDs. The only change
to the protocol was the sender's welcome decision.

## Direct comparison

On identical inputs the old rule would have sent five records and
the corrected rule sent none. In every case the sender knew exactly
20 nodes closer to the key than the candidate, including itself.
The recipients ranked 21st (three cases), 22nd and 24th globally.
No intended placement was excluded. These are five avoided send
decisions. A send to a node already holding the record can be a renewal.

There was no positive welcome transfer in this run. The separate
loopback regression in [welcome.rs](../../../src/protocol/welcome.rs)
observes a STORE to rank 20 and checks that rank 21 receives none.
The test failed before the change. The placement test also checks
sparse tables against the selection rule used by publication.

## Limits of this change

All 1,260 intended copies returned. Startup pulls also installed 130
extra copies across 44 DIDs. The receiver already knew 20 or more
closer nodes in 23 of those cases. All 130 extras were still at V0
after rotation to V1 and owner republication. Every remote GET in the
first sweep returned V1 (6,611/6,611). All 130 local reads on extra
holders returned V0. Explicit repair updated 41/41, holder republication
39/39, and 50/50 untreated copies remained at V0 during observation.
The different documents, contact histories and timing preclude attributing
differences in aggregate stale reads or extra copies between runs to this fix.

## Reproduce the welcome comparison

Use the host settings from [2B](../README.md) with an empty disposable
testbed. This build takes the original 2B reference tree and replaces
only `src/protocol/welcome.rs` with the checkout's version before adding
testbed instrumentation. The measured source has Git blob ID
`81ec5d7ca37319b9763c7448460807f37b722f88`. The two predicates see
the same sorted contacts on each decision. Only the corrected rule can
send. The comparison counts decisions during this run, without simulating
the routing or storage changes the old rule might have caused later.

```sh
d=experiments/2026-12-16-rotation
out=$(mktemp -d)
image=auth-kademlia-testbed:welcome2b-bf87ed7
python3 "$d/instrument.py" "$out/tree" --welcome
docker build -t "$image" -f "$out/tree/testbed/Dockerfile" "$out/tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
python3 -B "$d/prepare.py" "$out/raw" --welcome
python3 -B "$d/rotate.py" "$out/raw"
python3 -B "$d/audit.py" "$out/raw"
python3 -B "$d/decisions.py" "$out/raw" > "$out/decisions.csv"
python3 -B "$d/summary.py" "$out/raw" > "$out/summary.json"
python3 testbed/testbed.py down
```

The [summary](summary.json) can be regenerated offline with
`python3 -B "$d/summary.py" "$d/welcome/raw"`. The [decision log](decisions.csv)
requires the running containers. It records rows where at least one
rule would send. Both counts of closer nodes include the sender when
it is closer than the recipient. The global count uses all 127 IDs.
