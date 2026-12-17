# 2D · Bounding the receiver's verification work

17 December 2026. A diagnostic build for the [2C](../2026-12-17-listkeys/README.md)
network. The 127 honest Docker nodes use k = 20, alpha = 3 and wan-eu.
The same 63 owners publish fresh documents. We check all initial placements
against XOR order and reuse the documents across modes. Six non-owner
nodes with the most extra placements in the archived welcome run restart
one at a time with empty storage. This targeted sample tests failure
handling and does not estimate an incidence rate.

## Results

The [60 restarts](raw/) completed in one pass each, with no host drops.
All modes restored all intended records. In each six-restart group of
the first two scenarios, 65 intended and three extra records were
listed and installed. Decisions in the [summary](summary.json) are
observations only. Each time below is the mean spent on verification
per restart, rounded to milliseconds.

| Mode | Healthy | Silent peer | Unknown with silence | Extras identified with silence |
|---|---:|---:|---:|---:|
| Current | 0 ms | 0 ms | No check | No check |
| Serial | 380 ms | 1,961 ms | 65/68 | 0/3 |
| Parallel | 151 ms | 1,405 ms | 64/68 | 1/3 |
| Hybrid | 144 ms | 1,354 ms | 62/68 | 3/3 |

With healthy peers all three checks classified every live candidate
correctly. Hybrid sent 217 FindNode requests (18 KiB) per restart on
average. With silence all 62 unknown hybrid decisions involved intended
records. A rule requiring positive confirmation would have withheld
those fetches. From release through completion, hybrid averaged 244 ms
with healthy contacts and 2,282 ms with silence, against 100 and 928 ms
for the baseline. The longest serial batch ran 2,002 ms including
scheduling and bookkeeping. The budget limits waiting on lookups.

In the mixed probe, both modes identified all 38 historical extras
and kept all 54 intended historical records. Hybrid skipped 35 of
157 lookups (22%), leaving 122. The historical probes benefited from
preceding live lookups. The live healthy sample alone saved 3/68 (4%).
No wrong definitive decision occurred. A local count based on stale
or unreachable contacts still needs testing against changing membership.
Unknown decisions should retain the ordinary verified fetch path. This
preserves availability but can still admit extra copies.

## Design

After ListKeys, the controller releases the receiver to run one of four
modes before the usual fetches. The baseline does no verification.
Serial runs one lookup at a time, parallel runs up to three, and hybrid
first checks whether the current routing table already contains 20 closer
contacts before using a parallel lookup slot for network work. Each
lookup has 350 ms and the entire batch has two seconds. These are pilot
settings for this latency profile. They leave room for fetching within
the normal 30 second pass. They do not bound how much traffic another
deployment could generate. The ordinary lookup request limits still apply.

All modes leave fetches enabled. We observe storage and the actual pass
outcome. A timeout, exhausted budget, short or truncated result or silent
responder means unknown. The local heuristic can include stale contacts.
The experiment compares every decision to the static global XOR order.
It cannot establish that an exclusion is safe during changes in membership.

The silent trials pause the owner sharing the most intended placements
with the receiver after listing, through completion of the first pass.
The controller always requests unpause in a finally block. Both lookup
and fetch requests can be affected. Healthy trials run without a pause.
Mixed trials additionally probe the archived 2B keys for each receiver
after its live candidates, without adding them to the fetch queue. These
extra probes test exclusion with real routing and warm contacts. They
are not actual offers or transfers of historical documents.

Each mode uses the same receivers and the same peer for a given receiver.
The starting mode rotates between receivers. Other nodes retain contact
history. Lookup traffic is measured as FindNode UDP payload sent by the
receiver during the batch, without peer replies. Release-to-completion
includes polling and fetches, excluding bootstrap, listing and the
controller's synchronization barrier. Each elapsed time starts just after
the controller command returns. Storage is checked against published
records before retaining only the list of DIDs.

## Reproduction

Use an empty disposable testbed and the host settings, Cargo.lock and
welcome source from 2C. The script kills and starts the selected testbed
containers and temporarily pauses the designated peer.

```sh
set -e
d=experiments/2026-12-17-budget
out=$(mktemp -d)
image=auth-kademlia-testbed:budget2d
python3 -B "$d/instrument.py" "$out/tree"
docker build -t "$image" -f "$out/tree/testbed/Dockerfile" "$out/tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
sleep 6
python3 -B "$d/run.py" "$out/raw"
python3 -B "$d/evaluate.py" "$out/raw"
python3 testbed/testbed.py down
```

For offline verification use `python3 -B "$d/evaluate.py" "$d/raw"`.
