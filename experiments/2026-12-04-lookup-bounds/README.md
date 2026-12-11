# Measurements of 2026-12-04 to 2026-12-07: lookups without rounds, within bounds

The raw data behind K1 in `EXPERIMENTS.md` and Open point A of ADR 0008
(`docs/adr/0008-bound-every-lookup.md`). It compares lookups without rounds
(points 4 to 6 of the ADR) with lookups in rounds. Both versions have both
bounds of a lookup, 10 s and 8 × (`k` + `alpha`) requests (points 1 to 3).
There are two parts:
- a simulation in virtual time, with no Docker and no network;
- the Docker testbed.

## Versions

| Name | Code | Lookups |
|---|---|---|
| `before` | `554c71b` | In rounds, within both bounds (`10122ef`), with the storage fix of `554c71b` |
| `now` | `565d4f2` for the simulation, `a35500a` for the testbed | Without rounds: points 4 and 5 in `c3976b2`, point 6 in `97e5a88` and `56760e1` |

The lookup code is the same at `565d4f2` and `a35500a`:
`git diff 565d4f2 a35500a -- src/crawling src/node.rs src/protocol/client.rs src/counters.rs`
is empty.

On the testbed, the `before` image carries the changes that `a35500a`
made outside the lookups, applied to `554c71b` as patches. So the two
images differ only in their lookups.

## Simulation

`lookup_sim.rs` runs the library's own lookups on a network made up in
memory, in virtual time. Its header says what it measures.

- **Script.** `run_sim.sh <work dir> 565d4f2` builds it from a copy of each
  commit and runs it, writing to a new folder (`OUT`). The `before` version
  is built with `--cfg lookup_sim_rounds`.
- **Settings.**
  - Seed 1, 1000 lookups of nodes and 1000 of a value per case.
  - Networks of 100, 300, 1000, 3000 and 10 000 nodes.
  - Each node knows either every other node or `k` per bucket.
  - `k`/`alpha` of 3/3, 5/3, 20/3 and 25/5.
  - Three variants:
    - honest;
    - slow: one node in ten answers after its request is set aside;
    - gone: those same nodes leave after the tables are built.
- **Files.**
  - `sim-554c71b.jsonl`, `sim-565d4f2.jsonl`: one line per case and kind of
    lookup.
  - `sim-runner.log`: when each build and run started and ended.
  - `summarize_sim.py`: makes `sim-summary.md` from the two `.jsonl` files.

Requests are counted by the made-up network, each time a lookup asks a node.
`now` also takes the lookup's own count, the log of `bcbb832`. The two
counts differ in 377 lookups of 240 000 (section 4 of `sim-summary.md`): a
lookup of a value that ends on a hit can count one request it started but
never sent. The testbed counts with the lookup's own count, so its lookups
of a value may show one request too many.

## Testbed

`run_experiments.sh` ran on 2026-12-07 from 14:34 to 15:34. It builds 20
networks, one at a time:
- 5 conditions;
- 2 configurations, `k` = 20 with `alpha` = 3 (`k20a3`) and `k` = 25 with
  `alpha` = 5 (`k25a5`);
- 2 versions, run one after the other, in alternating order.

Every network has 127 nodes, 3 seeds, and node-1 as the owner.

| Condition | Network |
|---|---|
| `lan` | LAN, no delay added |
| `wan` | WAN Europe: 6.8 ms each way, a round trip of 13.6 ms |
| `loss` | WAN Europe with 0.5% loss each way |
| `crash` | As `loss`, with 27 nodes killed without `Leave` 10 s before the first publication. They are the same 27 on every network, never a seed or node-10 (the script lists them, and `runner.log` repeats the list) |
| `cpu` | As `crash`, with every container limited to 0.5 CPU |

Each network runs these steps:
1. It forms, then waits 30 s.
2. In `crash` and `cpu`, the 27 nodes are killed.
3. node-1 publishes 100 new DIDs, one after the other. After each
   publication, every other live node first looks in its own storage, then
   reads the DID. Each node gets one control stream, open for the whole
   step (`measure.py publish --verify-copies --persistent-control`).
4. node-10 reads the 100 DIDs as a gateway, first 16 at once, then 64 at
   once (`measure.py gateway`).

Each node's lookup log starts again before the publications and before
each gateway part. It is taken after each one.

**The run.**
- All 316 steps exited 0.
- The host dropped no datagram.
- No node's UDP receive buffer overflowed, except node-10's in the
  gateway's reads: in 28 of their 40 parts, 6 to 1 373 datagrams.
- The script went on after a drop at any node in the gateway's reads;
  the campaign's data was taken so. It now goes on only after node-10's
  own drops there (`test_run_experiments.sh`). Here no other node
  dropped, so the run would have been the same.
- No node logged an error or a panic.
- The swap stayed at 932 to 935 MiB.
- The host had the limits of `testbed/README.md` (neighbour table 4096,
  16384, 32768; receive backlog 16384). Its CPU is an AMD Ryzen 7 4800H
  (8 cores, 16 threads), and it ran Docker 29.10.1.

### Images

`images-routing.txt` gives each image's id and the revision it was built
from.

| Tag | Code |
|---|---|
| `auth-kademlia-testbed:lookups-before-routing` | `554c71b`, with `baseline-554c71b-control-stream.diff`, `baseline-554c71b-reassembly.diff` and `baseline-554c71b-routing.diff` |
| `auth-kademlia-testbed:lookups-now-routing` | `a35500a`, as committed |

The three patches add what `a35500a` has outside the lookups:
- `control-stream`: the log of lookups (`bcbb832`) and the testbed node's
  control stream (`b8f93a3`).
- `reassembly`: the reassembly bound by bytes (`977a020`).
- `routing`: the depth of a bucket taken from its range (`a35500a`).

Both trees were built with the same `Cargo.lock`,
`control-stream-cargo.lock`. Rust 1.98.1, release build, with the
`testbed` feature, which turns the counters on.

### Files

`testbed/` holds the campaign, one file per step:
`<condition>-<config>-<version>-<step>`. The data files are gzipped
(`.json.gz`); what each step printed is plain text (`.txt`).

- `runner.log`: every step with its start time, then its end:
  - exit code;
  - host drops (second column of `/proc/net/softnet_stat`, summed over the
    CPUs);
  - UDP receive-buffer drops (`RcvbufErrors`) of the nodes running before
    and after the step, and the node with the most;
  - the host's CPU use, load and swap.
- `up`, `settle`, `crash`, `crash-wait`, `down`: what each command printed.
- `cgroups-start`, `cgroups-end` (JSON in `.txt`): each container's
  `cpu.stat`, from `node_checks.py cgroups`.
- `publish.json.gz`: one entry per publication:
  - the outcome, its duration, and the replicas stored and expected;
  - one read per other live node: its outcome, its duration, and whether
    the record came from a local copy;
  - what each other live node found in its own storage once the
    publication had returned.
- `gateway16.json.gz`, `gateway64.json.gz`:
  - node-10's reads: outcome, duration, and whether each came from a local
    copy;
  - the total time;
  - node-10's counters around them.
- `<part>-lookups.json.gz`, for `publish`, `gateway16` and `gateway64`:
  - every lookup each node ended in that part: its kind, how it ended,
    whether it was cut short, the requests it sent, and its duration;
  - the most requests each node kept waiting at one time.
- `<part>-discard.txt`: the take that emptied the lookup logs before the
  part.
- `logs.txt` (JSON in `.txt`): each node's errors and panics in full, and
  its warnings counted by message (`node_checks.py logs`). In runs after
  this campaign's, also the nodes whose log Docker could not give, with its
  message: the run stops there.

`summarize_testbed.py` makes `testbed-summary.md` from `testbed/`. Its
header says what each table holds.

### Reading the data

- **What a read's time covers.** It is the time of `Server::get` inside the
  node: the lookup, then the check of the tree and of the signature. A read
  from a local copy asks no one and is counted apart.
- **The gateway's total time.** `measure.py` starts the reads inside
  node-10's container, as one `ctl get` process per read, in batches of 16
  or 64. Each batch waits for its slowest read before the next one starts.
  So the total also counts:
  - the `docker exec` and the start of 100 processes, most of the total
    in LAN and WAN (100 reads in about 110 ms, while each read took at
    most 23 ms);
  - the slowest read of each batch, which is why 16 at once took longer
    than 64 in WAN.
- **The gateway's signature checks.** The signature cache was off: the
  testbed node turns it on only with `SIG_CACHE=1`, which neither the
  generated Compose file nor the images set. Each read, from a local copy
  too, includes the full ML-DSA-65 verification of the record. The cache
  is an optimization, measured apart.
- **Copies.** A publication's file keeps the replicas that stored the
  record, not those that already held it, and node-1 did not look in its
  own storage. `testbed-summary.md`, section 4, also computes the
  replicas due, the `k` running nodes closest to each DID, from the node
  names, which give the ids. Which replicas node-1 chose, and which
  answered, is not in the data: a publication's report gives counts
  only.
- **node-10's socket drops.** The gateway's reads overflowed node-10's UDP
  receive buffer in both versions. This is the limit in `DESIGN.md`,
  section 13. Every read still found its DID, but resends do not explain
  it: in 8 of the 28 parts with drops node-10 sent no resend. A read asks
  `alpha` nodes at once and ends with the first valid record, so it may
  not have needed the answers lost; the data does not say which were
  lost. The number of drops changes from run to run, and 16 at once was
  not always below 64.
- **The `cpu` condition.** The 0.5 CPU limit stopped the containers in
  0.1% of their CPU periods: it bit only in bursts, such as the
  gateway's 64 reads. A device of the target class was not measured.
- **Percentiles.** They are by the nearest rank, as in `measure.py`. A p99
  over 100 publications is the 99th of them.

### Earlier attempts

`stopped-2026-12-05/` is kept for the record. The script is the same, with
images `lookups-*-stream` (`images-control-stream.txt`); the `now` side of
these images also needed `candidate-565d4f2-control-stream.diff`. It was
stopped by hand during the second network, as its `runner.log` says. On
the first one, node-10 reading 64 DIDs at once lost 15 of 100 reads to a
full reassembly map. That led to `977a020`.

Two checks followed, on `lan` and `cpu` at `k20a3`, and their data is not
kept: the campaign repeats them.
- On 2026-12-06, with the reassembly bound by bytes, the script stopped on
  the first UDP receive-buffer drop, and node-10's 64 reads overflowed its
  socket. It then logged such drops in the gateway's reads, at any node,
  and went on, as in the campaign. It now goes on only after node-10's
  own.
- On 2026-12-07, with the campaign's images, before the campaign.

The first trials, of 2026-12-04, are not kept either.

## Reproduce

From the repository root.

**The simulation.** The work directory, outside the repository, takes about
2 GB per commit. `OUT` names a new folder: the script refuses one that is
not empty, so it cannot write over the files of this one.

```bash
OUT=<new folder> experiments/2026-12-04-lookup-bounds/run_sim.sh <work dir> 565d4f2
python3 experiments/2026-12-04-lookup-bounds/summarize_sim.py \
    <new folder>/sim-554c71b.jsonl <new folder>/sim-565d4f2.jsonl
```

**The images.** Build each from a clean tree, with the shared lockfile:

```bash
E=$PWD/experiments/2026-12-04-lookup-bounds
git worktree add <before> 554c71b
for d in control-stream reassembly routing; do git -C <before> apply $E/baseline-554c71b-$d.diff; done
git worktree add <now> a35500a
cp $E/control-stream-cargo.lock <before>/Cargo.lock
cp $E/control-stream-cargo.lock <now>/Cargo.lock
testbed/testbed.py build --tag auth-kademlia-testbed:lookups-before-routing --context <before>
testbed/testbed.py build --tag auth-kademlia-testbed:lookups-now-routing --context <now>
```

**The campaign**, about 1 hour, with the host limits of `testbed/README.md`
set. `OUT` names a new folder: the script refuses one that is not empty,
so it cannot write over `testbed/`.

```bash
OUT=<new folder> experiments/2026-12-04-lookup-bounds/run_experiments.sh   # or some of: lan wan loss crash cpu
python3 experiments/2026-12-04-lookup-bounds/summarize_testbed.py <new folder>
```

When the script stops on UDP receive-buffer drops or on a measurement
whose data does not reach its folder, that the check of the nodes' logs
fails on a log Docker cannot give, and that the script refuses a run
without a folder of its own, can be checked without Docker:

```bash
experiments/2026-12-04-lookup-bounds/test_run_experiments.sh
```
