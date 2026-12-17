# Which contacts are available to a restarting replica?

15 December 2026. [Rust model](../../examples/routing_comparison.rs) using
the node crawl in this checkout (base `df60a92`).
[Per-trial results](runs.jsonl.gz) and [full breakdown](summary.csv).

## Decision

Keep the current routing table. For small replication factors test the
CPL refresh before the first pull on real nodes. Keep the existing join
for the Python and Docker default of `k = 20`. In the main sample every
policy picked the same ten neighbours on each of 1,280 restarts at that
setting. A wider refresh more than doubled mean join traffic. To improve
recovery there, test whom the pull asks, including whether the second
pass can reach a different holder.

The priority here is reaching the last current copy while keeping join
traffic low. A device with a hard memory limit could favour D. Actual
resident memory, eviction on failure and recovery under churn need a
separate test before changing the table.

## What changes

The common prefix length (CPL) is the number of leading bits shared by
two ids. CPL 0 covers the opposite half of the id space, CPL 1 the
opposite quarter inside the local half, and so on. The exact XOR order
within each range still matters. All four policies use that order.

| Policy | Routing table | Refresh targets after looking up the joining id |
|---|---|---|
| A | Current table, split on a full local bucket or a depth not divisible by five | One per physical bucket outside the local bucket |
| B | Same as A | One per exact CPL below the largest CPL of a known primary contact |
| C | 256 fixed buckets, one per CPL, up to k primary contacts each | Same rule as B |
| D | One final bucket covering all remaining CPLs, split it as it fills | Same rule as B |

B can search inside the local bucket when it spans several distance
bands. C and D model the bucket layout of Rust and Go libp2p respectively.
Both use the same simplified admission rule here. With live peers and
insertions only, each keeps the first k contacts in each band. While D
groups bands, the group can hold every contact in it. It splits before
rejecting an insertion into a full final bucket. The example tests
this equivalence and caches one shared established view for C and D.
Joining tables are built separately. This comparison says nothing about
the performance of either library's full implementation.

## Main results

Every row within a given k uses the same restart cases and the same
128 sampled keys per case. The first percentage is the fraction of keys
with at least one other holder among the neighbours chosen for the pull.
The second is the probability of choosing the only up-to-date holder if
it is uniformly distributed among the other k − 1 holders. All peers
remain reachable in both calculations. These are opportunities to fetch
a record. No records are transferred.

| k | Policy | All copies current | One current copy | Join requests | Join KiB | Join p95 ms | Ordinary lookup requests | Warm table KiB |
|---:|:---|---:|---:|---:|---:|---:|---:|---:|
| 3 | A | 97.91% | 92.27% | 52.5 | 13.59 | 247 | 6.50 | 8.60 |
| 3 | B | 99.73% | 98.71% | 62.1 | 16.18 | 247 | 6.43 | 8.60 |
| 3 | C | 99.81% | 97.93% | 67.3 | 17.58 | 281 | 7.32 | 10.31 |
| 3 | D | 99.81% | 97.93% | 67.3 | 17.58 | 281 | 7.32 | 2.56 |
| 5 | A | 98.91% | 89.98% | 54.4 | 19.50 | 248 | 7.73 | 10.96 |
| 5 | B | 99.77% | 98.03% | 73.0 | 26.40 | 248 | 7.64 | 10.96 |
| 5 | C | 99.79% | 97.27% | 76.7 | 27.81 | 275 | 8.11 | 11.50 |
| 5 | D | 99.79% | 97.27% | 76.7 | 27.81 | 275 | 8.11 | 3.72 |
| 20 | A | 99.83% | 40.75% | 99.1 | 111.88 | 242 | 21.85 | 28.12 |
| 20 | B | 99.83% | 40.75% | 219.4 | 251.03 | 242 | 21.72 | 28.12 |
| 20 | C | 99.83% | 40.75% | 220.5 | 252.28 | 257 | 21.86 | 19.70 |
| 20 | D | 99.83% | 40.75% | 220.5 | 252.28 | 257 | 21.86 | 11.89 |

- Relative to A, B raised single-copy coverage by 6.44 percentage points
  at k = 3 and 8.05 at k = 5, with mean join bytes up 19% and 35%.
  The paired differences were positive in all 32 seed groups for each k.
  Approximate 95% intervals are 5.76–7.12 and 7.44–8.66 points. The
  gains over D were smaller, 0.77 ± 0.29 and 0.76 ± 0.19 points.
  With every copy current, C and D had slightly fewer misses than B.
- At k = 20 the pull asks ten peers. Even with perfect discovery, if
  only one of 19 other replicas has fresh data, the best possible result
  under the uniform assumption is 10/19 (52.63%). Some of those ten
  peers hold no copy of a particular key. With B every sampled key had
  another holder in the table, yet the chosen ten missed 282 of 163,840
  keys even with all copies current.
- Every ordinary lookup found the exact global top k among other nodes
  and no crawl hit a limit. The current table can retain more distant
  contacts. At 10,000 nodes and k = 3 the warm table averaged 79 primary
  contacts with B and 37 with D. The ordinary lookup took 9.80 and 11.64
  requests respectively. The wider table costs memory. At 10,000 and
  k = 20 the warm estimates were 58.51 KiB for A/B, 29.38 for C and
  21.71 for D.
- With fewer prior encounters (the `prior=1` sensitivity series), the
  single-copy results for A/B/D were 93.39/98.75/97.93% at k = 3 and
  90.09/98.17/97.68% at k = 5. At k = 20 they again agreed (41.28%).
  This series includes only 127, 1,000 and 10,000 nodes.

## Why node-7 matters

In a separate control, node-10 restarts with the ten S1 ids, seeds 1–3,
k = 3 and the same established tables for 128 different sets of refresh
targets. Repeat those targets with a new set of peer round trips on each
trial. Count replies processed from node-7 and whether it is chosen for
the first pull.

| Policy | Replied, fixed RTT | Chosen, fixed RTT | Replied, varied RTT | Chosen, varied RTT |
|:---|---:|---:|---:|---:|
| A | 0 | 0 | 0 | 0 |
| B | 98 | 98 | 98 | 98 |
| C | 98 | 0 | 98 | 30 |
| D | 98 | 0 | 98 | 30 |

After the self lookup, A has a local bucket of depth one. B also looks
up a target with CPL 1. Nodes 1, 4, 6 and 7 share that band. C and D
have three places there. With fixed delays, 1 and 4 are already known
and 6 answers earlier than 7. A reply can therefore be processed
without leaving a contact the pull can use. With B a full bucket at
that depth can split. B still misses node-7 on 30 target sets.

The [Linux loopback control](../../tests/s1_join.rs) on this checkout
found node-7 in 0/20 starts after each of three bootstraps. The separate
series went from 0/20 to 13/20 with one extra local lookup after the
initial pull. That control uses live sockets and the existing protocol.
It measures discovery only. Neither control reconstructs the exact
routing tables of S1 round 8.

## Method and limits

- 32 seeds for each of 10, 30, 127, 500, 1,000 and 10,000 nodes, with
  k = 3, 5 and 20 where k < N. Alpha is 3. Seed nodes 1–3 answer.
  Nodes 4–11 (4–10 at N = 10) restart independently with their original
  ids, unique IPv4 addresses and empty tables. The main series has
  1,504 restarts per policy for each small k and 1,280 for k = 20.
  The sensitivity series adds 768 for each k. The S1 controls are
  separate. The archive has 27,392 trial rows altogether.
- Established peers have seen up to 3k uniformly sampled peers per CPL
  (up to k in the sensitivity series), in the same shuffled order across
  policies. This includes the restarting node where sampled. Peer views
  stay fixed. Responses exclude the requester and target. This assumes
  good prior contact across bands and omits the process of growing a
  network, churn, concurrent joins, failures and lies.
- The model runs the repository's `NodeSpiderCrawl` with a paused Tokio
  clock. Peer delays are 12–36 ms. The self lookup precedes concurrent
  refreshes from the same snapshot. Identical ranges get identical
  random suffixes. A separate random lookup follows the join. Time
  excludes CPU, packet contention and queues. Parallel requests can
  raise traffic considerably with little change in simulated time.
- Key hashes are sampled uniformly conditional on the restarting node
  belonging to the global XOR top k. Placement is ideal. The first
  pull chooses from the self lookup result and primary contacts as in
  ADR 0007. `copies` counts all other holders chosen across the 128 keys.
  Divide by 128 × (k − 1) for the single-copy metric. `from_table`
  counts keys with at least one other holder in the primary table.
  No list pagination, signature verification, writes or retries run.
- Request counts and bytes cover the three seed pings, self lookup and
  refreshes. Each sent request is charged with its full response, even
  if the crawl stops waiting. Include bincode and KADF, exclude IP/UDP,
  probes of full buckets, background work and the pull. Ordinary query
  metrics are separate. S1's testbed counters have a different scope.
- `cold` is the table just after the join. `warm` is a separate table
  built from prior encounters. Memory is an illustrative Rust estimate.
  Count one KBucket header per tree bucket or one VecDeque header per
  band slot, plus Node size and 15 address bytes per contact. Include
  the tree's bounded overflow (up to 5k per bucket). The band models
  have no reserve. Allocator slack, health maps and tasks are excluded.
  The counts and layout assumptions matter more than the absolute KiB.
- Pooled rows weight each restart equally. The paired comparison groups
  matched differences across sizes and restarts by seed. It reports a
  Student t interval over the 32 group means. Repeated keys and contacts
  within a topology share the same tables. The intervals describe this
  sampling model only.

## Reproduce from the repository root

Use the default target directory and Python 3 with its standard library.
This checkout used rand 0.8.6, Tokio 1.52.1, primitive-types 0.12.2
and bincode 1.3.3 on x86-64 Linux. The repository ignores Cargo.lock.
Changes to random sampling, scheduling or type sizes can change the CSV.
The runner requires a fresh output
path. Seed zero runs only the two S1 controls. Seeds 1–32 each run
the full size grid. The verifier checks the grid and C/D agreement.

```sh
cargo test --example routing_comparison
cargo build --release --example routing_comparison
d=experiments/2026-12-15-routing
out=$(mktemp -d)
python3 "$d/run.py" "$out/runs.jsonl.gz" --workers 6
python3 "$d/summary.py" "$out/runs.jsonl.gz" > "$out/summary.csv"
diff -u "$d/summary.csv" "$out/summary.csv"
cargo test --features testbed --test s1_join -- --nocapture
```

The loopback check draws new targets and is independent of the CSV.
For analysis alone, run `python3 "$d/summary.py" "$d/runs.jsonl.gz"`.
