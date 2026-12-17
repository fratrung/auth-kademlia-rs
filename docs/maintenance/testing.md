# Tests, tools and diagrams

[Contributor guide](../../AGENTS.md) · [Design](../../DESIGN.md) · [Decisions](../adr/README.md)

| File | Role |
|---|---|
| `scripts/dht_node.rs` | Docker entry point (`publisher` / `retriever`) |
| `tests/common/mod.rs` | Helpers shared by the integration tests: `start_node`, record builders, `Chain` |
| `testbed/` | `node.rs`, `attacker.rs`, `did.rs`: the testbed binaries (feature `testbed`); `testbed.py`, `attack.py`, `measure.py`, `test_measure.py`, `s1.py`, `run_s1.py`: drivers and S1 checkpoints (`testbed/README.md`) |

## Build & test
```
cargo build                          # library + dht_node binary
cargo build --bin dht_node           # only the Docker entry point
cargo test                           # all 542 tests on Linux
cargo test --features counters       # 547: also the counters' own tests, and a node that synchronizes once per listen
cargo test --features testbed        # 555 on Linux: also the lie switches, synchronization skip, origins, recovery and join coverage
cargo test test_key_rotation_is_published_with_set  # single test
cargo test --lib retry_tests -- --nocapture  # STORE requests, receipts and copies after a fixed lookup
RUST_LOG=debug cargo test -- --nocapture   # verbose output
python3 testbed/test_measure.py      # the testbed's measurement driver, no Docker
```
ML-DSA, ML-KEM and the protocol's SHA-256 come from `aws-lc-rs` (ADR 0003): its
C code is built by the `cc` crate, so a C compiler is needed (no cmake on Linux
x86-64/AArch64).

## Test suite structure
| File | Count | Notes |
|---|---|---|
| `tests/network_tests.rs` | 20 | Multi-node integration tests (real UDP) |
| `tests/crypto_tests.rs` | 19 | Crypto layer and DID handler |
| `tests/routing_tests.rs` | 22 | Routing table |
| `tests/storage_tests.rs` | 20 | `ForgetfulStorage`, with `insert_if_absent` and `replace_if` |
| `tests/persistence_tests.rs` | 3 | A persistent replica over real UDP: after a power cut, a disk that refuses a write, a restart that a joining node sees |
| `tests/dht_integration.rs` | 1 | Legacy 3-node end-to-end scenario |
| `tests/scenarios/replication.rs` | 1 | Replication to a joining node |
| `tests/scenarios/cache.rs` | 2 | Signature cache hit rate and false caching |
| `tests/scenarios/churn.rs` | 1 | Publisher leaves, record survives for a new joiner |
| `tests/scenarios/worker_pool.rs` | 1 | 40-client burst, all responses delivered |
| `tests/scenarios/crypto.rs` | 4 | Tamper, injection, downgrade, revocation |
| `tests/quorum_tests.rs` | 17 | DID GET without a vote, multi-hop lookup, a gateway's 64 reads, eight at a time, Status List quorum and update, retries, the network check of an empty replica |
| `tests/repair_tests.rs` | 3 | Repair over real UDP |
| `tests/chain_tests.rs` | 8 | Positions of one DID over real UDP: rotations, refusals of `set`, forged and old records at empty replicas |
| `tests/sync_tests.rs` | 4 (5 with `--features counters`) | The synchronization at start, each node at its own loopback address |
| `tests/s1_join.rs` | 1 on Linux with `--features testbed` | Compare repeated bootstrap with an extra lookup for the ten S1 ids |
| `scripts/dht_node.rs` | 2 | Reuse a configured routing id and reject malformed ids |
| `testbed/node.rs` | 1 with `--features testbed` | The synchronization trace and local record on the control socket |
| `src/**` (inline) | 414 | Module tests, including custody, STORE (`src/protocol/acceptance_tests.rs`), lookups (`src/crawling/acceptance_tests.rs`) and placement (`src/protocol/sync/tests/placement.rs`). The counters feature adds 4 tests and testbed adds 6 more. |

All tests run on loopback and in parallel without interference when port
ranges are respected.

## Test port allocation

| Range | Test |
|---|---|
| 5678–5680 | legacy 3-node scenario (`tests/dht_integration.rs`) |
| 15700–15701 | two-node bootstrap |
| 15710–15711 | cross-node set/get |
| 15720–15721 | idempotent SET retry + conflicting value rejection |
| 15730–15732 | key rotation published with `set` |
| 15750 | invalid signature rejection |
| 15760 | unreachable peer |
| 15780–15781, 15885 | rotation rejected on an invalid self-signature (three replicas) |
| 15782–15784 | rotation rejected when signed by a key outside the tree |
| 15787–15789 | scenario: replication to a joining node (A, B, C) |
| 15790 | scenario: signature cache hit rate |
| 15792–15795 | scenario: churn survivability (A seed, B publisher, C stays, D new joiner) |
| 15800–15840 | scenario: worker pool burst (target + 40 clients) |
| 15810–15817 | cache_bench example (Phase 1 + Phase 2 clusters) |
| 15810–15839 | topology_analysis example (30-node cluster) — **do not run simultaneously with cache_bench** |
| 15860–15861 | scenario: tampered payload / algorithm injection rejected |
| 15862–15863, 15886 | scenario: downgrade attack after rotation rejected (three replicas) |
| 15864–15865, 15887 | scenario: revoked key cannot authorise further rotation (three replicas) |
| 15866–15883 | quorum consistency: DID GET and Status List GET |
| 15888–15894 | quorum consistency: iterative multi-hop DID GET |
| 15895–15896 | degraded SET report when one responsible node is at capacity |
| 15897 | valid DID record rejected under the key of another DID |
| 15898–15899, 15901–15903 | shutdown: `stop`, server drop, and cancellation of in-flight replication |
| 15904–15905 | Status List publication under the Python issuer's key |
| 15906–15912 | recovery: outage, late seed, lone node |
| 15913–15923 | DID GET without a vote: single copy, invalid record, dead peer |
| 15924–15927 | publication with a dead peer that others keep reporting |
| 15928–15932 | retry of a publication; a replica that already holds the record |
| 15933–15937 | a rotation that fills empty replicas |
| 15938–15953 | STORE to an empty replica: network check |
| 15954–15985 | positions of one DID (`tests/chain_tests.rs`) |
| 16031–16039 | repair of a served record (`tests/repair_tests.rs`) |
| 16040–16041 | GET below a remembered position (`src/network/read.rs`) |
| 16042–16048 | persistent replica (`tests/persistence_tests.rs`) |
| 16049–16057 | synchronization at start (`tests/sync_tests.rs`), on 127.0.0.1 to 127.0.0.3 |
| 16058–16064 | a node that joins knows nodes far from it (`tests/network_tests.rs`) |
| 16065–16068 | synchronization of a node whose seed is silent (`tests/sync_tests.rs`), on 127.0.0.1 to 127.0.0.3 |
| 16069–16070 | republication within the `k` closest (`tests/network_tests.rs`) |
| 16071 | renewals written by `stop` (`src/network/mod.rs`) |
| 16072–16073 | a second `listen` refused (`src/network/mod.rs`) |
| 16074–16075 | a publication whose one replica is the publisher (`tests/network_tests.rs`) |
| 16076–16078 | a restarted replica pushes its records once it has joined (`src/network/mod.rs`) |
| 16079–16082 | a node that synchronizes once per listen (`tests/sync_tests.rs`, feature `counters`), on 127.0.0.1 to 127.0.0.3 |
| 16083–16084 | a publication whose lookup was cut short (`src/network/publish.rs`) |
| 16085–16091 | a gateway reading 64 DIDs eight at a time from six holders (`tests/quorum_tests.rs`) |
| 16092 | `listen` refused with an `alpha` below 3 (`src/network/mod.rs`) |
| 16095–16097 | another document at the published position (`tests/chain_tests.rs`) |
| 16098–16107 | S1 join coverage (`tests/s1_join.rs`), on 127.0.0.1 to 127.0.0.10 |
| 15900 | resilience test: Node A victim (host-exposed UDP, Docker only) |
| OS-assigned | STORE publication retries with a persistent replica and a relay (`src/network/publish/retry_tests.rs`) |
| OS-assigned | GET, repair and STORE with expired records and mock neighbours (`src/protocol/acceptance_tests.rs`) |

Use unallocated ports **16108+** for new integration tests and record them
in this table. Keep port 15900 reserved for the Docker resilience test.

## Examples
- [Routing comparison](../../experiments/2026-12-15-routing/README.md)
  runs the node crawl on a virtual clock for four routing and refresh
  policies. It opens no sockets. Run its four checks with
  `cargo test --example routing_comparison` and the S1 control with
  `cargo run --release --example routing_comparison -- 0`.
- `examples/cache_bench.rs`: the signature cache, SET throughput with and
  without it, then ML-DSA-65 verification alone
  (`cargo run --release --example cache_bench`).
- `examples/topology_analysis.rs`: 30 nodes, 100 records; placement against
  the globally closest nodes, each node's local top-k against an exhaustive
  oracle, bucket invariants, and a `PASS`/`WARN`/`FAIL` verdict with a
  non-zero exit on failure
  (`cargo run --release --example topology_analysis -- [k alpha] [--verbose]`,
  default `k` = 20, `alpha` = 3). Do not run it with `cache_bench`: their
  ports overlap.

## Docker

### Demo (root `docker-compose.yaml`)
```
docker compose up --build            # 4 containers: seed, peer1, peer2, peer3
docker compose logs -f dht_peer_2   # follow a single container
```
The publisher builds a new DID, publishes position 0 and writes the DID to
`/shared/did` (a temporary file, then a rename) on a tmpfs volume it shares
with the retriever, which waits for it and reads the record. No key or seed is
in `.env` or the compose file (ADR 0005, open point 17). Environment
variables: `NODE_ID` (64 hex digits, fixed per service in the demo),
`NODE_PORT`, `IS_SEED`, `BOOTSTRAP_ADDR`, `ROLE`
(`publisher`|`retriever`), `RETRIEVE_KEY` (a DID to read instead of the file),
`DATA_DIR` (records kept across restarts; in memory without it), `RUST_LOG`.

Every Dockerfile builds on the Debian release it runs on (`bookworm`): the C
code of AWS-LC links against the builder's glibc, and a binary built on a
newer one (`__isoc23_strtol`, glibc 2.38) does not start on
`debian:bookworm-slim`.

### Testbed (`testbed/`)
N nodes in Docker with configurable `k`, `alpha`, seeds and `tc netem`
profiles; `testbed/README.md` has every command, the lie switches, the
attacker's modes and the measurement modes.
```
testbed/testbed.py up --nodes 10 --k 3 --profile wan-eu   # --data-dir, --no-sync
testbed/testbed.py ctl node-3 publish
testbed/testbed.py down
```
The binaries are built only with `--features testbed` (the image enables it).
For S1 use `python3 testbed/run_s1.py` from the revision to measure. It defaults
to the pilot. `testbed/s1.py` keeps atomic round checkpoints and separates
an unsuccessful pull from an invalid measurement. The testbed tracks
installations by record hash. A renewal must preserve the original source.
`up --data-dir` keeps every node's records across restarts; `up --no-sync`
(`Server::skip_synchronization`) keeps a replica restarted empty empty, which
the attacks on a restarted replica (A1, A4, A5 of `EXPERIMENTS.md`) need.
Beyond about 30 nodes the host's `gc_thresh3` and `net.core.netdev_max_backlog`
must be raised first, or nodes cannot send and the host drops datagrams
silently ("More than about 30 nodes on one machine" in `testbed/README.md`).

`EXPERIMENTS.md` holds the experiments that validate the current code, with
their setup and results, and `experiments/<date>-<topic>/` the raw data of
each campaign with the script that ran it; rerun and update them when a
change affects them. `testbed/README.md` keeps the measurements that led to
fixes.

#### S1 events

Any shell agent can wrap the [dedicated S1 runner](../../testbed/README.md#startup-synchronization-s1).
For both phases check the campaign host settings before building. The
runner requires `gc_thresh1/2/3` of 4096, 16384 and 32768 and
`net.core.netdev_max_backlog=65536` even for the pilot.
From the repository root, choose a new output directory for each attempt.

```sh
python3 tools/s1_events.py /tmp/s1-pilot
# After reviewing the pilot, on the same revision
python3 tools/s1_events.py /tmp/s1-full --full
```

Wait for process exit using the shell or the agent's background task
completion notification. Allow enough time for the whole phase. There is
no need to stream logs to the agent. The wrapper writes one JSON object
to stdout and atomically saves it as `event.json` in the output directory.
Another agent can read that file directly. The `directory` field uses a
repository-relative path for runs inside the checkout and an absolute
path elsewhere. Run `python3 tools/test_s1_events.py` to test the wrapper
without Docker.

| Exit | Event | Action |
|---|---|---|
| 0 | `completed` | Review the seven counts in `current` and the two network log reports in `data/`. |
| 1 | `stopped` | Read `reason`, `console.log` and, if present, `data/runner.log`. Check for a testbed left running before retrying. |
| 2 | `review_required` | The runner returned success but the logs, configuration or rounds failed validation. Investigate before continuing. |

With simulated faults a finished pull can leave a replica empty. An empty
baseline, unexpected record, failed write or incomplete counter snapshot
requires review. The wrapper never starts the next phase. If no event
exists, check whether the original process is still running. Setup errors
such as reusing a directory and abrupt process termination can prevent
event creation. Never reuse an earlier attempt's event for a new run.

### Resilience / attack test (`resilience/docker-compose.yaml`)
```
cd resilience
docker compose up --build                         # 120 s attack, Node A capped at 2 cores
DURATION_SECS=300 CONCURRENCY=40 docker compose up --build   # custom intensity
```
Node B floods Node A, which holds 5 records, with valid and invalid SETs and
GETs; see `resilience/README.md`.

## Diagrams (`docs/design/`)
`DESIGN.md` shows each figure as a PNG next to its source, because the
GitHub mobile app does not draw Mermaid blocks. Edit the source, draw it
again, and commit both.

- **Message sequences** (`*.mmd`, Mermaid), with the theme in
  `docs/design/mermaid.json`:
  ```
  cd docs/design && mmdc -c mermaid.json -i store-check.mmd -o store-check.png -b white -s 2
  ```
  A `rect` with a low-opacity colour marks the outcome of a branch:
  `rgba(47, 143, 78, 0.10)` stored, `rgba(201, 138, 27, 0.10)` `Stale` or
  `Conflict`, `rgba(192, 57, 43, 0.07)` refused. A `;` ends a statement, so do
  not use it inside a note or a message. On Ubuntu 23.10+ headless Chrome
  needs `-p` with a puppeteer config holding `{"args": ["--no-sandbox"]}`.
- **Structures** (`*.tex`, TikZ: `key-tree`, `did-creation`, `architecture`)
  share `figure-style.tex` and are built with XeLaTeX, then `pdftoppm`,
  keeping the build files out of the repository:
  ```
  cd docs/design && xelatex -output-directory=/tmp key-tree.tex && pdftoppm -png -r 220 -singlefile /tmp/key-tree.pdf key-tree
  ```
- **Rules** are tables in `DESIGN.md`, not figures.
