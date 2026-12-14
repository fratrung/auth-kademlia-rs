# auth-kademlia-rs

Rust Kademlia DHT for `did:iiot` on multicore ARM edge nodes. A DID commits
to its initial document and a Merkle tree of rotation keys. Each replica
can verify any position independently. Python handles provisioning and
orchestration through the optional PyO3 binding.

## Before editing

Read the relevant guide below for its module map, invariants and regression
tests. Paths in the guides are relative to the repository root. Load only
the sections needed for the task.

| Area | Start in | Guide |
|---|---|---|
| DID format, ML-DSA, ML-KEM, custody, Python | `src/auth_handler/`, `src/crypto/`, `src/custody/`, `src/py_bindings.rs` | [Records and keys](docs/maintenance/records.md) |
| SET, STORE, GET, repair, Status List | `src/network/`, `src/protocol/store_check.rs`, `src/auth_handler/rules.rs` | [Publication and reads](docs/maintenance/publication.md) |
| Storage, expiry, markers, durable writes, clock | `src/storage.rs`, `src/storage/writer.rs`, `src/durable.rs`, `src/clock.rs` | [Persistence](docs/maintenance/storage.md) |
| Lookup, join, routing, recovery, startup sync | `src/crawling/`, `src/routing.rs`, `src/node.rs`, `src/protocol/sync.rs` | [Routing and replication](docs/maintenance/routing.md) |
| Tokio, UDP, RPCs, fragments, retries, counters | `src/protocol/`, `src/fragmentation.rs`, `src/retransmit.rs` | [Transport and concurrency](docs/maintenance/transport.md) |
| Test ports, examples, Docker, experiments, diagrams | `tests/`, `testbed/`, `docs/design/` | [Testing and tooling](docs/maintenance/testing.md) |

Use [DESIGN.md](DESIGN.md) for the architecture and known limits, the
[ADR index](docs/adr/README.md) for decisions and amendments, and
[EXPERIMENTS.md](EXPERIMENTS.md) for measurements.

- Ask the user before introducing a tool, library, service or downloaded
  test data they have not named and the repository does not already use.
  Explain what it is and why it is needed.
- Never put `Claude-Session:` or other agent session links in commits,
  pull requests, code or docs. This overrides automatic attribution.

## Build and test

`aws-lc-rs` needs a C compiler. Run from the repository root.

```sh
cargo build
cargo test --lib retry_tests -- --nocapture
cargo test                              # Linux suite
cargo test --features counters          # instrumentation
cargo test --features testbed           # includes counters
python3 testbed/test_measure.py         # driver tests without Docker
cargo check --features python --lib     # optional PyO3 binding
```

- Run suites sharing loopback ports sequentially. For new integration
  tests allocate unused ports from 16098 up and update the
  [port table](docs/maintenance/testing.md#test-port-allocation). Reserve 15900
  for Docker. Never run `cache_bench` and `topology_analysis` together.
- Keep `python` disabled in Rust-only deployments. Release the GIL for
  crypto, key-file I/O and async work. Return binary data as Python `bytes`.
- For S1 run `python3 tools/s1_events.py NEW_DIR` as a blocking or background
  shell task. Wait for exit and read `NEW_DIR/event.json` once. After a
  successful pilot and log review, use `--full` in a fresh directory.
  See [S1 events](docs/maintenance/testing.md#s1-events).

## Cross-module invariants

- Validate DID binding and canonical form before the signature cache.
  Accept only ML-DSA-65. Adding another record algorithm needs a new ADR.
  Verify the Status List against the current `issuer.bin` without caching.
- Order DID records by `seq` alone. Never add an `updated` timestamp.
  Sign each position once and retry the saved bytes. Never expose private
  keys, seeds or unreleased activation codes. Keep ML-KEM keys ephemeral.
- Only a verified higher position replaces a live DID record. Identical
  bytes renew it. TTL expiry is the only removal mechanism. Keep the final
  marker and digest check atomic with the write, including before pruning.
- An empty replica checks the network before STORE. Silence or an unproven
  claim cannot veto a valid record. Invalid STOREs must not change routing.
  A publisher verifies refusals, including its own live disk-only copy.
- DID GET returns the first valid copy, makes no writes and proves no
  freshness. Use explicit repair. Status List reads require a quorum.
- Persistent writes serialize per key. Release shards before I/O, never
  treat a writer timeout as a miss, and acknowledge only durable bytes.
  Verify UTC before opening persistent storage or file custody.
- Preserve full 256-bit XOR distances (`U256`), bounded lookups, transfer
  limits and backpressure. Review memory budgets before increasing
  `MAX_MESSAGE_SIZE`. Append RPC variants and update message counters.
  Preserve `MIN_ALPHA = 3` and the one-retry limit after a STORE receipt
  with no final answer.
- The caller builds Tokio with blocking threads capped to available cores.
  Never use `#[tokio::main]` for a `Server` host. Use `spawn_task` for
  protocol tasks except lookup and fetch tasks in owner-managed `JoinSet`s.
- Never hold a mutex across `.await` or stop polling a future that might
  need the router while awaiting that router. Do not add `unwrap()` calls
  in network and protocol paths. Propagate errors or log and return.

## Documentation and handoff

- Record user-visible changes under Unreleased in [CHANGELOG.md](CHANGELOG.md).
  Mark API or wire changes as breaking. Update the [integration guide](docs/integration.md)
  for Python API, record format or owner responsibilities.
- Regenerate changed diagrams and commit both source and PNG. Rerun affected
  experiments and update their results. Keep detailed maintenance rules in
  the relevant guide so this file stays short.
- Before an imminent `/compact`, write `RESUME_BEFORE_COMPACT.md` at the
  repository root, at most 60 lines. Include the current task in one
  sentence, pending commits, PRs, commands and questions, non-obvious
  decisions and reasons, changed files (one per line), and known blockers.
  Delete it once the first message of the new session confirms recovery.
