# AGENTS.md — auth-kademlia-rs

## What this is
Kademlia DHT in Rust with **authenticated records**: every stored value is a
self-signed DID Document (post-quantum: an ML-DSA-65 signature, FIPS 204;
ADR 0003). A DID is the hash of a genesis that commits its first document and
the root of a Merkle tree of 64 rotation keys (ADR 0006): a record carries the
path of its key, so every node checks it against the DID alone, at any
position, with no earlier record. Nodes accept a record only if its key is the
tree's at its position and its signature is valid. Records have no explicit
delete operation and are removed only by TTL expiry.

**Target platform**: edge/embedded nodes (ARM multi-core, low per-core
frequency) for the `did:iiot` method. ML-DSA-65 verification is CPU-bound, so
the PyO3 binding releases the GIL before entering Rust and all cores verify in
parallel. Application logic (provisioning, REST APIs, orchestration) stays in
Python.

`DESIGN.md` explains how the system works and why, the ADRs in `docs/adr/`
record the decisions, `EXPERIMENTS.md` the measurements, and `CHANGELOG.md`
what changed and what it fixed. This file keeps what a change must not break.

## Build & test
```
cargo build                          # library + dht_node binary
cargo build --bin dht_node           # only the Docker entry point
cargo test                           # all 532 tests on Linux
cargo test --features counters       # 537: also the counters' own tests, and a node that synchronizes once per listen
cargo test --features testbed        # 543: also the lie switches, synchronization skip, origins and control command
cargo test <name>                    # single test, e.g. test_key_rotation_is_published_with_set
cargo test --lib retry_tests -- --nocapture  # STORE requests, receipts and copies after a fixed lookup
RUST_LOG=debug cargo test -- --nocapture   # verbose output
python3 testbed/test_measure.py      # the testbed's measurement driver, no Docker
```
ML-DSA, ML-KEM and the protocol's SHA-256 come from `aws-lc-rs` (ADR 0003): its
C code is built by the `cc` crate, so a C compiler is needed (no cmake on Linux
x86-64/AArch64).

Python extension (maturin, optional — do not use in Rust-only deployments):
```
maturin develop --features python
```

### Python binding (`src/py_bindings.rs`)
`docs/integration.md` documents the Python API for applications; update it
with any change to it. What a change must keep:
- The module builds its Tokio runtime at import, with
  `max_blocking_threads = available_parallelism()`; `init_runtime()` is an
  idempotent compatibility hook.
- Key generation, signing, verification and key-file I/O release the GIL;
  async `Server` methods run on Tokio without holding it. Binary data comes
  back as `bytes` (`PyBytes`), never as lists.
- `MlKemKeyManager(max_age_secs=30, max_outstanding=64)` gives one ML-KEM-768
  pair per handshake: `ephemeral_public_key()` returns `(key_id, bytes)`,
  `decapsulate(key_id, ciphertext)` returns the shared secret and destroys the
  pair, the static `encapsulate(public_key)` returns
  `(shared_secret, ciphertext)`.
- `Custody` has no method that returns a private key, a seed or a code no
  record has released (ADR 0006, Owner custody), and `MlKemKeyManager` none
  that returns, stores or reads a private key (ADR 0003): do not add one.

## Tokio runtime — caller responsibility
`auth_kademlia_rs` does **not** create a Tokio runtime. The caller builds one
and caps the blocking thread pool, used for ML-DSA `spawn_blocking` calls, to
the number of cores:

```rust
fn main() {
    let parallelism = std::thread::available_parallelism()
        .map(|p| p.get())
        .unwrap_or(4);
    tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(parallelism)
        .enable_all()
        .build()
        .unwrap()
        .block_on(run())
}
```

**Never use `#[tokio::main]`** in entry points that host `Server`: its 512
blocking threads thrash the CPU on low-core SoCs. `scripts/dht_node.rs` and all
`examples/` apply this pattern.

## Module map
Each module starts with a comment that says what it holds; this table only
says where to look.

| File | Role |
|---|---|
| `src/protocol/mod.rs` | `KademliaProtocol`: the struct, its constructor and its tasks; each other file of `protocol/` holds one part of its methods |
| `src/protocol/messages.rs` | `RpcMessage` (encoded by position: new variants go at the end), `Frame`, `ExpectedResponse` |
| `src/protocol/transport.rs` | KADF fragments and reassembly, `call` and its resends, `handle_datagram`, `InProgress` |
| `src/protocol/handlers.rs` | `dispatch_request` and the handlers of every request but STORE; verification of a record for a key |
| `src/protocol/store_check.rs` | `rpc_store` and the network check of an empty replica (`network_check`, `Fetches`) |
| `src/protocol/acceptance_tests.rs` | The STORE rules against neighbours that hold, claim, serve, keep silent or answer under made-up ids |
| `src/protocol/client.rs` | Outgoing calls (`call_*`) and `SpiderProtocol`, the requests of the lookups |
| `src/protocol/republish.rs` | Republication of a held record (`republish`, `republish_to`) and the holder's repair after `Stale` (`take_higher`) |
| `src/protocol/contacts.rs` | Failing and returning contacts, their pings, refresh ids |
| `src/protocol/welcome.rs` | Nodes met through a message: inline insert, replication queue |
| `src/protocol/sync.rs` | The synchronization at start (ADR 0007): `rpc_list_keys`, `spread`, `start_synchronization`, `synchronize`, `write_pulled` |
| `src/protocol/test_support.rs` | Helpers shared by protocol tests, including raw peers on loopback |
| `src/network/mod.rs` | Public `Server` API: the struct, `new`, `listen`, `stop`, `bootstrap`; each other file of `network/` holds one operation |
| `src/network/publish.rs` | SET (`set`, `set_detailed`): a node lookup, the STOREs, the refusals checked against the record (`prove`), the report (`SetReport`, `SetOutcome`) |
| `src/network/publish/retry_tests.rs` | STORE receipts, lost answers and publication retries through a loopback relay with a persistent replica |
| `src/network/read.rs` | GET |
| `src/network/repair.rs` | Repair of a served record (`repair`): a bounded lookup for the expected record, written by the rules of a replica (`install`) |
| `src/network/status_list.rs` | UPDATE of the Status List (`update_status_list`), accepted on a strict majority of at most `alpha` |
| `src/network/maintenance.rs` | The end of a join (`finish_join`), refresh of lonely buckets, daily republication (`schedule_republish`), the recovery tick, stats (`ServerStats`), saved state |
| `src/crawling/` | Iterative lookup (Kademlia §2.3): `mod.rs` the types, `SpiderProtocol`, the bounds and `SpiderCrawl`; `bounds.rs` whether a lookup may still ask; `reported.rs` the triples answers report and the result; `without_rounds.rs` and `rounds.rs` the two ways of asking; `value.rs`, `nodes.rs`, `quorum.rs` the lookups of a value, of nodes and of the Status List quorum; `acceptance_tests.rs` the attacks of ADR 0008 |
| `src/routing.rs` | Routing table, k-buckets with replacement lists (§4.1), the health of contacts; `find_neighbors` (exact local top-k), `healthy_closest`, `holds` |
| `src/node.rs` | `Node` (256-bit `long_id`, `socket_addr`); `NodeHeap`, a lookup's shortlist of triples; `select_responsible_nodes`, the `k` closest to a key with this node among them, shared by publication, the Status List and republication |
| `src/clock.rs` | `LocalClock` for persistent expiry and the custody calendar (ADR 0013), elapsed time alone for RAM |
| `src/storage.rs` | `ForgetfulStorage`: sharded TTL store (`DashMap`), 14-day TTL, byte budget (512 MiB default), `insert_if_absent`, `replace_if`, `live_count`, optional persistence, markers of expired records |
| `src/storage/writer.rs` | Persistent writer, per-key serialization, bounded waits and shutdown (ADR 0009) |
| `src/durable.rs` | The files of a persistent store (`write_durably`, `load_each`, the file of renewals) and the lock of a directory (`lock_dir`), shared with the custody |
| `src/custody/mod.rs` | The owner's custody of a DID: `Custody`, `Calendar`, `Activation`, `ActivationVerifier`, templates (`draft_of`, `template_of`) |
| `src/custody/file.rs` | `FileCustody`: `tree`, `secrets`, `state` in an owner-only directory |
| `src/custody/acceptance_tests.rs` | The custody's acceptance cases, with a clock the tests move |
| `src/signature_cache.rs` | `SignatureCache` (moka) for the verification of DID records |
| `src/fragmentation.rs` | KADF fragmentation and reassembly |
| `src/retransmit.rs` | When to send a request again: `RoundTrips` (RFC 6298), `MAX_RESENDS` |
| `src/counters.rs` | Counters for measurements (feature `counters`) |
| `src/auth_handler/mod.rs` | `SignatureVerifierHandler`, `DIDSignatureVerifierHandler`; `verify_record`, `verify_issuer_signed` (binding first, cache, blocking thread) |
| `src/auth_handler/did.rs` | The DID suffix (`key_of_did`, `did_of_key`), canonical JSON, the placeholder, `FormError` |
| `src/auth_handler/rules.rs` | The STORE rules as pure functions: `decide_locally`, `fetches_claim`, `shows_higher`, `shown_against` |
| `src/auth_handler/tree.rs` | The tree of keys, `Genesis`, `document_at`, and the form of a record for a key (`tree_form`) |
| `src/auth_handler/owner.rs` | `OwnerTree`, a tree in memory for tests, examples and the testbed; `sign_position`, shared with the custody |
| `src/auth_handler/test_tree.rs` | `TreeOwner`: the 64 positions of one DID for unit tests, computed with `sha2` alone |
| `src/crypto/signature_verifier.rs` | `SignatureVerifier`, `resolve_alg_and_length()` |
| `src/crypto/factory.rs` | Verifiers and signers by algorithm string |
| `src/crypto/mldsa.rs` | ML-DSA-65 from `aws-lc-rs` (`MlDsa65KeyPair`; pure ML-DSA, empty context) |
| `src/crypto/key_manager.rs` | `MlDsaKeyManager` (a private key file is written owner-only through `write_durably`, never `fs::write`), `MlKemKeyManager` |
| `src/utils.rs` | `digest()`, `ID_LEN = 32`, `STATUS_LIST_KEY` (ADR 0004) |
| `scripts/dht_node.rs` | Docker entry point (`publisher` / `retriever`) |
| `tests/common/mod.rs` | Helpers shared by the integration tests: `start_node`, record builders, `Chain` |
| `testbed/` | `node.rs`, `attacker.rs`, `did.rs`: the testbed binaries (feature `testbed`); `testbed.py`, `attack.py`, `measure.py`, `test_measure.py`: the drivers (`testbed/README.md`) |

## Wire record format
```
| algorithm  (12 B, null-padded UTF-8) |
| signature  (3309 B for ML-DSA-65)    |
| DID Document (JSON, canonical/sorted keys) |
```
A node accepts only `ML-DSA-65` records (ADR 0003): `record_algorithm()` in
`src/auth_handler/mod.rs` refuses any other algorithm field, for DID Documents,
key rotations and the Status List. `resolve_alg_and_length()` takes the
signature length from `aws-lc-rs` (`mldsa::signature_len()`), never from a
literal. The DID Document holds one key, an RFC 9964 JWK in
`verificationMethod[0]`:
`{"kty": "AKP", "alg": "ML-DSA-65", "pub": <base64url>}`, the raw key; a key
of another length, such as the DER
`SubjectPublicKeyInfo` that `aws-lc-rs` would also take, is refused. Another
`kty` or `alg` is `KeyMismatch` (`InvalidRecord`). There is no `keyAgreement`
key: key agreement is ephemeral ML-KEM, outside the DHT. A record is at most
`MAX_RECORD_LEN` (255 KiB, `src/auth_handler/tree.rs`), checked first by
`tree_form` (`FormError::TooLong`), so that a `Store` or a `FindValueHit`
carrying it fits in `MAX_MESSAGE_SIZE`
(`the_longest_record_fits_in_a_store_and_in_an_answer`); the custody checks the
form before it writes the position as activated.

Every DID Document (ADR 0006) has `seq`, its position, the index of its leaf
(0 to 62; 63 is reserved), `prev` (the base64url SHA-256 of the record the
owner published before, absent at 0; only its form is checked) and
`treeProof`, exactly `{code, genesis, path}`: the 32-byte activation code of
the position, the genesis, and the 192-byte path from the leaf to the root.
It is in canonical form: printable ASCII only, integers within ±(2^53 − 1)
without fraction or exponent, and bytes equal to their `serde_json`
re-serialization (sorted keys, no whitespace). A leaf is SHA-256(0x00 ‖ `seq`
as u32 big-endian ‖ raw public key ‖ code), a node SHA-256(0x01 ‖ left ‖
right). The genesis is exactly `{hashAlg: "SHA-256", height: 6,
initialBodyHash, root, sigAlg: "ML-DSA-65", version: 1}`; the DID is
`did:iiot:` and the base64url, without padding, of the SHA-256 of its
canonical bytes. `initialBodyHash` is the SHA-256 of document 0 without `id`
and `treeProof`, its own DID written as the placeholder `did:iiot:self` in
string values.

## Application-level fragmentation (`src/fragmentation.rs`)
Large PQ records (~6 KB) are split into 1400-byte chunks. Per UDP datagram
(integers big-endian):
```
[magic: 4 B "KADF"][frag_id: u32 4 B][index: u16 2 B][total: u16 2 B][payload]
```
`frag_id` is unique per message per sender, `index` 0-based, `total` ≥ 1.
Constants: `FRAG_CHUNK_SIZE=1400`, `FRAG_HEADER_LEN=12`,
`MAX_MESSAGE_SIZE=256 KB`, `MAX_FRAGMENTS=188`, `REASSEMBLY_TTL=10 s`,
`REASSEMBLY_BUDGET=8 MiB`. Every fragment but the last is full
(`parse_fragment`), as the sender makes it.
`handle_datagram()` reassembles before deserialising (`accept_fragment`). A
fragment whose total is above `MAX_FRAGMENTS` is discarded before the
reassembly buffer, and a message longer than `MAX_MESSAGE_SIZE` is dropped:
the sender refuses the same ones. Count the last fragment by its real length:
counted as full, the receiver dropped messages just under 256 KiB that the
sender let through.

`Reassembly` holds every partial message within `REASSEMBLY_BUDGET`, charged
on the fragments that have arrived, plus `MESSAGE_ALLOWANCE` (256 B) per
message and `FRAGMENT_ALLOWANCE` (64 B) per fragment. Nothing is reserved
for the total a fragment announces: any sender can make it up. When a
fragment does not fit, the oldest partial messages leave, whoever sent them
(RFC 8900, §3.7: flush reassembly buffers when necessary). An honest message
is whole within milliseconds of its first fragment; a request that lost one
comes back whole with its resend. Do not go back to refusing the new
message, to a count of messages, or to a limit per source: with 64 messages,
8 per address and port, and the newest refused, 64 KADF headers of 12 bytes
from 8 ports kept every record out of a node, and a gateway reading 64 DIDs
at once dropped its own answers. Nor choose whom to evict by source address:
a sender writes any address over UDP, and one partial message under each of
many forged addresses would make an honest holder, with several answers in
flight, the heaviest source.

## RPC message types (`src/protocol/messages.rs`)
| Variant | Direction | Purpose |
|---|---|---|
| `Ping` / `Pong` | req/resp | Liveness check + node discovery |
| `Store` / `StoreResult` | req/resp | Store a record of any position; result is `Stored`, `AlreadyStored`, `Conflict` (another record at the held position), `Stale` (a higher position is held, or the check verified one and stored it instead), `CapacityExceeded` (also when the check verified a higher position it had no room for), or `InvalidRecord`; no answer when a write cannot be made durable |
| `UpdateStatusList` / `UpdateStatusListResult` | req/resp | Issuer-signed status-list update |
| `FindNode` / `FindNodeResult` | req/resp | Kademlia FIND_NODE |
| `FindValue` / `FindValueHit` / `FindValueNodes` | req/resp | Kademlia FIND_VALUE |
| `FindHash` / `FindHashHit` / `FindValueNodes` | req/resp | `seq` and SHA-256 of the stored record (`record_hash`), asked by an empty replica before a STORE; one datagram. Added after `Leave`, so older nodes cannot decode it |
| `Received` | resp | Receipt for a request carrying a record (`Store`, `UpdateStatusList`), sent before the answer and again for each copy that arrives while the request is handled. Added after `FindHashHit` |
| `ListKeys` / `KeyList` | req/resp | A node that starts asks a neighbour for the keys it should hold, after a given key; one page of `KeyEntry` (key, `seq`, SHA-256), at most 19, in one datagram, and whether more follow. Added after `Received` |
| `Leave` | fire-and-forget | Graceful departure, removes node from routing table |

All RPCs are serialised with `bincode` and framed with a
`(msg_id: u32, is_request: bool, message)` envelope; responses are matched by
`msg_id` through a `PendingMap`.

## Concurrency model
- **Storage**: `Arc<ForgetfulStorage>`, no outer `RwLock`; `IStorage` methods
  take `&self` over `DashMap` shards. `rpc_store` uses `insert_async` with
  an atomic byte reservation; identical bytes are idempotent, and active
  records are never evicted for capacity. A verified higher position replaces
  the record through `replace_async`, a compare and swap under the entry: if the
  record changed since the rules read it, the handler decides again, and after
  a second change it sends no answer.
- **Persistent store** (ADR 0009). Protocol paths use `current` and the
  async writes. A per-key lease covers the conditional check through
  installation. Release the shard before I/O. GET, FIND_VALUE and FIND_HASH
  wait for a writer on their key for at most one second. Never turn timeout
  into a miss. The dedicated writer owns an admitted write through
  cancellation, up to 64 queued plus one active and 2 MiB total key and
  value capacity. Confirm only after the file and directory are flushed.
  A rename with a failed directory flush installs unconfirmed bytes that
  require a full rewrite. Identical confirmed bytes renew in memory.
  `flush_renewals`, `prune_expired` and the reads of records held on
  disk (`read_held_on_disk_async`, at most `MAX_DISK_READS`) run on the
  blocking pool.
  `Server::stop` drains admitted writes before the final renewal flush.
  One flush runs at a time (`flushing`, taken before clearing `renewed`).
  Persistent nodes dispatch all record writes within `MAX_STORE_LOOKUPS`
  and FIND_VALUE and FIND_HASH in up to 256 separate tasks.
- **A STORE for a key the node does not hold** waits for a lookup whose
  answers come through the receive workers, so `handle_datagram` runs it in
  its own task (`spawn_task`), at most `MAX_STORE_LOOKUPS` (256) at once,
  beyond which it is dropped: on the worker, a few such STOREs left the
  lookups without their answers.
- **Message ids** (ADR 0005, open point 25): drawn at random per request,
  never one a pending request holds (`fresh_id`); an answer counts only if its
  id is pending for the address it comes from.
- **Lost datagrams** (`call`, `src/retransmit.rs`): a request with no sign of
  its peer after `resend_after` is sent again, same msg_id and fragment id, up
  to `MAX_RESENDS` (2) times, doubling the wait; the call ends at
  `RPC_TIMEOUT`. The wait is 3 round trips of that peer, or smoothed + 4 ×
  variation if larger (RFC 6298), within 20 ms–1 s, 500 ms for a peer never
  measured; only requests sent once are measured (Karn). A request carrying a
  record gets a receipt (`Received`) before it is handled, so the record is
  not resent while an empty replica runs its check; each receipt doubles the
  wait before the next copy, never beyond `RPC_TIMEOUT` (unbounded, about 64
  receipts overflowed the clock and panicked the caller's task). The receiver
  answers a copy of a request it is still handling, same sender address and
  SHA-256 of the whole request (`InProgress`), with the receipt only; another
  request under the same msg_id is not a copy. Before receipts, at 0.5% loss
  (30 nodes, `k` = 5), the check of empty replicas left 15/40 publications
  degraded, against 7/40 without it.
- **A receipt and no answer** (`store_replicas`, `send_store`): a
  publication sends the record once more, as a new request, to a replica
  that sent a receipt but no answer. With dead nodes in its table an empty
  replica's check outlasts the copies and its one answer comes at about
  2.05 s; lost, it left the publication `Degraded` with the copy in place
  (`a_replica_whose_answer_was_lost_after_its_receipt_counts`). The same
  bytes are then `AlreadyStored` in a round trip. Once only, and never to a
  replica that sent nothing (`a_replica_that_sent_nothing_is_not_asked_again`).
  The loopback tests hold the first write through the transport copies
  before losing its answer. Count distinct requests by message id. The
  datagram count covers the publisher's STOREs only. The replica's file
  write count excludes renewals. These tests check ordering and outcomes
  under controlled loss. Measure publication latency separately.
  The republication does not ask again: nothing reads its count.
- RPC handlers take `self: &Arc<Self>`, so they can spawn without cloning the
  struct.
- **Futurelock** (Oxide RFD 609; `DESIGN.md`, section 12): the router is a
  fair `tokio::sync::RwLock`, so a waiting writer blocks later readers. Never
  keep futures that may wait for the router in a set the task stops polling
  while it awaits something else that takes the router (a `FuturesUnordered`
  pulled with `next()` and an await in the loop body, a `&mut future` in
  `select!`). Lookups read the router between answers (`held_among`) and write
  it at their deadline (`note_no_answer`), while their requests may wait to
  write it (`schedule_welcome_if_new`): the requests run in a `JoinSet`
  (`Requests`;
  `a_lookup_keeps_polling_a_request_that_waits_for_the_routing_table`).
  `join_all` (`find_round`, the Status List quorum) polls every future and is
  safe.
- **Nodes met through a message** (`schedule_welcome_if_new`): the sender
  enters the routing table inline, before the handler answers (§2.2); do not
  put the insert behind the replication bound (`DESIGN.md`, section 5). Only
  sending it its records is deferred: one node at a time
  (`WELCOME_CONCURRENCY`), at most `MAX_WELCOME_QUEUE` (256) waiting, by id,
  the others left to the daily republication. `Place` (`take_place`) gives its
  place back when dropped, also on a panic or an abort. A node that starts
  with records (`joined` false) queues nobody until it has joined
  (`finish_join`, then `note_joined`); do not drop this: with a sparse table a
  restarted replica took itself for one of the closest nodes to any key and
  spread superseded records (`DESIGN.md`, section 11). The scan takes the
  router's read lock per `WELCOME_SCAN_CHUNK` (256) records, since the insert
  needs the write lock. A full bucket's oldest contact is pinged at most once
  at a time (`oldest_pings_in_flight`).
- **Synchronization at start** (`sync.rs`, ADR 0007): a node met through a
  message is sent its records only if new, or back after a silence of
  `RETURNED_AFTER` (`note_alive`). So every node, once per `listen` and once
  it has joined (`finish_join`: after `Server::bootstrap` from a seed that
  answered, or in the maintenance tick once a contact answers and no
  bootstrap runs, `is_bootstrapping`), runs `start_synchronization` on the
  nodes that answered and its contacts that are not failing (`to_ask`,
  `healthy_closest`).
  - `spread` asks `max(alpha, ceil(k / 2), MIN_ASKED)` (`MIN_ASKED` = 10) of
    the `max(k, that number)` closest: the closest first, then each time the
    farthest by XOR from those already chosen, one per IP address. In
    simulation this missed far fewer keys than as many closest (`DESIGN.md`,
    section 11; with `k` = 3, none against 4–6% for the 3 closest).
  - A neighbour answers `ListKeys` with pages of `PAGE_ENTRIES` (19)
    `KeyEntry` in one datagram, in key order after the cursor, of the keys
    for which the requester is among the `k` closest it knows, itself counted
    (`should_hold`, the rule of `select_responsible_nodes`). It builds one
    page at a time (`building_page`); a request meanwhile gets no answer.
  - The requester takes at most `MAX_PAGES` (64) per neighbour, drops a page
    out of order or too long, waits `LIST_DEADLINE` (5 s) for the lists, and
    fetches per key the highest position listed when it would take it
    (`would_take`): keys listed by more neighbours first (`merge`), four at
    once and two per neighbour. A neighbour that has `BROKEN_LISTS_LIMIT` (2)
    times not shown a record it listed (none, another that is not higher, one
    failing its checks, or silence; a higher position does not count, since a
    list may predate a rotation) is asked for no more.
  - A record counts only if it hashes to the entry, has the form for the key
    at that position and its signature verifies; it is written by the rules
    of a replica without the network check (`write_pulled`). The
    task runs once per `listen`. Each pass has `SYNC_DEADLINE` (30 s).
    Only a partial first pass gets a second pass after 30–35 s, with
    current healthy contacts and fresh lists. Missing pages or records
    and temporary write contention are partial. A full store or a failed
    write stops the pull without retry. Stop cancels the same task during
    the delay (`src/protocol/sync/tests/retry.rs`). There is no allowance of pages
    per address: `FindValue` already returns a whole record to any address,
    and source addresses can be forged.
  - A neighbour's synchronization can take a record from the publisher before
    its STORE arrives, which then answers `AlreadyStored`: a test of a
    publication counts `acknowledged_replicas`, not `stored_replicas` alone.
- **Receive loop**: round-robin to `available_parallelism()` workers, each
  with an `mpsc::channel(256)`; `try_send` in order, and when all are full the
  loop awaits the base worker (backpressure without drops).
- **Blocking pool**: bounded by the runtime (`max_blocking_threads`, see Tokio
  runtime), which caps concurrent ML-DSA verifications to the cores;
  `KademliaProtocol` carries no semaphore of its own.
- **Signature cache**: keyed on the SHA-256 of the record, computed once per
  miss (`compute_key`); TTL 1 h, 4096 entries. DID records only: the Status
  List is checked with the key in `issuer.bin`, read at each verification so
  that it can be replaced while the node runs, and a cached result would
  outlive the key. An eviction is a miss, never a bypass.
- **Replication to a new node** (`replicate_to`, §2.5, as Python
  AuthKademlia): only when the new node is closer than the farthest of the `k`
  neighbours and this node closer than the nearest. The new node, already in
  the table, is left out of the comparison.
- `schedule_stats_log()` logs a `[stats]` line every 60 s; it counts records
  with `live_count`, which copies none.
- **Tasks**: every task that holds the protocol starts through
  `KademliaProtocol::spawn_task`, never `tokio::spawn`, or it keeps the
  socket bound after shutdown. The exceptions are the requests of a lookup
  and the fetches of the network check (`Fetches`), each in a `JoinSet` its
  owner aborts when it returns or is dropped. `Server::stop` sends `Leave`
  without waiting, cancels the tasks and returns once the socket is
  released; `listen` on a server that already listens is refused
  (`AlreadyExists`) before it binds, and so is an `alpha` below
  `MIN_ALPHA`, 3 (`InvalidInput`). Dropping a `Server` cancels the tasks
  without `Leave`.
- **Unresponsive contacts** (Kademlia §4.1, unlike Python): a timeout calls
  `record_failure`, it does not remove the contact. A failure sets a
  `retry_after` with exponential backoff (5 s to 300 s, plus jitter), and
  failures inside it are not counted. After `STALE_AFTER_FAILURES` (5) in a
  row a contact is stale: removed only if a replacement exists, otherwise
  flagged, not advertised (`find_neighbors_to_advertise`), and given up for a
  new contact when its bucket is full. Any response clears the failures; a
  failing contact is cleared only from its registered endpoint, a stale one
  also from a new one. A failure counts only at the triple the table holds
  for the id (`RoutingTable::holds`), in the bucket or among the
  replacements: any peer can name an id at an address of its choosing (ADR
  0008, point 6). `find_neighbors` skips failing contacts while at least
  `read_quorum(alpha)` healthy ones remain, and uses stale ones last. `Leave`
  removes the contact at once.
- **Recovery** (`schedule_maintenance`): a 1 s tick pings failing contacts
  whose backoff has elapsed, so lookups do not pay for them. While no contact
  is live it retries the `bootstrap` seeds, with backoff up to 60 s, and joins
  again once reconnected (`finish_join`). Once no bootstrap runs, it also
  joins a node that has not joined or not synchronized, as soon as a contact
  answers. It does no network work while the table is healthy. A contact
  silent for at least `RETURNED_AFTER` goes through `welcome` when it comes
  back.
- **Lookups and dead contacts** (Kademlia §2.3, §4.1):
  - A lookup with a deadline (the STORE check) marks the peers silent for at
    least `SILENT_AFTER` (1 s) as failing at its deadline (`note_no_answer`);
    the STORE check leaves failing contacts out entirely.
  - A contact is a triple, id, IP address and port (ADR 0008, point 6): a
    lookup drops a reported triple whose address does not parse, takes each
    id once per answer, and asks an id at the triple the routing table holds,
    first, and at up to `alpha` others (`add_reported`); the peers the lookup
    starts from do not count among them either. A triple that failed is not
    admitted again, the same id at another triple still is; a reported
    triple the table holds and knows is failing is not asked
    (`SpiderProtocol::held_among`). Initial peers are exempt, so
    `find_neighbors` can still use failing contacts as a last resort. The
    triples of one id hold one place among the `k` closest.
  - The result is the `k` closest ids that answered, each at the triple the
    table holds if it answered, otherwise at the first that answered
    (`SpiderCrawl::lookup_nodes`, `NodeHeap::closest_matching`), also when
    cut short: no STORE goes to a node that never answered or was never
    asked. `set_detailed` counts the ids that failed and answered at no
    triple in `unavailable_nodes`, not in `expected_replicas`: `Complete`
    means every node that answered holds the record.
  - A lookup asks without rounds (`SpiderCrawl::ask_more`): at most `alpha`
    requests hold a place, and one unanswered after `set_aside_after` (500 ms
    for a peer never measured) is set aside: it goes on until `RPC_TIMEOUT`,
    and its answer still counts. Among the `k` closest it still holds the end
    of the lookup (`SpiderCrawl::finished`,
    `a_slow_node_among_the_closest_is_still_returned`); the others are
    aborted at the end. After `alpha` answers in a row with no closer node,
    up to `k` hold a place (`silent_made_up_nodes_do_not_hide_the_holder`).
    The STORE check (`ValueSpiderCrawl::in_rounds`) and the Status List
    quorum (`find_quorum`) still ask in rounds.
- **Bounded lookups** (`SpiderCrawl::may_ask`): a lookup starts no request
  after `LOOKUP_DEADLINE` (10 s) and sends at most `max_requests`, 8 × (`k` +
  `alpha`) (184 with `k` = 20; a resend is the same request; in rounds
  `next_peers` takes no more than the requests left), and `search` stops
  waiting at that deadline whatever its caller set. Without the bound a peer
  answering with closer nodes made up on the spot kept a lookup, and with it
  the daily republication, going without end. A lookup stopped with nodes
  left to ask is cut short (`LookupNodes::cut_short`): a node lookup waits
  for its requests in flight and returns the `k` closest that answered,
  ending at most `RPC_TIMEOUT` after the deadline; a `search` is
  `Incomplete`, so a GET with no valid record returns `None`; `set_detailed`
  counts one replica not reached and reports `Degraded`.
- **Publication while cut off**: if no peer answers its lookup but the node
  has known contacts or seeds, `set_detailed` counts one unavailable replica
  and reports `Degraded`. A node that never had contacts or seeds reports
  `Complete 1/1`, and so does a node whose one replica due is itself (`k` =
  1) while peers answered: the answers are counted before the selection of
  the `k` closest.
- **Routing table internals** (`src/routing.rs`): `KBucket.add_node()` does
  **not** update `last_updated`; only lookups reset the timer.
  `find_neighbors` touches the bucket of the target, evaluates every known
  primary contact with the full 256-bit XOR metric, excludes `target.id` and
  the optional caller-supplied peer, and returns the exact local top-k. Split
  condition §4.2: `covers(local_node) OR depth % 5 != 0`, where `depth` is
  that of the bucket's range (the leading zeros of `lo ^ hi`), so a table
  holds at most 1583 buckets
  (`chosen_ids_keep_a_table_within_1583_buckets`). Do not go back to the
  prefix the contacts share, Python's rule: the sender chooses the ids, and
  21 sharing 251 bits split a far bucket into 253, 2520 into 29 409 buckets.
  Buckets stay in key order (`split_bucket` puts both halves where the
  bucket was), which the binary search of `bucket_index_for` relies on.

## Key invariants
- **A record proves its own key** (ADR 0006, `tree_form`): its `id` decodes to
  the key, its genesis hashes to the key, and the leaf of its key and code at
  `seq` reaches the genesis root through its path; at position 0 its body
  also hashes to `initialBodyHash`. Then its signature must verify with that
  key. This runs before the signature cache, on SET, GET, STORE and the
  fetches of the network check. `STATUS_LIST_KEY` is exempt.
- **One record per key, replaced by any verified higher position**
  (`decide_locally`): byte-identical bytes return `AlreadyStored` and refresh
  the expiry; a higher position replaces the stored record once its signature
  verifies, whatever positions lie between and whatever its `prev` names; a
  lower position is `Stale`; another record at the stored position is
  `Conflict` once its signature verifies, and the stored record stays. The
  network check runs only at a replica that holds nothing.
- **`set()` publishes every position without a prior value lookup** (ADR 0005,
  open point 27). Check the local copy before the node lookup and again
  on a local refusal, including a live copy held only on disk
  (`current_served`, `Turn::Wait`). Remote candidates plus the local node are
  truncated to `k` (`select_responsible_nodes`); the local copy is written by
  the rules of a replica, without the network check. A refusal (`Conflict`,
  `Stale`) counts only once the replica shows its record (`FindValue`, all at
  once; `shown_against`, then its signature): `SignedAgain` or
  `OtherDocument` by the kind of conflict, `OtherDocument` first, or
  `NewerVersion`. Any other refusal, and `InvalidRecord`, is a replica that
  did not store (`unproven_refusals`). Do not bring back a value lookup
  before the STOREs, nor a rejection on refusals that are not shown: one node
  under many made-up ids could reach any count.
- There is no UPDATE request for DID records and no replay of earlier
  records: a replica behind, or empty, takes a higher position directly. Do
  not bring back a request that needs the record before it.
- Retrying a publication is safe: a replica holding the same bytes answers
  `AlreadyStored`. Retries must resend the saved bytes: another record at the
  same position, even the same document signed again, is `Conflict`, and the
  owner signs each position once.
- **The owner never reuses a position** (`Custody`, ADR 0006 point 1): a
  position is signed only when due (`Activation::due`: the calendar's index
  or the highest activated, whichever is greater), and written as the highest
  activated, flushed, before its record is returned. Within its slot the
  same bytes come back; another template is `AlreadySigned`. Nothing signs
  below the highest activated, after a restart or with the clock set back.
  One instance at a time holds a custody directory (`lock_dir`:
  `File::try_lock`, an `flock`, which also refuses a second instance in the
  same process, unlike a POSIX record lock; `Busy` otherwise): two instances
  would sign one position twice. Early activation reaches only the next
  position that is not skipped, and the application's verifier is called
  before anything is signed, without the custody's lock. A skipped position
  is never signed nor its code released. Each custody file ends with the
  SHA-256 of its other bytes (`tree` and `state` checked at `open`, `secrets`
  when a position is signed): do not read them without it, since single
  flipped bits signed positions again or exhausted the tree (ADR 0006).
  `OwnerTree` enforces none of this: tests, examples and the testbed only.
- **A remote DID GET takes no vote**: `find_first_valid` returns the first
  record that passes the tree and signature checks (Kademlia §2.3), discards
  any that fail, and cancels the requests still in flight. The record is the
  owner's, not necessarily its current position: the caller compares the key
  with the key in the VC, so do not treat `get` as proof that a key is
  current. Do not bring the vote back: replicas behind outvote the holder of
  the current position.
- A DID GET with a local copy returns it without asking the network, and no
  GET stores what it finds. **Repair** (`Server::repair`) is the one read that
  writes: the caller passes the record it was served, the position its
  credential names and the SHA-256 of that key; one value lookup, bounded by
  `REPAIR_TIMEOUT` (5 s), goes past copies of the failed record, lower
  positions and records that do not verify, and refuses the expected record
  once a verified higher one has been met. The record found is written by
  the rules of a replica (`install`). Do not make GET write: it would store
  whatever a node served.
- **Republication repairs the holder** (`KademliaProtocol::republish`): when
  replicas answer `Stale`, the holder asks one of them, drawn at random, for
  its record (`FindValue`), and takes it if a replica would (`decide_locally`
  gives `VerifyAndReplace`, the signature verifies, `replace_if`). One fetch
  per record and republication bounds what made-up refusals cost; the random
  draw keeps one node that always refuses from blocking every repair. It
  sends to the `k` closest, the holder included (`select_responsible_nodes`,
  as `set`), never to `k` others: that kept `k` + 1 copies.
- The Status List GET keeps a quorum derived from `alpha`, not independently
  configurable: with `alpha = 3`, two byte-identical record responses, or
  `None`.
- **Persistence** (ADR 0006, points 5 and 6): with a data directory a
  replica's records survive a power cut.
  - A write that cannot be made durable changes nothing (`WriteFailed`), and
    the STORE gets no answer. When only the flush of the directory fails,
    after the rename (`Written::NotFlushed`), memory takes the new record, as
    a restart would, and the write still reports `WriteFailed`; the custody
    keeps the state it renamed and returns an error. Do not keep the old value
    in memory there: memory and disk disagreed, and the custody signed a
    position twice.
  - Until that file is written whole again, durably, it is unconfirmed: a
    write of the same bytes rewrites it before it answers (`renew_held`,
    `unconfirmed`), and the custody writes its whole state again before
    `pending` or `prepare` returns a record (`confirm`; `pending` gives `None`
    while it cannot). Do not settle for flushing the directory again: a flush
    that succeeds after a failed one does not prove the rename reached the
    device (PostgreSQL wiki, "Fsync Errors").
  - One store at a time holds a data directory (`lock_dir` before
    `load_each`; `WouldBlock` otherwise): two stores on one directory both
    acknowledged a record while only the file written last survived.
  - Obtain a synchronized or platform-verified UTC reference before
    opening persistent storage or provisioning or opening the file custody
    (ADR 0013). Opening alone can remove records. Advance the reference
    with elapsed time, including suspend on Linux. Keep UTC out of the
    wire format and the rules for comparing positions.
  - Renewals of the same bytes reach the disk with the next flush
    (`DEFAULT_FLUSH_INTERVAL`, one day), in the file of renewals, keyed by
    the SHA-256 of the record each renews; a record file is written only when
    its record changes. Do not write a record file to renew it. Expiries are
    wall clock times, so a record keeps its TTL across a restart.
  - A renewal never moves an expiry earlier: it keeps the later of the
    record's renewal and the clock (`renew`), and an unconfirmed file is
    written again with that later time. Do not renew at the clock's time: a
    replica restarted with its clock set back renewed the records its
    neighbours sent it to that time, and once the clock was right it had
    lost them and their markers
    (`a_renewal_with_the_clock_set_back_keeps_the_expiry`). The price is a
    record written while the clock was ahead, which keeps that expiry
    (`a_record_written_with_the_clock_ahead_keeps_that_expiry`).
  - A store opens its directory one file at a time (`load_each`), within
    its budget: it holds what the budget keeps, the names of the files, the
    file of renewals and one record at a time. A live DID
    record beyond the budget stays in its file and is held by its position
    and SHA-256 (`Slot::OnDisk`, its key and 56 bytes), its renewal kept in
    the file of renewals; its own bytes take it back once they fit, and
    renew it on disk otherwise (`take_back`, `AlreadyStored`, no network
    check), and a record loaded whole gives its room to a position that
    does not fit. It is served, listed and sent like a record in memory
    (ADR 0014): `FindValue` reads its file within `MAX_DISK_READS` (8) at
    once (`Turn::Now`; beyond, the closest nodes), the republication, the
    replication to a new node, a local GET and a repair wait for a read
    (`Turn::Wait`, `current_due`, `current_served`), and `FindHash` and
    `KeyList` answer from memory without a read. A replacement matches it
    by its SHA-256 (`Condition::Matches`). Do not leave it unrenewed:
    holders kept republishing it, and it expired on a replica without room.
    When even the positions do not fit, `open` fails with `InvalidInput`. Do not leave a record out of memory with nothing in
    its place: its key was empty, and a lower position was stored over its
    file (`a_position_held_on_disk_refuses_a_lower_one_without_asking`).
  - A live record held on disk also keeps the SHA-256 of its bytes in
    memory (`Remembered`): another record at its position is `Conflict`
    once its signature verifies, as against a record in memory, without
    reading the file to decide. Then, for the log alone, a STORE reads the
    record from its file, checked against that SHA-256 on the blocking pool
    (`conflict_on_disk`), to tell the same document signed again from
    another document signed by the key of that position, as with the
    record in memory; a file that no longer holds it leaves a neutral
    warning. STORE, the synchronization (which does not fetch
    it), a repair and the publisher's own copy refuse it, the write
    itself (`prepare`) checks it again under the key's lease, and a GET
    or a repair does not return such a record from other nodes
    (`a_disk_only_record_refuses_a_second_signature_or_document`,
    `a_record_held_on_disk_refuses_another_record_at_its_position`). Do
    not hold it by its position alone, as markers once were: a smaller
    valid record at its position was stored over its file and served.
  - Each file ends with the SHA-256 of its other bytes, and `load_each`
    skips a file that does not match: `decide_locally` and `repair` rely on
    records entering memory verified. Do not load a file without the hash.
    `load_each` removes no file, not even temporary ones.
- **Marker** (ADR 0015): once a DID record expires, its position and the
  SHA-256 of its bytes are remembered for one more TTL from its expiry, in
  memory and in its file, charged to the budget (its key and 48 bytes).
  While it lives, a lower position is `Stale` without asking anyone
  (`Held::Marker`), and another record at that position is `Conflict` once
  its signature verifies, without asking anyone (`Remembered::accepts`); a
  GET returns nothing below it nor another record at it, a repair finds
  neither, and the startup pull fetches neither. The same bytes and a
  higher position go through the network check: the replica no longer
  holds the record, so `Remembered::holds` is false for it (`on_disk`),
  and `FindValue`, `FindHash` and `KeyList` answer as for a key it does not
  hold. Do not hold it by its position alone: another record at that
  position, signed by a stolen key, was stored once the check found
  nothing higher. A marker file of the earlier format, 16 bytes of
  position and deadline, still loads, without the SHA-256. Only a stored,
  verified record sets a marker. Nothing extends it. Keep the final marker
  check in `ForgetfulStorage::prepare` under the entry lock, before reserving
  bytes, including when a record expired before pruning. The marker may
  have appeared while a STORE waited for the network
  (`a_store_rechecks_a_marker_created_during_the_network_check`).
  A live record held on disk beyond the budget keeps its position and
  SHA-256 in memory. The write checks both (Persistence, above).
- **An empty replica checks the network before a STORE** (`rpc_store`,
  `network_check`), for every DID record (`store_needs_lookup`; the Status
  List is exempt): it asks the nodes closest to the key for the `seq` and
  SHA-256 of their record (`FindHash`, through `ValueSpiderCrawl::search`),
  giving up after `STORE_LOOKUP_TIMEOUT` (2 s, below `RPC_TIMEOUT`, fetches
  included).
  - It first checks the form of the record for the key (`tree_form`): a
    record whose key is not the tree's at its position is `InvalidRecord` and
    starts no lookup.
  - A replica asks all of them at once (`asking_everyone`), and in a later
    round all the nodes the answers added, so made-up nodes in an earlier
    answer cannot push a node it knows out before it is asked
    (`a_neighbour_cannot_push_a_known_holder_out_of_the_store_check`). A node
    that knows `k` nodes closer to the key than itself is not a replica by
    its own table and keeps `alpha` per round.
  - It fetches one record per distinct claim above `seq`, from the first node
    that made it, at most `k − 1`, each as soon as its claim arrives
    (`fetches_claim`, `Fetches`). A fetched record counts only if it hashes
    to the claim, has the form for the key at a higher position, and its
    signature verifies (`shows_higher`). The first ends the check: the
    replica stores it instead and answers `Stale`; with no room for it,
    `CapacityExceeded`, and no answer when its write fails. Do not answer
    `Stale` there: the sender asks for the record as the proof of the
    refusal. Do not move the fetches after the lookup
    (`a_silent_neighbour_does_not_keep_a_shown_higher_record_out`); taken as
    they arrive, the claims of made-up nodes cannot use up the fetches before
    the nodes the replica knew
    (`made_up_claims_cannot_use_up_the_fetches_before_a_known_holder`).
  - Otherwise it verifies the signature of the record it was sent and stores
    it, also when some nodes did not answer or there was nobody to ask.

  **Silence does not refuse** (ADR 0006, point 11): the record proves its own
  key, so the check only looks for evidence that it has been superseded. Do
  not make the check refuse on silence or on claims: one node answering under
  made-up ids would veto every empty replica (Douceur, "The Sybil Attack").
  Do not switch the check back to `FindValue`: a hash fits in one datagram, a
  record takes 5–6 fragments per holder, and a burst of STOREs made the
  replica drop the holders' answers (then at most 8 messages in reassembly
  per peer). The
  limit that remains is in `DESIGN.md`, section 13.
- There is no DELETE API or RPC: TTL expiry is the only way a record is
  removed.
- DHT key = the decoded suffix of the DID (`key_of_did`): `did:iiot:` then 43
  characters of base64url without padding, in canonical form (one DID is one
  key), the SHA-256 of the canonical genesis.
- Invalid STORE requests return `InvalidRecord` and never add, replace, remove,
  or otherwise mutate routing contacts based on the unauthenticated
  `sender_id`.
- XOR distance is computed over the **full 256-bit id** (`Node.long_id: U256`)
  — **no folding**, as Python's `int(node_id.hex(), 16)`. Bucket ranges are
  inclusive `U256` ranges over `[0, 2^256 - 1]`: compute a midpoint as
  `lo + (hi - lo) / 2`, and the width `hi - lo + 1` with `checked_add`, which
  overflows for the whole space (`random_id_in`).
- `STATUS_LIST_KEY = digest("status-list")` is verified with the issuer's key,
  not the DID owner's. `issuer.bin` holds the issuer's raw ML-DSA-65 public
  key (1952 B; an old 1312 B Dilithium-2 key is refused by its length), read
  at each issuer verification; if absent, only `STATUS_LIST_KEY` operations
  fail, and `scripts/dht_node.rs` logs a warning at startup.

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
| `testbed/node.rs` | 1 with `--features testbed` | The synchronization trace and local record on the control socket |
| `src/**` (inline) | 406 | Module tests, including the acceptance cases of the custody, of the STORE rules (`src/protocol/acceptance_tests.rs`) and of lookups (`src/crawling/acceptance_tests.rs`); with `--features counters` 4 more, with `--features testbed` 5 more |

All tests run on loopback and in parallel without interference when port
ranges are respected.

## Test port allocation (run in parallel — do not reuse)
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
| OS-assigned | STORE publication retries with a persistent replica and a relay (`src/network/publish/retry_tests.rs`) |
| OS-assigned | GET, repair and STORE with expired records and mock neighbours (`src/protocol/acceptance_tests.rs`) |

When adding a new integration test use ports **16098+** and document them here (15900 is reserved below).

| 15900 | resilience test: Node A victim (host-exposed UDP, Docker only) |

## Examples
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
variables: `NODE_PORT`, `IS_SEED`, `BOOTSTRAP_ADDR`, `ROLE`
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
For S1 use `testbed/run_s1.py` from the revision to measure. It defaults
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

### Counters (`src/counters.rs`, feature `counters`)
Off by default; the `testbed` feature turns them on, and without the feature
`Counters` does nothing. Per node they count datagrams and bytes sent by
message type (first copies and resends together), resends, the STORE checks
of empty replicas by outcome, and lookup rounds and fetches with their
duration. `Server::counters` returns a `CounterSnapshot`; counters only grow,
so a measurement is the difference of two snapshots. Keep `MESSAGE_TYPES` in
step with `rpc_message_name` when adding a message type
(`every_message_type_is_counted`). Apart from them, `Server::take_lookups`
returns each lookup ended since the last take (kind, end, cut short,
requests sent, duration; reported by the lookup through
`SpiderProtocol::lookup_ended`) and the most requests waiting at one time
(the size of `PendingMap`), then starts both again, the second from the
requests waiting then.

### Resilience / attack test (`resilience/docker-compose.yaml`)
```
cd resilience
docker compose up --build                         # 120 s attack, Node A capped at 2 cores
DURATION_SECS=300 CONCURRENCY=40 docker compose up --build   # custom intensity
```
Node B floods Node A, which holds 5 records, with valid and invalid SETs and
GETs; see `resilience/README.md`.

## Changelog and integration guide
Add every change a user of the library can notice to `CHANGELOG.md`, under
"Unreleased", and mark a change of the wire format or of the API as breaking.
`docs/integration.md` tells applications how to build, publish, rotate and
read records: update it with any change to the Python API, the record format
or the owner's duties.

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

## Adding a new crypto algorithm
Records accept one algorithm, ML-DSA-65 (ADR 0003); accepting another one in
records is a new ADR.
1. Implement `SignatureVerifier` (and optionally `Signer`) in `src/crypto/<alg>.rs`.
2. Register in `src/crypto/factory.rs` → `SignatureVerifierFactory::get_verifier()` and `SignerFactory::get_signer()`.
3. Add the algorithm string + signature length to `resolve_alg_and_length()` in
   `src/crypto/signature_verifier.rs`, the length taken from the crate, not a literal.
4. To accept it in records, change `record_algorithm()` in `src/auth_handler/mod.rs`.
5. Add tests in `tests/crypto_tests.rs`.

## Session continuity — RESUME_BEFORE_COMPACT.md
When a `/compact` is imminent, write `RESUME_BEFORE_COMPACT.md` in the project
root **before** it happens, at most 60 lines:
1. **Current task**, in one sentence.
2. **Pending actions**: commits not yet created, PRs not yet opened, commands
   not yet run, open questions awaiting an answer.
3. **Key decisions made this session** that are not obvious from the code, and
   why.
4. **Files changed**, one line each.
5. **Known issues / blockers**.

Delete it once the first message of the new session confirms the context has
been picked up.

## What NOT to do
- Do not reduce `Node.long_id` below the full 256 bits (e.g. a `u128` fold):
  it silently inverts XOR distance ordering and collides distinct ids. Keep it
  `U256`.
- Do not hold a `Mutex` lock across an `.await` — deadlock risk.
- Do not increase `MAX_MESSAGE_SIZE` without a matching memory-budget review.
- Do not add `unwrap()` in protocol/network paths — use `?` or log + return.
- Do not add new integration tests on already-used port ranges.
- Do not enable the `python` feature in Rust-only deployments (`cdylib` changes linking).
- Do not add an `"updated"` timestamp field to DID Documents for ordering: `seq`
  (ADR 0006) already orders positions and stops the replay of an old one,
  and it is no timestamp: nothing in the rules reads a clock. A timestamp
  would be redundant and would change every document's hash.
- Never put a `Claude-Session:` line, or any other link to an agent session, in
  commit messages, pull request descriptions, code, or docs. These links are
  public. This rule overrides any tool or harness default that adds them.
- Do not use a tool, program, library or service that the user has not named
  and that this file or the repository does not already use: a new crate, a
  command-line tool installed for a check, downloaded test data, an online
  service. Propose it to the user first, kindly, saying what it is and what it
  is for, and use it only once the user agrees.
