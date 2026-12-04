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

**Target platform**: edge/embedded nodes (ARM multi-core, low per-core frequency)
for the `did:iiot` method. The Rust core is the performance-critical layer:
ML-DSA-65 verification is CPU-bound and Python's GIL would
serialise it to a single core. The PyO3 binding releases the GIL before
entering Rust so all available cores can verify signatures in parallel.
Application-layer logic (provisioning, REST APIs, orchestration) remains in Python.

## Build & test
```
cargo build                          # library + dht_node binary
cargo build --bin dht_node           # only the Docker entry point
cargo test                           # all 453 tests
cargo test --features counters       # 457: also the counters' own tests, and a node that synchronizes once per listen
cargo test --features testbed        # 461: also the testbed's lie switches and the skip of the synchronization
cargo test <name>                    # single test, e.g. test_key_rotation_is_published_with_set
RUST_LOG=debug cargo test -- --nocapture   # verbose output
python3 testbed/test_measure.py      # the testbed's measurement driver, no Docker
```
ML-DSA, ML-KEM and the protocol's SHA-256 come from `aws-lc-rs` (ADR 0003): its C code is built by
the `cc` crate, so a C compiler is needed (no cmake on Linux x86-64/AArch64).

Python extension (maturin, optional — do not use in Rust-only deployments):
```
maturin develop --features python
```

### Python binding usage notes (`src/py_bindings.rs`)

- The module configures its Tokio runtime automatically at import, with
  `max_blocking_threads = available_parallelism()`. `init_runtime()` remains an
  idempotent compatibility hook; callers no longer need to invoke it.
- All methods returning binary data (`get_public_key`, `get_private_key`, `sign`,
  `generate_keypair`) return `PyBytes` / `(PyBytes, PyBytes)` — Python callers
  receive native `bytes` objects directly, no implicit list conversion.
- Key generation, signing, verification, and key-file I/O release the Python
  GIL. Async `Server` methods execute on Tokio and do not hold the GIL while the
  Rust future is running.
- `Server.get()` returns `bytes | None` (not `list | None`).
- Keys are DIDs (`did:iiot:` and the base64url of the SHA-256 of the
  genesis, ADR 0006), not UUIDs.
- `Server.set()` and `Server.set_detailed()` publish a record at any
  position: the first publication and every rotation. `set_detailed()`
  returns the publication status/reason and replica counters as a Python
  `dict`: `stale_rejections` are the replicas that hold or verified a higher
  position, and `unproven_refusals` those that refused without showing a
  record that proves it; the reason is `newer_version` only when a replica
  shows a valid higher position, `existing_record` only when one shows
  another valid record at the same position. Retries resend the same saved
  bytes; the owner publishes its current record again at least once every 24
  hours.
- `Server.repair(did, failed_record, seq, key_hash)` returns `bytes | None`:
  when a record `get` served fails the caller's check, it looks in the
  network (at most 5 s) for the record at `seq`, above the failed one, whose
  raw public key has SHA-256 `key_hash`, as the caller's credential names
  them, and stores it; `ValueError` if `key_hash` is not 32 bytes.
- `Server.update_status_list(value)` replaces the Status List, signed by the
  issuer; the first list is published with `set("status-list", value)`.
- `Custody` is the owner's custody of one DID (`src/custody/`, file
  backend): `Custody.provision(dir, template, start_secs, interval_secs)`
  creates the DID and prepares position 0, due from then until `start_secs +
  interval_secs`, also before `start_secs`; `Custody(dir)` opens it; `did`,
  `due()` (`{"status": "due"|"skipped"|"exhausted", "position": ...}`),
  `prepare(position, template)`, `activate_early(position, template,
  authorization, verifier)` with `verifier(did, position, authorization) ->
  bool`, `skip(position)`, `pending()` (`None` also while the custody
  cannot write its state durably), `published()`,
  `mark_published(record)`. One `Custody` at a time holds a directory, in
  one process or several: another `Custody(dir)` or `provision` on it
  raises `RuntimeError` until the first is garbage collected or its process
  ends. The template is JSON text without `id`, `seq`, `prev`, `treeProof`
  and the key's `pub`. `ValueError` for a refused
  request, `RuntimeError` for its files. It has no method that returns a
  private key, a seed or a code no record has released; do not add one
  (ADR 0006, Decision, Owner custody).
- `MlDsaKeyManager.keypair_from_seed(seed)` returns the ML-DSA-65 key pair of a
  32-byte seed, the same pair for the same seed. Applications publish through
  `Custody`; this serves tests and tools that build records themselves.
- `Server.stats()` exposes routing, storage-budget, and signature-cache
  counters.
- `MlKemKeyManager(max_age_secs=30, max_outstanding=64)` gives one ML-KEM-768
  key pair per handshake: `ephemeral_public_key()` returns `(key_id, bytes)`,
  `decapsulate(key_id, ciphertext)` returns the shared secret and destroys the
  pair, and the static `MlKemKeyManager.encapsulate(public_key)` returns
  `(shared_secret, ciphertext)`. It has no method that returns, stores or reads
  a private key; do not add one (ADR 0003).
- `Server(sig_cache=True/False)` controls the ML-DSA signature cache (default
  `False`). Pass `sig_cache=True` to enable it in production for repeated-record
  workloads.
- `Server(data_dir=None, flush_secs=86400)`: with `data_dir` the node keeps
  the records it holds in that directory and serves them again after a
  restart (`ForgetfulStorage::persistent`); renewed expiries reach the disk
  every `flush_secs`, all in one file. `RuntimeError` if the directory cannot be created or
  read, or while another `Server`, in this process or another, holds it (a
  `Server` dropped without `stop` lets go of it once its tasks end, as of
  its port). Without it, records live in memory only. Either way, each time it
  starts the node asks its neighbours for the records it should hold, and
  takes those it lacks or holds at a lower position (`src/protocol/sync.rs`).

## Tokio runtime — caller responsibility

`auth_kademlia_rs` does **not** create a Tokio runtime. The caller must build one and
pass execution into it. To cap the blocking thread pool (used for ML-DSA
`spawn_blocking` calls) to the number of physical cores — critical on embedded nodes:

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

**Never use `#[tokio::main]`** in entry points that host `Server` — it uses the
default cap of 512 blocking threads, which thrashes the CPU on low-core SoCs.
`scripts/dht_node.rs` and all `examples/` already apply this pattern.

## Module map
| File | Role |
|---|---|
| `src/protocol/mod.rs` | `KademliaProtocol`: the struct, its constructor and its tasks; the other files of `protocol/` each hold one part of its methods |
| `src/protocol/messages.rs` | `RpcMessage` (the wire format: variants are encoded by position, so new ones go at the end), `Frame`, `ExpectedResponse` |
| `src/protocol/transport.rs` | Sending and receiving: KADF fragments and reassembly, `call` with its resends, `handle_datagram`, `InProgress` |
| `src/protocol/handlers.rs` | `dispatch_request` and the handlers of every request except STORE (`rpc_update_status_list`, `rpc_find_node`, `rpc_find_value`, `rpc_find_hash`, ...); verification of a record for a key |
| `src/protocol/store_check.rs` | `rpc_store` and the network check of an empty replica (`network_check`: `FindHash` to the closest nodes, and the fetch of each record claimed at a higher position as its claim arrives, `Fetches`) |
| `src/protocol/acceptance_tests.rs` | Tests of the STORE rules against neighbours that hold, claim, serve, keep silent or answer under made-up ids |
| `src/protocol/client.rs` | Outgoing calls (`call_*`) and `SpiderProtocol`, the requests of the lookups |
| `src/protocol/republish.rs` | Republication of a held record (`republish`, `republish_to`), and the repair of the holder from a replica that refuses it as stale (`take_higher`) |
| `src/protocol/contacts.rs` | Failing and returning contacts, pings of failing contacts, refresh ids |
| `src/protocol/welcome.rs` | Nodes met through a message: inline routing insert, bounded replication queue |
| `src/protocol/sync.rs` | The synchronization of a node that starts (ADR 0007): the pages of keys a neighbour lists (`rpc_list_keys`, one page at a time), the neighbours asked (`spread`), and the records taken (`start_synchronization`, `synchronize`, `write_pulled`) |
| `src/protocol/test_support.rs` | Helpers shared by the protocol tests |
| `src/network/mod.rs` | Public `Server` API: the struct, `new`, `listen`, `stop`, `bootstrap`; the other files of `network/` each hold one operation |
| `src/network/publish.rs` | SET of a record at any position (`set`, `set_detailed`): a node lookup, the STOREs, the records of the replicas that refused, checked against the record published (`prove`), and its report (`SetReport`, `SetOutcome`) |
| `src/network/read.rs` | GET |
| `src/network/repair.rs` | Repair of a served record that failed the caller's check (`repair`): a bounded lookup for the expected position and key, written by the rules of a replica (`install`) |
| `src/network/status_list.rs` | UPDATE of the Status List (`update_status_list`): the issuer's new list to the replicas, accepted on a strict majority of at most `alpha` |
| `src/network/maintenance.rs` | The end of a join (`finish_join`: a lookup in each bucket further away than the closest neighbour, then `note_joined` and the synchronization), hourly refresh of lonely buckets and daily republication (`schedule_republish`, through `KademliaProtocol::republish`), recovery tick (which also joins and synchronizes a node that no bootstrap joined, once none is running: no seeds, or seeds that did not answer), stats (`ServerStats`), saved state |
| `src/crawling/` | Iterative lookup (Kademlia §2.3), one file per part: `mod.rs` the types, `SpiderProtocol`, the bounds (`LOOKUP_DEADLINE`, `max_requests`) and `SpiderCrawl`; `bounds.rs` whether a lookup may still ask; `reported.rs` the triples answers report (each id once per answer, at most `alpha` triples per id in a lookup) and the result, the `k` closest ids that answered; `without_rounds.rs` and `rounds.rs` the two ways of asking; `value.rs`, `nodes.rs` and `quorum.rs` the lookups of a value, of nodes and of the Status List quorum; `acceptance_tests.rs` the attacks of ADR 0008 |
| `src/routing.rs` | Kademlia routing table + k-buckets (XOR distance, bucket splits); `KBucket` holds a primary LRU list + `replacement_nodes` overflow (§4.1); `find_neighbors` returns the exact local top-k across known primary contacts, skipping failing ones (see Concurrency model), and `healthy_closest` the closest up to any count, for the synchronization at start; `touch_last_updated()` is called only for the bucket containing the lookup target — bucket staleness reflects lookup activity, not node additions; `holds`, whether a bucket holds an id at that IP address and port, the one triple of the id whose failures count |
| `src/storage.rs` | `ForgetfulStorage` — sharded concurrent TTL KV store (`DashMap`); 14-day TTL and configurable byte budget (default 512 MiB), with lazy expiry on read; times in Unix milliseconds; `live_count` counts the live records without copying them; `insert_if_absent` and `replace_if` (compare and swap under the entry); optionally persistent (`persistent`; `flush_renewals` writes the renewed expiries, not the records); the marker of an expired DID record (`marker`, `record_or_marker`) |
| `src/durable.rs` | The files of a persistent store, one per key: a record and the expiry it was written with, or a marker, followed by the SHA-256 of those bytes (a file that does not match is not loaded); `renewals`, one file of the later expiries renewals gave, each with the SHA-256 of the record it renews (`write_renewals`, applied by `load` only to that exact record); atomic replacement (`write_durably`: temporary file, fsync, rename, fsync of the directory, also used by the custody) and loading, which reads only the files of keys and removes no file (a temporary file a crash left is never loaded, and the next write of its key starts from a new one; removing every `.tmp` file also removed other programs' files in the directory); the exclusive lock of a directory (`lock_dir`, an `flock` the store holds from before it loads until it is dropped, and the custody too) |
| `src/custody/mod.rs` | The owner's custody of a DID: the `Custody` trait, the `Calendar` (`floor((now - T) / D)`), `Activation` (highest activated, skipped positions, `due`, `next_early`), `ActivationVerifier`, and the template the application writes (`draft_of`, `template_of`) |
| `src/custody/file.rs` | `FileCustody`: the custody in a directory (`tree`, `secrets`, `state`, owner-only, each ending with the SHA-256 of its other bytes: `read_file` refuses one that does not match as `Damaged`), held by one instance at a time (`lock`, an exclusive `flock`), the record of a position signed when due and written as the highest activated before it is returned, early activation, skip, and the erasure of the secrets below a published record |
| `src/custody/acceptance_tests.rs` | The custody's acceptance cases on the file backend, with a clock the tests move |
| `src/signature_cache.rs` | `SignatureCache` — moka bounded cache (SHA-256 key, TTL 1 h, 4096 entries) for ML-DSA-65 verification results of DID records; the Status List is never cached |
| `src/fragmentation.rs` | KADF fragmentation + reassembly (`encode_fragments`, `parse_fragment`, `accept_fragment`, `ReassemblyMap`) |
| `src/retransmit.rs` | When to send a request again: per-peer round-trip estimate (`RoundTrips`, RFC 6298), `MAX_RESENDS`, bounds of the wait |
| `src/counters.rs` | Datagrams, bytes, resends and STORE checks counted for measurements (feature `counters`, off by default; empty without it) |
| `src/auth_handler/mod.rs` | `SignatureVerifierHandler` trait + `DIDSignatureVerifierHandler` (DID record verification); `verify_record`, `verify_issuer_signed`: how a node runs it (binding first, signature cache, blocking thread), shared by protocol and network |
| `src/auth_handler/did.rs` | The `did:iiot` DID: canonical suffix (`key_of_did`, `did_of_key`), canonical JSON (`canonical_bytes`, `parse_canonical`), the placeholder, and the errors of a record's form (`FormError`) |
| `src/auth_handler/rules.rs` | The STORE rules as pure functions: `decide_locally` against the stored copy, `fetches_claim` and `shows_higher` for the network check of an empty replica, and `shown_against`, what a replica's record proves against a record being published |
| `src/auth_handler/tree.rs` | The tree of rotation keys: the leaf and node hashes, the tree and its paths (`Tree`, `root_from_path`), the genesis whose SHA-256 is the DID (`Genesis`), the hashed initial body, the document of a position as the owner completes it (`document_at`), and step 1 of the rules, the form of a record for a key (`tree_form`: `seq`, `prev`, the key's hash; no signature) |
| `src/auth_handler/owner.rs` | The owner's side of a tree in memory (`OwnerTree`, for tests, examples and the testbed): the keys and codes of the 64 positions from seeds, the genesis of a DID, and the signed record of a position from its draft body; `sign_position` signs one and checks it with `tree_form` before it leaves (shared with the custody); `signed_record` builds the record layout |
| `src/auth_handler/test_tree.rs` | The 64 positions of one DID for the unit tests (`TreeOwner`), the tree and the DID computed with `sha2` alone, and the record helpers the tests share |
| `src/crypto/signature_verifier.rs` | `SignatureVerifier` trait, `resolve_alg_and_length()`, algorithm registry |
| `src/crypto/factory.rs` | `SignatureVerifierFactory` + `SignerFactory` — dispatch by algorithm string |
| `src/crypto/mldsa.rs` | ML-DSA-65 from `aws-lc-rs`: `MlDsa65KeyPair` (generate, from a 32-byte seed, sign, raw public key, expanded private key), verifier + signer (pure ML-DSA, empty context), `signature_len()`/`public_key_len()`, `ML_DSA_65` name |
| `src/crypto/key_manager.rs` | `KeyManager` — keypair generation, storage, sign/verify helpers (`MlDsaKeyManager`, with `keypair_from_seed`; a private key file is written owner-only through `write_durably`, a new `0600` file renamed over the old one, since `fs::write` left it readable by anyone under a usual umask); `MlKemKeyManager` — ephemeral ML-KEM-768 pairs, one per handshake, in memory only, expiring after 30 s, at most 64 given out (ADR 0003) |
| `src/node.rs` | `Node` struct, full **256-bit** XOR distance (`long_id: U256`, no folding), `from_id`, `socket_addr` (`None` without an address that parses); `NodeHeap` shortlist of triples (id, IP address, port) backed by a distance-sorted `Vec`, the triples of one id side by side, the routing table's first, which keeps every node a lookup met so that one beyond `k` replaces a peer that did not answer (reads see the triples of the closest `k` ids; `closest_matching` sees every node, for the closest that answered, one triple per id), while `add_reported` takes at most `k` nodes per answer; `Display` shows `ip:port` for real peers, `<key:hex8>` for key-space targets; `select_responsible_nodes`, the `k` closest to a key with this node among them, which publication, the Status List and republication share |
| `src/utils.rs` | `digest()` (SHA-256 → `[u8; 32]`), `digest_bytes()`, `ID_LEN = 32`, `STATUS_LIST_KEY` (ADR 0004) |
| `scripts/dht_node.rs` | Docker container entry point (`publisher` / `retriever` roles, the DID passed through `/shared/did`) |
| `tests/common/mod.rs` | Shared test helpers: `start_node`, `build_did_document`, `build_signed_record`, `version_document`, `resign`, `new_did_record`, `key_of`, and `Chain`, the positions of one DID with their keys (`version`, `signed_again`, `other_document`, `forge`) |
| `testbed/node.rs` | Testbed node (`testbed_node` binary): one DHT node per container, driven through a control socket inside the container; keeps its DID's tree and published record |
| `testbed/testbed.py` | Testbed driver: generates the Docker network, applies `tc netem` profiles, sends commands to nodes |
| `testbed/attack.py` | Testbed attack mode: starts the attacker (`race`, `burst`, `successor`, `spoof`, `persist`) and runs the `race` and `restart` scenarios on a running network |
| `testbed/test_measure.py` | Tests of the measurement driver without Docker (`python3 testbed/test_measure.py`, standard `unittest`): stand-ins for the nodes, Docker and the configuration |
| `testbed/measure.py` | Testbed measurement mode: publication time and availability (`publish`), rotations with restarted replicas and liars (`update`), copies over time under churn (`churn`), replicas lost while the owner is offline (`outage`), a replica restarted empty with liars in `ListKeys` around it (`sync`, refused on a testbed with `--data-dir` or `--no-sync`, and recording the `ListKeys` the replica sent) |
| `testbed/attacker.rs` | Testbed attacker (`testbed_attacker` binary): sniffs the host's packets, sends forged records as STOREs and spoofed `FindHash` answers |
| `testbed/did.rs` | DID records shared by the two testbed binaries: a new DID's tree, the record of a position, forged records |

## Wire record format
```
| algorithm  (12 B, null-padded UTF-8) |
| signature  (3309 B for ML-DSA-65)    |
| DID Document (JSON, canonical/sorted keys) |
```
A node accepts only `ML-DSA-65` records (ADR 0003): `record_algorithm()` in
`src/auth_handler/mod.rs` refuses any other algorithm field, for DID Documents,
key rotations and the Status List. `resolve_alg_and_length()` in
`src/crypto/signature_verifier.rs` gives the signature length, from
`aws-lc-rs` (`mldsa::signature_len()`), never from a literal; it knows no other
algorithm. The DID Document holds one
key, an RFC 9964 JWK in `verificationMethod[0]`:
`{"kty": "AKP", "alg": "ML-DSA-65", "pub": <base64url>}`, the raw key: the
verifier refuses a key of another length, such as the DER `SubjectPublicKeyInfo`
that `aws-lc-rs` would also take. A `kty` other than
`AKP` or an `alg` other than the record's algorithm field is `KeyMismatch`
(`InvalidRecord`). There is no `keyAgreement` key: key agreement is ephemeral
ML-KEM, outside the DHT. A record is at most `MAX_RECORD_LEN` (255 KiB,
`src/auth_handler/tree.rs`) bytes, checked first by `tree_form`
(`FormError::TooLong`), so that a `Store` or a `FindValueHit` carrying it
fits in `MAX_MESSAGE_SIZE` (`the_longest_record_fits_in_a_store_and_in_an_answer`);
the custody checks the form before it writes the position as activated, so
it refuses a template too long without consuming the position.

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
string values (`tree_form`, `Genesis`, `document_at` in
`src/auth_handler/tree.rs`).

## Application-level fragmentation (`src/fragmentation.rs`)
Large PQ records (~6 KB) are split into 1400-byte chunks before sending.
Wire format per UDP datagram (all integers big-endian):
```
[magic: 4 B "KADF"][frag_id: u32 4 B][index: u16 2 B][total: u16 2 B][payload]
```
Total header: **12 bytes**. `frag_id` is unique per logical message per sender.
`index` is 0-based; `total` is the number of fragments (≥ 1).
Constants: `FRAG_CHUNK_SIZE=1400`, `FRAG_HEADER_LEN=12`,
`MAX_MESSAGE_SIZE=256 KB`, `MAX_FRAGMENTS=188`, `REASSEMBLY_TTL=10 s`.
`handle_datagram()` in `src/protocol/transport.rs` reassembles transparently before deserialising (`accept_fragment`).
A fragment whose total is above `MAX_FRAGMENTS`, the fragments of a message of
`MAX_MESSAGE_SIZE` bytes, is discarded before entering the reassembly buffer,
and a whole message longer than `MAX_MESSAGE_SIZE` is dropped: the sender
refuses longer messages, so both ends take the same ones. Do not count every
fragment as full again: the receiver then dropped messages of 261 801 to
262 144 bytes that the sender sent.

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

All RPCs are serialised with `bincode` and framed with a `(msg_id: u32, is_request: bool, message)` envelope. Responses are correlated via `msg_id` through a `PendingMap`.

## Concurrency model
- `ForgetfulStorage` is `Arc<ForgetfulStorage>` (no outer `RwLock`). All `IStorage` methods take `&self`; internal synchronization via `DashMap` shards.
- A persistent store writes a new or changed record to its file, flushed to the device, before memory and before the write returns, under the lock of the entry: a STORE waits for the disk, and memory and disk never disagree between two concurrent writes. Writes are rare (a first copy, a rotation); a renewal of the same bytes changes memory only, and `flush_renewals` (one write of the file of renewals, none if nothing was renewed) and `prune_expired` run on the blocking pool (`schedule_flush`, the stats tick). `Server::stop` flushes the renewals once its tasks have ended: until then the node still answers STOREs, and a renewal acknowledged after an earlier flush stayed in memory only. One flush runs at a time (`flushing`, taken before `renewed` is cleared), so a periodic flush still writing on the blocking pool when `stop` flushes cannot leave older renewals in the file, nor share its temporary file with another flush.
- `rpc_store` uses `insert_if_absent` (DashMap `Entry` API) with atomic global byte reservation. Identical bytes are idempotent; active records are never evicted for capacity. A verified higher position replaces the stored record with `replace_if`, a compare and swap under the entry: if the record changed since the rules read it, the handler decides once more, and after a second change it sends no answer.
- A STORE for a key the node does not hold waits for a lookup (see Key invariants), whose answers arrive through the receive workers. `handle_datagram` therefore runs it in its own task (`spawn_task`) instead of on the worker, and answers when it is done; at most `MAX_STORE_LOOKUPS` (256) wait at once, beyond that the STORE is dropped. Handled on the worker, 8 such STOREs at once left the lookups without their answers.
- **Message ids** (ADR 0005, open point 25): each request draws its msg_id at random (`rand`), never one a pending request holds (`fresh_id`, under the lock of the pending map); an answer counts only if its id is pending for the address it comes from. An attacker who does not read the traffic cannot guess one; one who reads it still sees every id.
- **Lost datagrams** (`call`, `src/retransmit.rs`): a request with no sign of its peer after `resend_after` is sent again, same msg_id and fragment id, up to `MAX_RESENDS` (2) times, doubling the wait; the call still ends at `RPC_TIMEOUT`. The wait is 3 round trips of that peer, or smoothed + 4 × variation if larger (RFC 6298), within 20 ms–1 s, and 500 ms for a peer never measured. Only requests sent once are measured (Karn). A request carrying a record gets a receipt (`Received`) before it is handled, so the sender does not resend a 6 KB record while an empty replica runs its network check; after a receipt a copy only asks again for an answer that may have been lost (a stored record then answers `AlreadyStored` at once). Each receipt doubles the wait before the next copy, never beyond `RPC_TIMEOUT`: a peer can send any number of them, and doubled without a bound the wait overflowed the clock after about 64 receipts, and the call panicked, ending the task that made it (the daily republication, a replication to a new node, a `set`). The receiver recognises a copy of a request it is still handling by sender address and SHA-256 of the whole request (`InProgress`) and answers it with the receipt only, so a copy never starts a second check; another request under the same msg_id is not a copy. Measured before this (0.5% loss, 30 nodes, k=5): the check refused on a single lost datagram and left 15/40 publications degraded, against 7/40 without the check.
- All RPC handlers use `self: &Arc<Self>` receiver to enable `tokio::spawn` without cloning the full struct.
- **Futurelock** (Oxide RFD 609): the router is a fair `tokio::sync::RwLock`, so a waiting writer blocks later readers. Never keep futures that may wait for the router in a set the task stops polling while it awaits something else that takes the router (a `FuturesUnordered` pulled with `next()` and an await in the loop body, a `&mut future` in `select!`). `ValueSpiderCrawl::search` and `NodeSpiderCrawl::find_lookup_nodes` read the router between answers (`held_among`), and `search` writes it at its deadline (`note_no_answer`), while their requests may wait to write it (`schedule_welcome_if_new` adds a node met in an answer): they therefore spawn them in a `JoinSet` (`Requests`). With a `FuturesUnordered` a node of the 127-node testbed stopped answering two seconds after the first publication, and `a_lookup_keeps_polling_a_request_that_waits_for_the_routing_table` hung. `join_all` (`find_round`, the Status List quorum) keeps polling every future and is safe.
- **Nodes met through a message** (`schedule_welcome_if_new`): the sender enters the routing table inline, before the handler answers (Kademlia §2.2); only sending it its records is deferred. That replication scans the whole storage, so it runs one node at a time (`WELCOME_CONCURRENCY`), at most `MAX_WELCOME_QUEUE` (256) nodes wait for it, deduplicated by id, and a node beyond that gets its records from the daily republication. A node holds its place in the queue through `Place` (`take_place`), which gives it back when dropped, also when the replication panics or its task is aborted: removed at the end of the task, a place stayed taken after a panic, and 256 such places left every node met afterwards to the republication. A node that starts with records (`joined` false: a replica restarted from its data directory, or `listen` again after `stop`) queues nobody until it has joined: a lookup of its own id, then of a random id in each bucket further away than its closest neighbour, as Kademlia's join ends (§2.3; `finish_join` in `src/network/maintenance.rs`, then `note_joined`: at the end of `Server::bootstrap` from a seed that answered, or in the maintenance tick once a contact answers); the nodes it meets meanwhile still enter its table. Do not drop this: with a sparse table a node takes itself for one of the closest nodes to any key, and in the testbed a restarted replica gave superseded records to nodes outside the `k` closest, which served them to their own reads until their own republication repaired them (461 of 2520 reads after a rotation). The scan takes the routing table's read lock per `WELCOME_SCAN_CHUNK` (256) records, because the inline insert needs the write lock. A full bucket's oldest contact is pinged at most once at a time (`oldest_pings_in_flight`). Do not put the insert back behind the replication bound: with one permit and new nodes dropped on contention, 30 nodes after one bootstrap pass knew a median of 20-22 of the 29 others (26-27 now), and quorum GET tests failed about 1 run in 16 because a reader never learned the node holding the valid copy.
- **Synchronization at start** (`sync.rs`, ADR 0007): nodes met through a
  message are sent their records only if new, or back after a neighbour
  failed to reach them (`note_alive` gives the silence since the first
  failure, `RETURNED_AFTER`): a node whose absence nobody noticed, and a node
  restarted from its data directory, got nothing until a republication. So
  every node, once per `listen`, once it has joined (`finish_join`, at the
  end of `Server::bootstrap` from a seed that answered, or in the
  maintenance tick once a contact answers and no bootstrap is running
  (`is_bootstrapping`): a node with no seeds, or whose seeds did not answer
  while another node reached it, which until then stayed empty), runs
  `start_synchronization`
  on the nodes that answered and its contacts that are not failing
  (`to_ask`, `RoutingTable::healthy_closest`): `spread` picks
  `max(alpha, ceil(k / 2), MIN_ASKED)` (`MIN_ASKED` = 10) of the
  `max(k, that number)` closest, the closest first, then each time the
  farthest by XOR from the nearest already chosen, one per IP address (in a
  simulation with `k` = 20 this missed 0–0.05% of a node's keys, against
  0.5–0.85% for as many closest, and as many as all 20; with `k` = 3 it is
  the 10 closest, which missed none, against 4–6% for the 3 closest).
  Each answers `ListKeys` with pages of `PAGE_ENTRIES` (19) `KeyEntry` in one
  datagram, in key order after the cursor, of the keys for which the
  requester is among the `k` closest it knows, itself counted among them
  (`should_hold`: fewer than `k` nodes closer than the requester, the rule
  of `select_responsible_nodes`; left out of its own table, a neighbour
  among the `k` closest listed the key to the node after them, which took
  a copy beyond them that rotations never reached); it builds one page at a time (`building_page`), and
  a request that comes meanwhile gets no answer. The requester takes at most
  `MAX_PAGES` (64) per neighbour, drops a page out of order or too long,
  waits for the lists `LIST_DEADLINE` (5 s) at most and merges the pages
  received by then (a neighbour sending its pages just before
  `RPC_TIMEOUT` would otherwise hold every fetch past `SYNC_DEADLINE`),
  and fetches, per key, the highest position listed only if it lacks the key,
  holds a lower position, or remembers one not above it (`would_take`), the
  keys listed by more neighbours first (`merge`), four at once and two per
  neighbour, and no more from a neighbour that has `BROKEN_LISTS_LIMIT`
  (2) times not shown a record it listed: it answered that it holds none
  (`FindValueNodes`), showed another that is not a higher position, or the
  record listed failing its checks, or did not answer (a higher position
  does not count, since a list may predate a rotation; a liar listing its
  records far ahead cost about 60 KiB per restart before, one silent on
  its made-up keys `RPC_TIMEOUT` each until `SYNC_DEADLINE`). A record
  counts only if it hashes to the entry, has the form
  for the key at that position and its signature verifies; it is written by
  the rules of a replica without the network check (`write_pulled`, as
  `install` in a repair). It stops at `SYNC_DEADLINE` (30 s), at the storage
  budget, or on a write that cannot be made durable. There is no allowance
  of pages per address: `FindValue` already returns a whole record to any
  address, and UDP source addresses can be forged. A neighbour's
  synchronization can take a record from the publisher's own copy before
  the publisher's STORE reaches it, which then answers `AlreadyStored`: a
  test of a publication counts `acknowledged_replicas`, not
  `stored_replicas` alone.
- UDP receive loop dispatches via round-robin to `available_parallelism()` fixed workers, each with a dedicated `mpsc::channel(256)`. `try_send` is attempted on each worker in order; if all channels are full the receive loop awaits the base worker (backpressure without drops). Zero allocations per datagram beyond the payload copy.
- Blocking thread pool (`spawn_blocking`) is bounded at the runtime level via `max_blocking_threads(available_parallelism())` in `scripts/dht_node.rs`. This caps concurrent ML-DSA verifications to the number of physical cores, covering all call sites uniformly (`verify_for_key`, `verify_value`). `KademliaProtocol` carries no application-level semaphore.
- `SignatureCache` is keyed on `SHA-256(record_bytes)`. TTL 1 h, capacity 4096 (moka TinyLFU). Only DID records go through it, whose key is in the record: the Status List is checked with the key in `issuer.bin`, read at each verification so that it can be replaced while the node runs, and a cached result would keep for an hour a list the replaced key signed, or refuse one the new key signed (`verify_record`). Eviction = cache miss = full re-verification (never a security bypass). On a cache miss the SHA-256 key is computed once via `compute_key()` and reused for both `get_by_key` and `insert_by_key` — never twice.
- The replication to a new node (`replicate_to`) uses two conditions (Kademlia §2.5, matches Python AuthKademlia): `new_node_close` (new node is XOR-closer than the farthest k-neighbor) AND `this_closest` (this node is closer than the nearest k-neighbor). Both must be true to replicate. The new node is already in the routing table when the scan runs, so `find_neighbors` excludes it from the comparisons.
- `schedule_stats_log()` emits a `[stats]` log line every 60 s: routing table size and live contacts, storage record count (`live_count`, which copies no record: `iter_all().len()` copied every record each minute, up to the whole storage budget), used/max storage bytes, and (when enabled) signature cache entries.
- Every task that holds the protocol (receive loop, workers, refresh, maintenance, stats, save-state, the replication to new nodes, LRU pings) must start through `KademliaProtocol::spawn_task`, never `tokio::spawn`; otherwise it keeps the socket bound after shutdown. The exceptions are the requests of a lookup (`ValueSpiderCrawl::search`, `NodeSpiderCrawl::find_lookup_nodes`), which run in a `JoinSet` owned by the lookup and are aborted when it returns or is dropped, and the fetches of the network check (`Fetches`), in a `JoinSet` owned by the check, aborted when it returns. `Server::stop` sends `Leave` without waiting for a reply, cancels those tasks, and returns once the socket is released, so `listen` can be called again. `listen` on a server that already listens is refused (`AlreadyExists`) before it binds: a second protocol in place of the first left the first one's tasks running with its socket, out of reach of `stop` and of the drop. Dropping a `Server` cancels them too, without sending `Leave`.
- **Unresponsive contacts** (Kademlia §4.1, unlike Python): a timeout calls `record_failure`, it does not remove the contact. Each failure sets a `retry_after` with exponential backoff (5 s to 300 s, plus jitter), and failures inside that window are not counted, so a burst of concurrent timeouts counts once. After `STALE_AFTER_FAILURES` (5) in a row a contact is stale: it is removed only if a replacement exists, otherwise it stays flagged, is not advertised (`find_neighbors_to_advertise`), and gives way to a new contact when its bucket is full. Any response clears the failures; a failing contact is cleared only from its registered endpoint, while a stale one also accepts a new endpoint. A failure counts only at the triple the table holds for the id (`RoutingTable::holds`), in the bucket or among the replacements: any peer can name an id at an address of its choosing, and a request there that goes unanswered says nothing of the contact (ADR 0008, point 6). `find_neighbors` skips failing contacts while at least `read_quorum(alpha)` healthy ones remain, and uses stale ones last. `Leave` still removes the contact immediately.
- **Recovery** (`schedule_maintenance`): a 1 s tick pings failing contacts whose backoff has elapsed, so user lookups do not pay for them. While no contact is live it also retries the addresses given to `bootstrap` (`seeds`), with backoff up to 60 s, and joins again once reconnected (`finish_join`). Once no bootstrap is running, it also joins a node that has not joined or not synchronized, as soon as a contact answers. It does no network work while the table is healthy. A contact silent for at least `RETURNED_AFTER` goes through `welcome` when it comes back, so it receives the records it missed.
- **Lookups and dead contacts** (Kademlia §2.3, §4.1): a lookup with a deadline (the STORE check) stops waiting at the deadline and marks the peers silent for at least `SILENT_AFTER` (1 s) as failing (`note_no_answer`), since their requests never reached a timeout; the STORE check also leaves failing contacts out entirely. A contact is a triple, id, IP address and port (Kademlia §2.3; ADR 0008, point 6), since nothing binds an id to an address: a lookup drops a reported triple whose address does not parse, takes each id once from one answer, and asks an id at up to `alpha` triples, the one the routing table holds first (`add_reported`). A crawl never re-admits a triple that failed during it, while the same id at another triple is still asked, as a node that moved, and does not query a reported triple the routing table holds and knows is failing (`SpiderProtocol::held_among`), because other nodes that have not tried it keep reporting it. Initial peers are exempt, so `find_neighbors` can still use failing contacts as a last resort. The triples of one id hold one place among the `k` closest: otherwise a peer that names each of them also at triples of its own would fill half of them. The result holds only peers that responded, the `k` closest ids of them, each at the triple the table holds if it answered, otherwise at the first that answered (`SpiderCrawl::lookup_nodes`, `NodeHeap::closest_matching`), also when cut short, so no STORE goes to a dead peer nor to a node never asked: before, a lookup cut short returned the closest nodes it had met, and with 20 silent made-up nodes 8 of the 12 nodes returned were made up. `set_detailed` counts the ids that failed and answered at no triple in `unavailable_nodes`, not in `expected_replicas`: `Complete` means every node that responded holds the record. A lookup asks without rounds (Kademlia §2.3, `SpiderCrawl::ask_more`): at most `alpha` requests hold a place, and a request unanswered after the wait before its first resend (`set_aside_after`, `RoundTrips::resend_after`: 500 ms for a peer never measured) is set aside: it gives up its place, goes on until `RPC_TIMEOUT`, and its answer still counts. Among the `k` closest it still holds the end of the lookup (`SpiderCrawl::finished`), so a slow honest node there is still returned (`a_slow_node_among_the_closest_is_still_returned`); requests to nodes no longer among them are aborted at the end. After `alpha` answers in a row with no node closer than the closest met, up to `k` hold a place. Waiting for whole rounds, 20 silent made-up nodes closer than the holder, reported by one peer, held four rounds of 2.5 s and the whole 10 s of a GET; now about 3 s (`silent_made_up_nodes_do_not_hide_the_holder`). The STORE check (`ValueSpiderCrawl::in_rounds`) and the Status List quorum (`find_quorum`) still ask in rounds, which wait for all their RPCs.
- **Bounded lookups** (`SpiderCrawl::may_ask`): a lookup starts no request after `LOOKUP_DEADLINE` (10 s) and sends at most `max_requests`, 8 × (`k` + `alpha`) requests (184 with `k` = 20; the resends of a request are the same request; in rounds, `next_peers` takes no more than the requests left), and `search` stops waiting at that deadline whatever deadline its caller set. A peer that answers every request with closer nodes made up on the spot kept a lookup going without end, and only the STORE check and the repair had a deadline: the daily republication, which sends one record after another, stopped for every record, and so did `set`, `get`, the join, and the Python `stop()`, which waits for them. In a simulation of honest networks of 100 to 10 000 nodes, each knowing all the others or a sample of them, a lookup sent at most 17 requests with `k` = 3, 21 with `k` = 5 and 63 with `k` = 20; the slowest publication measured on the testbed, lookup and STOREs, took about 5 s. A lookup stopped with nodes left to ask is cut short (`LookupNodes::cut_short`): a node lookup waits for its requests in flight, returns the `k` closest nodes that answered, and ends at most `RPC_TIMEOUT` after the deadline; a `search` is `Incomplete`, so a GET that found no valid record returns `None`; `set_detailed` counts one replica not reached, as when cut off, and reports `Degraded`, since closer nodes may lack the record.
- **Publication while cut off**: if no peer answers its lookup but the node has known contacts or seeds, `set_detailed` counts one unavailable replica and reports `Degraded`, as after a lookup cut short. A node that never had contacts or seeds still reports `Complete 1/1`, and so does a node whose one replica due is itself (`k` = 1) while peers answered: the answers are counted before the selection of the `k` closest, which then leaves no remote node (counted after it, the node took itself for cut off and reported 1 of 2).
- **Routing table internals** (`src/routing.rs`): `KBucket.add_node()` does **not** update `last_updated`; only lookups reset the timer. `find_neighbors` touches the bucket containing the lookup target, evaluates every known primary contact with the full 256-bit XOR metric, excludes `target.id` and the optional caller-supplied peer, then returns the exact local top-k. Split condition §4.2: `covers(local_node) OR depth % 5 != 0`.

## Key invariants
- **A record proves its own key** (ADR 0006, `tree_form`): its `id` decodes to
  the key, its genesis hashes to the key, and the leaf of its key and code at
  `seq` reaches the genesis root through its path; at position 0 its body
  also hashes to `initialBodyHash`. Then its signature must verify with that
  key. This runs before the signature cache, on SET, GET, STORE and the
  fetches of the network check. A UUID DID binds to no key.
  `STATUS_LIST_KEY` is exempt.
- **One record per key, replaced by any verified higher position**
  (`decide_locally`): byte-identical bytes return `AlreadyStored` and refresh
  the expiry; a higher position replaces the stored record once its signature
  verifies, whatever positions lie between and whatever its `prev` names; a
  lower position is `Stale`; another record at the stored position is
  `Conflict` once its signature verifies (the same document signed again, or
  duplicity), and the stored record stays. The network check runs only at a
  replica that holds nothing.
- `set()` publishes every position and reads no copy first (ADR 0005, open
  point 27): it runs one node lookup and sends the STOREs, so an identical
  retry completes missing replicas. Remote candidates plus the local node are
  XOR-sorted and truncated to `k` (`select_responsible_nodes`, which the
  republication uses too), preventing `k+1` copies. The local copy is
  written by the rules of a replica, without the network check. A replica
  that refuses (`Conflict`, `Stale`) counts only once it shows its record
  (`FindValue`, all at once): `shown_against` the record being published,
  then its signature. Another record at the same position shown is
  `ExistingRecord`, a higher position `NewerVersion`; any other refusal, and
  `InvalidRecord`, is a replica that did not store (`unproven_refusals`). No
  number of refusals that are not shown rejects a publication. Do not bring
  back a value lookup before the STOREs, nor a rejection on refusals that are
  not shown: one node under many made-up ids could reach any count.
- There is no UPDATE request for DID records and no replay of earlier
  records: a replica behind, or empty, takes a higher position directly. Do
  not bring back a request that needs the record before it.
- Retrying a publication is safe: a replica holding the same bytes answers
  `AlreadyStored`. Retries must resend the saved bytes: another record at the
  same position, even the same document signed again, is refused as
  `Conflict` and logged, and the owner signs each position once.
- **The owner never reuses a position** (`Custody`, ADR 0006 point 1): a
  position is signed only when it is due (`Activation::due`: the calendar's
  index or the highest activated, whichever is greater), and is written as
  the highest activated, flushed to the device, before its record is
  returned. Within its slot the same bytes come back; another template is
  `AlreadySigned`. Nothing signs below the highest activated, after a
  restart or with the clock set back. One instance at a time holds a
  custody directory (`lock_dir`: `File::try_lock`, which is `flock` and
  also refuses a second instance in the same process, unlike a POSIX record
  lock; `Busy` otherwise): each instance decides from its own copy of
  `state`, and two would sign one position twice. Early activation reaches
  only the next position that is not skipped, and the application's verifier is called
  before anything is signed, without the custody's lock (it may call back
  into it). A skipped position is never signed nor its code released.
  Each custody file ends with the SHA-256 of its other bytes: `tree` and
  `state` are refused at `open` when it does not match, `secrets` when a
  position is signed, so a custody with damaged secrets still serves its
  published record. Do not read them without it: one bit flipped in the
  highest activated position signed that position again, one in the
  skipped positions signed a position whose key leaked, one in the
  interval took a week to 19 hours and exhausted the tree, and about half
  of all single-bit changes of `state` opened unnoticed.
  `OwnerTree` holds secrets in memory and enforces none of this: tests,
  examples and the testbed only.
- A remote DID GET takes no vote: `find_first_valid` returns the first record
  that passes the tree and signature checks (Kademlia §2.3), discards any
  that fail, and cancels the requests still in flight. The record is the
  owner's, but not necessarily its current position: a replica behind, or an
  empty one that saw no higher position, serves an older one. The caller
  compares the public key with the key in the VC, so do not treat `get` as
  proof that a key is current. Do not bring the vote back: replicas behind
  outvote the holder of the current position.
- A DID GET with a local copy returns it without asking the network, and no
  GET stores what it finds. **Repair** (`Server::repair`) is the one read that
  writes: the caller passes the record it was served, the position above it
  that its credential names and the SHA-256 of that key; one value lookup,
  bounded by `REPAIR_TIMEOUT` (5 s), goes past copies of the failed record,
  lower positions and records that do not verify, and refuses the expected
  record once a verified higher one has been met. The record found is
  written by the rules of a replica (`install`): it replaces a lower
  position, never a higher one nor another record at its own. Do not make
  GET write: it would store whatever a node served.
- **Republication repairs the holder** (`KademliaProtocol::republish`): when
  replicas answer `Stale`, the holder asks one of them, drawn at random, for
  its record (`FindValue`), and takes it if a replica holding its own would
  (`decide_locally` gives `VerifyAndReplace`, the signature verifies,
  `replace_if`). One fetch per record and republication bounds what made-up
  refusals cost; the random draw keeps one node that always refuses without
  showing anything from blocking every repair. The daily republication and
  the testbed's `push` both run it. It sends to the others of the `k`
  closest, the holder included (`select_responsible_nodes`, as `set`): sent
  to the `k` closest others, a replica gave the node after them a copy that
  every republication renewed, `k` + 1 copies of every record.
- The Status List GET keeps a quorum derived from `alpha`, not independently
  configurable: with `alpha = 3`, two byte-identical record responses, or `None`.
- **Persistence** (ADR 0006, points 5 and 6): with a data directory a
  replica's records survive a power cut. A write that cannot be made durable
  changes nothing (`WriteFailed`), and the STORE gets no answer, so the
  sender counts the replica as unavailable. When only the flush of the
  directory fails, after the rename (`Written::NotFlushed` from
  `write_durably`), memory takes the new record, as a restart would, and
  the write still reports `WriteFailed`; the custody likewise keeps the
  state it renamed into place and returns an error, so a position written
  as signed is never signed again. Do not keep the old value in memory
  there: memory and disk disagreed, and the custody signed a position twice.
  Until that file is written whole again, durably, it is unconfirmed: a
  write of the same bytes rewrites it before it answers (`renew_held`, the
  slot `unconfirmed`), and so no answer to the STORE while the disk still
  fails; the custody writes its whole state again before `pending` or
  `prepare` returns a record (`confirm`), and `pending` gives `None` while
  it cannot. Do not settle for flushing the directory again: a flush that
  succeeds after a failed one does not prove that the rename reached the
  device (PostgreSQL wiki, "Fsync Errors"); confirmed at once, a retry was
  answered `AlreadyStored`, and the custody released a record, while a
  power cut could still lose the rename and make that position signable
  again. A process restarted after such a failure takes the files it loads
  as they are.
  One store at a time holds a data directory (`DurableDir::open` takes
  `lock_dir` before `load`; another store on it is refused with
  `WouldBlock`). Do not drop the lock: each store decides from its own map
  of the files, and two stores on one directory both acknowledged a record
  for one key while only the file written last survived. Renewals of the same bytes reach
  the disk with the next flush (`DEFAULT_FLUSH_INTERVAL`, one day), in the
  file of renewals, keyed by the SHA-256 of the record each renews: a record
  file is written only when its record changes, and a renewal never extends
  a record written after it. Do not write a record file to renew it: with
  the expiry inside each record file, every hourly flush rewrote every
  record, about 7 KB to move 8 bytes. A power cut loses at most one interval
  of TTL, never a record; a damaged file of renewals loses the renewals. Expiries are wall
  clock times, so a record keeps the rest of its TTL across a restart; never
  restart a TTL from boot time. Each file ends with the SHA-256 of its other
  bytes, and `load` skips a file that does not match: records enter memory
  only verified, and `decide_locally` (a held record kept against another at
  its position) and `repair` (a held match returned) rely on it. Do not load
  a file without the hash: a byte the device changed in a signature leaves
  the form intact, and the replica served the damaged record, refused the
  valid one as `Conflict`, and returned it from a repair.
- **Marker**: once a DID record expires, its position is remembered for one
  more TTL from its expiry, in memory and in its file, charged to the
  budget. While it lives, a lower position is `Stale` without asking anyone
  (`Held::Marker` in `decide_locally`), a GET returns nothing below it, and
  a repair below it finds nothing; that position or a higher one goes
  through the network check, and a record written over the marker replaces
  it. Only a stored, verified record sets it; nothing extends it.
- An empty replica checks the network before a STORE (`rpc_store`,
  `network_check`), for every DID record (`store_needs_lookup`): the Status List
  is exempt. It asks the nodes closest to the key for the `seq` and SHA-256 of
  their record (`FindHash`, through `ValueSpiderCrawl::search`), asking all of
  them, leaving no cached copy, giving up after `STORE_LOOKUP_TIMEOUT` (2 s,
  below `RPC_TIMEOUT`, fetches included).
  - Before asking, it checks the form of the record for the key (`tree_form`,
    no signature): a record whose key is not the tree's at its position is
    `InvalidRecord` and starts no lookup.
  - A replica asks them all at once (`asking_everyone`), and in a later round all the
    nodes that answers added, instead of `alpha` per round: one round, sometimes two,
    instead of several, and a node it knows cannot be pushed out of the lookup before it
    is asked by made-up nodes closer to the key in an earlier answer
    (`a_neighbour_cannot_push_a_known_holder_out_of_the_store_check`). It still waits for
    every node it asked, including one pushed out since. A node that knows `k` nodes
    closer to the key than itself is not a replica by its own table and keeps `alpha`
    per round: asking all would ask `k` nodes per hop, most replaced at the next.
  - It fetches one record per distinct claim above `seq`, from the first
    node that made it, at most `k − 1`, each as soon as its claim arrives,
    while the lookup goes on (`fetches_claim`, `Fetches`). A fetched record
    counts only if it hashes to the claim, has the form for the key at a
    higher position, and its signature verifies (`shows_higher`), checked in
    the fetch's own task. One is enough: the first ends the check (a
    `select!` of the lookup and the records shown, which drops the lookup),
    and the replica stores it instead and answers `Stale`; with no room for
    it, `CapacityExceeded`, and no answer when its write fails, the incoming
    record staying out either way. Do not answer `Stale` there: the sender
    asks for the record as the proof of the refusal, and a replica that
    holds none counted as a refusal not shown. Do not move the
    fetches back after the lookup: a node that stays silent then spends the
    deadline, and the replica stored 5 while a holder had shown 6 at once
    (`a_silent_neighbour_does_not_keep_a_shown_higher_record_out`). Taken in
    the order they arrive, the claims of made-up nodes, asked only after the
    answer that names them, cannot use up the `k − 1` fetches before the
    nodes the replica knew
    (`made_up_claims_cannot_use_up_the_fetches_before_a_known_holder`).
  - Otherwise it verifies the signature of the record it was sent and stores
    it: when every node answered, when some did not, and when there was
    nobody to ask. A claim not shown, or not in time, refuses nothing.

  **Silence does not refuse** (ADR 0006, point 11). Under the earlier format
  the answers of other nodes were the only evidence that a record was
  authentic, so the check refused on silence, the fail-safe default of
  Saltzer and Schroeder. Here the record proves its own key and is itself the
  permission; the check only looks for evidence that it has been superseded.
  Do not make the check refuse on silence or on claims: one node answering
  under made-up ids would then veto every empty replica (Douceur, "The Sybil
  Attack"). Do not switch the check back to `FindValue` either: a hash answer
  fits in one datagram, a whole record takes about 7 KB in 5–6 fragments per
  holder, and a burst of STOREs made the replica drop the holders' fragmented
  answers (`MAX_REASSEMBLY_ENTRIES_PER_PEER`). Limit (`DESIGN.md`, section
  13): an empty replica that sees no higher record stores an authentic but
  superseded one, until a holder's or the owner's republication brings the
  higher one.
- There is no DELETE API or RPC. Active records are never removed explicitly;
  TTL expiry is the only record-removal mechanism.
- DHT key = the decoded suffix of the DID (`key_of_did`): `did:iiot:` then 43
  characters of base64url without padding, in canonical form (the text
  encodes back to itself, so one DID is one key), the SHA-256 of the
  canonical genesis.
- Invalid STORE requests return `InvalidRecord` and never add, replace, remove,
  or otherwise mutate routing contacts based on the unauthenticated `sender_id`.
- XOR distance is computed over the **full 256-bit id** (`Node.long_id: U256`,
  `primitive-types`) — **no folding**. Distinct ids never collide and the
  distance order is total/canonical, matching Python's arbitrary-precision
  `int(node_id.hex(), 16)`. Bucket ranges (`routing.rs`) are inclusive `U256`
  ranges over `[0, 2^256 - 1]`: the last value is `U256::MAX`, and 2^256, the
  width of the whole space, is not a `U256`. Compute a midpoint as
  `lo + (hi - lo) / 2`, and the width `hi - lo + 1` with `checked_add`: for the
  whole space it overflows (`random_id_in`). Never reintroduce a `u128`
  projection — it inverts ordering and collides ids.
- `STATUS_LIST_KEY = digest("status-list")` uses issuer-node
  verification instead of DID-owner verification.
- `issuer.bin` holds the issuer's raw ML-DSA-65 public key (1952 B); an old
  Dilithium-2 key (1312 B) is refused by its length. It is read lazily, on
  each issuer verification; if absent, only
  `STATUS_LIST_KEY` operations fail (normal DID records are not affected).
  `scripts/dht_node.rs` logs a warning at startup when the file is missing.

## Test suite structure
| File | Count | Notes |
|---|---|---|
| `tests/network_tests.rs` | 20 | Full multi-node integration tests (real UDP) |
| `tests/crypto_tests.rs` | 19 | Crypto layer unit + DID handler unit tests |
| `tests/routing_tests.rs` | 22 | Routing table unit tests |
| `tests/storage_tests.rs` | 20 | `ForgetfulStorage` unit tests (includes `insert_if_absent` and `replace_if` cases) |
| `tests/persistence_tests.rs` | 3 | A persistent replica over real UDP: its record served after a power cut with no peer; no answer when its disk refuses a write; once restarted, its record held by a joining node (pushed, or pulled by the joiner) but not sent to the seed met before its bootstrap lookup was over; the push alone, with the joiner's pull off, is a test of `src/network/mod.rs` |
| `tests/dht_integration.rs` | 1 | Legacy 3-node end-to-end scenario |
| `tests/scenarios/replication.rs` | 1 | replication to a joining node (3-node join) |
| `tests/scenarios/cache.rs` | 2 | SignatureCache hit-rate + false caching |
| `tests/scenarios/churn.rs` | 1 | Publisher leaves, record survives for new joiner |
| `tests/scenarios/worker_pool.rs` | 1 | 40-client burst, all responses delivered |
| `tests/scenarios/crypto.rs` | 4 | End-to-end crypto invariants (tamper, injection, downgrade, revocation) |
| `tests/quorum_tests.rs` | 16 | Real-UDP DID GET without a vote, multi-hop lookup, local fast-path, Status List quorum and update, retry of a publication, a rotation that fills empty replicas, and the network check of a STORE to an empty replica |
| `tests/repair_tests.rs` | 3 | Repair over real UDP: the expected record found, stored and served locally; no match without it; no answer |
| `tests/chain_tests.rs` | 8 | Positions of one DID over real UDP: a rotation that reaches every replica, the owner restoring empty replicas, refusals of `set` that count only once shown, forged and old genuine records at empty replicas |
| `tests/sync_tests.rs` | 4 (5 with `--features counters`) | The synchronization at start over real UDP, each node at its own loopback address: a node restarted empty at once, one restarted from its data directory after a rotation it missed, a seed that never bootstraps, a node whose seed is silent while another reaches it; with counters, a node that synchronizes once per listen, counted by its `ListKeys`, again after `stop` and `listen` |
| `src/**` (inline) | 328 | Module-level `#[test]` blocks (incl. the custody's acceptance cases and calendar, persistence and markers in `storage.rs` and `durable.rs`, Kademlia convergence, the bounds of a lookup, lookups without rounds against silent made-up nodes and in an honest network of 300 nodes, lookups against peers that name nodes at triples of their own, strict-quorum selection, XOR-metric regression, the 256-bit key space, fragmentation, the DID suffix and canonical JSON, the Merkle tree and genesis with a Python test vector, the owner's tree, the STORE rules, the holder's repair after `Stale`, the write of a repair, random message ids, the synchronization at start in `sync.rs`, and the protocol tests of `acceptance_tests.rs`); with `--features counters` 3 more, with `--features testbed` 4 more (the `FindHash` and `ListKeys` lie switches, and the skip of the synchronization) |

All tests are network-clean (loopback only) and run in parallel without interference when port ranges are respected.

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

When adding a new integration test use ports **16085+** and document them here (15900 is reserved below).

| 15900 | resilience test: Node A victim (host-exposed UDP, Docker only) |

## Examples

### `examples/cache_bench.rs`
Signature-cache benchmark in two isolated phases:
- **Phase 1** — DHT SET throughput (cached vs uncached clusters, no CPU contention).
- **Phase 2** — ML-DSA-65 verification micro-benchmark (records injected directly into local storage, sequential `get()` calls, zero network variance).

```bash
cargo run --release --example cache_bench
```

### `examples/topology_analysis.rs`
30-node DHT topology analyser. It publishes 100 authenticated DID records,
retrieves them from offset readers, and prints a concise diagnostic by default:

1. **Operation summary** — SET/GET success, latency, and local vs remote GET paths.
2. **Replication summary** — below/exact/above-`k` copy distribution.
3. **Global XOR placement** — physical holders vs globally closest nodes, explicitly independent of GET.
4. **Local FIND_NODE top-k** — exhaustive oracle comparison for every node and published target.
5. **Bucket invariants** — full 256-bit contiguous coverage, membership, uniqueness, and capacity.
6. **Routing convergence** — average buckets and primary peers per node.
7. **Final verdict** — `PASS`/`WARN`/`FAIL` per check with a non-zero exit for hard failures.

Pass `--verbose` to include full DID samples, storage tables, per-key placement,
complete inclusive bucket ranges and contents, and flat routing tables.

```bash
# default k=20 alpha=3, summary output
cargo run --release --example topology_analysis

# k=3 alpha=3, strict routing profile
cargo run --release --example topology_analysis -- 3 3

# full diagnostic output
cargo run --release --example topology_analysis -- 3 3 --verbose

# k=5 with DHT logs
RUST_LOG=info cargo run --release --example topology_analysis -- 5 2
```

Use this example to distinguish:
- **Local routing correctness**: each node returns its exact known primary top-k.
- **Global convergence and placement**: iterative crawls approach globally closest nodes.
- **Read availability**: a remote DID GET returns the first verified copy; local DID hits use the verified fast path.
- **Extra replicas**: retained copies are warnings, not evidence of a local XOR-ordering failure.

## Docker

### Demo (root `docker-compose.yaml`)
```
docker compose up --build            # 4 containers: seed, peer1, peer2, peer3
docker compose logs -f dht_peer_2   # follow a single container
```
The publisher builds a new DID and its position 0, publishes it, and writes the DID to
`/shared/did` (a temporary file, then a rename) on a volume it shares with the
retriever, which waits for the file and reads the record. The DID changes on
every run, since it is the hash of a genesis with new keys; the volume is a
tmpfs, emptied once no container uses it, so a retriever never reads the DID of
an earlier run. No key or seed is in `.env` or the compose file (ADR 0005, open
point 17). Environment variables per container: `NODE_PORT`, `IS_SEED`,
`BOOTSTRAP_ADDR`, `ROLE` (`publisher`|`retriever`), `RETRIEVE_KEY` (a DID to
read instead of the file), `DATA_DIR` (where the node keeps its records across
restarts; in memory without it), `RUST_LOG`.

Every Dockerfile builds on the Debian release it runs on (`bookworm`): the C
code of AWS-LC links against the builder's glibc, and a binary built on a newer
one (`__isoc23_strtol`, glibc 2.38) does not start on `debian:bookworm-slim`.

### Testbed (`testbed/`)
N nodes in Docker with configurable `k`, `alpha`, seeds and `tc netem` profiles
(LAN, WAN Europe, WAN Trans-Atlantic, from Verizon's published latencies).
```
testbed/testbed.py up --nodes 10 --k 3 --profile wan-eu   # --data-dir: records on disk across restarts; --no-sync: no synchronization at start
testbed/testbed.py ctl node-3 publish        # also: update, republish, push, get, lie on|v0|list|off, storage, routing
testbed/testbed.py get node-3 --from node-5
testbed/testbed.py pause node-10             # also: netem, stop, start, logs
testbed/testbed.py down
```
The binaries are built only with `--features testbed` (the image enables it).
With `up --data-dir` every node keeps its records in `/app/data` (`DATA_DIR`),
so a node stopped and started again comes back with them, as a replica with a
data directory after a power cut; without it a restarted node is empty.
With `up --no-sync` (`SYNC=0`, `Server::skip_synchronization`) no node asks
its neighbours for its records when it starts, so that a replica restarted
empty stays empty and the check of an empty replica runs on it: since the
synchronization at start, the attacks on a restarted replica (A1, A4, A5 of
`EXPERIMENTS.md`) need it.
Beyond about 30 nodes the host's neighbour table limit (`gc_thresh3`, 1024 by
default, shared by all containers) must be raised first, or nodes cannot send,
and so must the per-CPU receive backlog (`net.core.netdev_max_backlog`, 1000 by
default), or the host drops datagrams silently even without emulated loss: see
"More than about 30 nodes on one machine" in `testbed/README.md`.
A node keeps its DID's tree and published record: `publish` sends position
0, `update` signs the next position with its key and publishes it, and
`republish` sends the published record again with the saved bytes. `lie on`
(testbed builds only, `KademliaProtocol::set_lying`) makes it answer every
`FindHash` with a made-up position far ahead, `lie v0` with position 0 under
a made-up hash (`measure.py update|churn --lie v0`), and `lie list` makes it
answer `ListKeys` with the keys it holds far ahead under made-up hashes,
then made-up keys page after page (`measure.py sync --liars N`: a replica
restarted empty with the `N` nodes closest to it lying). `testbed/attack.py` adds
an attacker that reads the traffic and sends forged records (the owner's DID
and the public proof it read, its own key): `start --mode
race|burst|successor|spoof|persist`, then the `race` or `restart` scenario.
`successor` answers each STORE of a position 0 with a forged position 1;
`spoof` answers each `FindHash` with answers claiming a higher position from the
address of the node asked, under random ids (`--spoof-ids observed`, the
control, under the ids read on the wire). `testbed/measure.py publish`
measures publication time and when other nodes can read the record (`ctl
<node> new`, `ctl <node> watch`); `update` measures rotations, with replicas
restarted empty (`--restart`) and liars near the key (`--liars`); `churn`
counts the copies of a record over time while nodes crash, with liars;
`outage` freezes the owner, empties several replicas at once and counts what
the holders' republication (`ctl <node> push`) and the owner's return
restore. See
`testbed/README.md`. With `--counters` they also read every node's counters
(`ctl <node> counters`) before and after each operation.

`EXPERIMENTS.md` holds the experiments that validate the current code
(latency, traffic, check, rotation, attacks, liars, churn, owner offline, readers under attack, memory and writes, synchronization at start) with their setup
and results, and `experiments/<date>-<topic>/` the raw data of each campaign
with the script that ran it; rerun and update them when a change affects
them. `testbed/README.md` keeps the commands and the measurements that led to
fixes.

### Counters (`src/counters.rs`, feature `counters`)
Off by default; the `testbed` feature turns them on. Without the feature
`Counters` is an empty struct and its methods do nothing. They count, per node:
datagrams and bytes sent by message type (in `send_datagrams`, so first copies
and resends together, KADF header included); resends, split by whether the
peer's round trip was measured when the request was first sent; and the STORE
checks of empty replicas, by outcome (`invalid`, `nobody_to_ask`, `accepted`,
`accepted_with_silence`, `superseded`), the claims of a higher position
dropped because they were not shown (`unshown_claims`), lookup rounds and
duration, and the checks that fetched claimed records with their whole
duration (`fetches`, `fetch_duration_ms`).
`KademliaProtocol::counters` and `Server::counters` return a
`CounterSnapshot`; counters only grow, so a measurement is the difference of
two snapshots. Keep `MESSAGE_TYPES` in step with `rpc_message_name` when adding
a message type: an unknown name is not counted. The test
`every_message_type_is_counted` fails until they match, and every `match` on
`RpcMessage` lists all variants, so a new one does not compile until each
place handles it.

### Resilience / attack test (`resilience/docker-compose.yaml`)
```
cd resilience
docker compose up --build                         # 120 s attack, Node A capped at 2 cores
DURATION_SECS=300 CONCURRENCY=40 docker compose up --build   # custom intensity
```
Node A (victim) pre-seeds 5 records; Node B (attacker) floods with valid/invalid
SETs and GETs. Final report shows timeout rate and security verdict.
See `resilience/README.md` for full details.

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

- **Message sequences** (`*.mmd`, Mermaid): every exchange between nodes.
  They use the theme in `docs/design/mermaid.json` (Lato, navy actors, no
  mirrored actors):
  ```
  cd docs/design && mmdc -c mermaid.json -i store-check.mmd -o store-check.png -b white -s 2
  ```
  A `rect` with a low-opacity colour marks the outcome of a branch:
  `rgba(47, 143, 78, 0.10)` stored, `rgba(201, 138, 27, 0.10)` `Stale` or
  `Conflict`, `rgba(192, 57, 43, 0.07)` refused. In a sequence diagram a `;`
  ends the statement, so do not use it inside a note or a message. On Ubuntu
  23.10+ headless Chrome needs `-p` with a puppeteer config holding
  `{"args": ["--no-sandbox"]}`.
- **Structures** (`*.tex`, TikZ): the tree of keys (`key-tree`), the
  derivation of a DID (`did-creation`), two nodes, their layers and what
  the layers exchange (`architecture`). They share `figure-style.tex` (Lato and the colours of
  the Mermaid theme) and are built with XeLaTeX, then turned into PNG with
  `pdftoppm`, keeping the build files out of the repository:
  ```
  cd docs/design && xelatex -output-directory=/tmp key-tree.tex && pdftoppm -png -r 220 -singlefile /tmp/key-tree.pdf key-tree
  ```
- **Rules** are tables in `DESIGN.md`, not figures: the decision of a
  replica (section 7) is a table of what it holds against what it receives.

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

When the conversation is approaching context limits and a `/compact` is imminent,
write a file `RESUME_BEFORE_COMPACT.md` in the project root **before** the compact
happens. This file lets the next context window pick up exactly where the session
left off.

The file must contain:
1. **Current task** — what the user is working on right now, in one sentence.
2. **Pending actions** — any commits not yet created, PRs not yet opened, commands
   not yet run, open questions awaiting an answer.
3. **Key decisions made this session** — non-obvious choices and why they were made
   (architecture, algorithm, workaround). Skip anything obvious from the code.
4. **Files changed** — list of modified files with one-line summaries of what changed.
5. **Known issues / blockers** — anything broken, half-finished, or needing follow-up.

Keep it concise (≤ 60 lines). The file is ephemeral: delete it once the first
message of the new session confirms the context has been picked up.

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
