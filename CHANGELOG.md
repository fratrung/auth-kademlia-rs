# Changelog

All notable changes to this project are documented in this file. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). No version
has been released yet.

## [Unreleased]

### Breaking changes

This release changes the format of DIDs, of DID Documents and of the messages
between nodes. **Nodes of earlier releases cannot exchange messages with nodes
of this release**, so a network must be upgraded as a whole. Records published
by earlier releases cannot be carried over: each device creates a new DID.
[docs/integration.md](docs/integration.md) describes the migration of an
application.

- **Rust API**. Rename `protocol::KademliaProtocol` to
  `protocol::AuthKademliaProtocol`. The wire format is unchanged by the rename.
- **Construction**. Replace positional `Server::new` with
  `Server::try_from(ServerConfig)`. The low-level protocol constructor
  takes `AuthKademliaConfig` in place of k and alpha and returns a Result.
  Reject zero k and alpha below 3 at construction. Python raises
  `ValueError` for these settings before opening storage.
- **DIDs** are self-certifying: `did:iiot:` followed by the base64url SHA-256
  of a genesis that commits the initial document body and the root of a tree
  of 64 rotation keys, each with an activation code. The DHT key is the
  decoded hash. DIDs based on a UUID are refused.
- **DID Documents** carry `seq`, the position of their key in the tree (0 to
  62; 63 is reserved), `prev` from position 1, and `treeProof`: the genesis,
  the activation code of the position and its Merkle path. They must be in
  canonical JSON: printable ASCII, sorted keys, no whitespace, integers within
  ±(2^53 − 1).
- **Rotations** carry no `auth_signature`: position N is signed by the key the
  tree commits to at N, and any position may follow any lower one.
- **Wire protocol:**
  - `Update` and `UpdateResult` are removed: every position is published with
    `Store`;
  - `StoreResult` adds `Stale`;
  - `FindHashHit` carries the position of the record held;
  - message ids are drawn at random for each request;
  - `ListKeys` and `KeyList`, at the end of the messages, for the
    synchronization of a node that starts.
- **Rust API:**
  - `Server::set` and `Server::set_detailed` publish any position;
    `Server::update` is removed, and `Server::update_status_list(value)`
    replaces it for the Status List;
  - `SetReport` adds `stale_rejections` and `unproven_refusals`, and
    `SetRejection` adds `NewerVersion`;
  - `SignatureVerifierHandler::handle_update_verification` is removed;
  - a lookup keys a contact by its id, IP address and port instead of its
    id: `NodeHeap::remove` takes nodes, `NodeHeap::contacted` holds nodes,
    `NodeHeap::closest_matching` takes a rank instead of a filter, and
    `SpiderCrawl::find_round` and `find_round_limited` return their answers
    by node; `SpiderProtocol::failing_among` is replaced by `held_among`,
    which gives the reported nodes the routing table holds at that address,
    each `Held::Live` or `Held::Failing`;
  - `Server::listen` refuses an `alpha` below `MIN_ALPHA` (3) with
    `InvalidInput`, before it binds. With 1, a lookup asked an id at one
    address besides the one its routing table holds, and one answer was
    the Status List quorum;
  - `SetRejection::ExistingRecord` is split into `SignedAgain`, the same
    document at that position signed again, and `OtherDocument`, another
    document signed by the key of that position. The publisher knew the
    kind and reported both alike, so an owner could not tell its own second
    signature from a leaked key. When replicas show both, `OtherDocument`
    decides.
- **Python API:** `Server.update` is removed: `set` publishes every position,
  and `update_status_list(value)` replaces the Status List. The `set_detailed`
  report adds `stale_rejections` and `unproven_refusals`, and the reason
  `newer_version`; the reason `existing_record` becomes `signed_again` or
  `other_document`, as in Rust. Keys are DIDs. `Ed25519KeyManager` is
  removed. `listen` raises `RuntimeError` with an `alpha` below 3.
- **Reassembly:** `fragmentation::Reassembly` and `REASSEMBLY_BUDGET`
  replace `ReassemblyEntry`, `MAX_REASSEMBLY_ENTRIES`,
  `MAX_REASSEMBLY_ENTRIES_PER_PEER` and `REASSEMBLY_GC_INTERVAL`.
- **Persistent startup and key custody** require synchronized Linux time
  by default. Without it, opening a data directory or opening or
  provisioning a custody fails before touching files. Offline devices
  with a verified RTC and other platforms can supply a [LocalClock](docs/integration.md#time-at-startup)
  in Rust and Python. Once open, expiry and rotation advance by elapsed
  time, including suspend on Linux. Existing files and wire records keep
  their format.

### Added

- Rust and Python servers can start a join with `bootstrap_background`
  and observe its completion with `wait_bootstrap`. A DID GET may use
  the first live contact and retry a provisional network miss once
  after a successful join. The existing `bootstrap` still waits.

- `dht_node` accepts a [stable routing ID](docs/integration.md#routing-identity)
  in `NODE_ID`. The four Compose services each reuse a distinct ID after
  restart and rebuild their routing tables from live contacts.

- [S1 completion events](docs/maintenance/testing.md#s1-events) for shell
  agents. Each pilot or full run saves its logs locally and reports a single
  JSON result with a matching exit code.

- Owner custody: the `custody` module, with the `Custody` trait and
  `FileCustody`, and the Python class `Custody`. A custody keeps a DID's
  seeds and codes, its calendar of rotations and its records in a
  directory only the process's user can read. It signs a position only when
  its slot has come, writes it as the highest activated position before the
  record leaves, returns the same bytes for a retry, and never signs below
  the highest activated, also after a restart or with the clock set back.
  Before its slot only the next position can be activated, with an
  authorization checked by a verifier the application supplies. A position
  can be skipped for good. The application writes one template of the
  document, and no method returns a private key, a seed or an unreleased
  code. A template whose record would be longer than 255 KiB, the longest a
  record may be, is refused before its position is activated. Publishing a record erases the secrets below it. One instance at a
  time holds a custody's directory, through an exclusive lock: another
  opening or provisioning of it fails with `CustodyError::Busy`
  (`RuntimeError` in Python) until the first is dropped or its process
  ends. Each file of the custody ends with the SHA-256 of its other bytes,
  and a file that does not match it is refused with `CustodyError::Damaged`
  (`RuntimeError` in Python): the calendar and the state when the custody
  opens, the secrets when a position is signed.
- Persistent replica storage: `ForgetfulStorage::persistent(dir, ttl,
  max_storage_bytes)`, `Server(data_dir=..., flush_secs=86400)` in Python and
  `DATA_DIR` in `dht_node`. A replica keeps each record in a file, written to
  the device before it acknowledges the record, and serves it again after a
  restart with the rest of its TTL. A record file is written only when its
  record changes: the expiries that renewals move later are written once a
  day, all in one file, each with the SHA-256 of the record it renews, so
  that it never extends another record. A STORE
  whose record cannot be written gets no answer. Each file ends with the
  SHA-256 of its other bytes, and a file that does not match it is not
  loaded. A node that starts with
  records sends them to the nodes it meets only once it has joined, so that
  a restarted replica does not give a superseded record to nodes outside the
  `k` closest.
- Synchronization at start: each time a node starts listening, once it has
  joined (also when its seeds do not answer and another node reaches it),
  it asks half of its `k` closest neighbours, and at
  least ten (the ten closest it knows when `k` is small), spread
  across the tree of ids and one per IP address, for the keys it should hold
  with the position and SHA-256 of each record (`ListKeys`, one datagram
  per page), and fetches the records it lacks or holds at a lower position,
  each verified as any replica verifies it, within 30 s per pass. The lists are
  waited for 5 s at most, so a neighbour slow to send its pages cannot hold
  the fetches back until the deadline. A node restarted
  empty, or from its data directory after missing rotations, holds its
  records again without waiting for the daily republication. A node answers
  one page at a time. A neighbour that twice does not show a record it
  listed (it holds none, shows another that is not a higher position or
  one that fails its checks, or does not answer) is asked for no more
  records during that pass.
- A partial startup synchronization retries once after 30–35 seconds.
  The node asks its current healthy contacts for fresh lists. It reports
  incomplete work separately from a full store or a failed disk write,
  both of which stop the pull without retry. Stopping cancels the wait.
- The marker of an expired DID record: its position is remembered for one
  more TTL, also across restarts, so that a replay of a lower position is
  refused even when no node answers the check, and a GET or a repair returns
  nothing below it.
- `Server::repair` and the Python `Server.repair(did, failed_record, seq,
  key_hash)`: when a served record fails the application's check, the node
  fetches the record at the position and with the key the credential names,
  verifies it and stores it, so the next `get` serves it locally.
- A holder whose republication a replica refuses as stale asks one such
  replica, drawn at random, for its record, and takes it if it is a valid
  higher position. The testbed's `push` command reports it as `repaired`.
- The `auth_handler::tree` module: leaf and node hashes, membership paths,
  the genesis, and the check of a record against the tree its DID commits to;
  `auth_handler::owner::OwnerTree`, the owner's tree with its secrets in
  memory.
- Key pairs derived from a 32-byte seed: `MlDsa65KeyPair::from_seed` in Rust
  and `MlDsaKeyManager.keypair_from_seed` in Python.
- The `auth_handler::did` module: DID suffix and canonical form.
- Atomic replacement of a stored record by a verified higher position
  (`ForgetfulStorage::replace_if`).
- A network check of empty replicas: a record is refused as stale only when
  a node shows a verified higher position, which the replica then stores; a
  claim, a silence or another record at the same position refuses nothing.
  Each claimed record is fetched as soon as its claim arrives, and the first
  one verified ends the check, so a silent node cannot spend the time a
  record shown at once needs.
- Testbed: a tree of rotation keys on each node; attack modes that forge a
  record after every position seen (`race`, `burst`, `successor`, `persist`)
  and spoof `FindHash` answers (`spoof`); a testbed-only switch that makes a
  node lie in `FindHash`, claiming a position far ahead (`lie on`) or
  position 0 under a made-up hash (`lie v0`); measurement modes for rotations
  with liars (`update --liars`), copies under churn (`churn`), and replicas
  lost while the owner is offline (`outage`, with the `push` command), with
  what readers in the network and joining readers get then (`--reads`,
  `--joiners`); `up --data-dir`, which keeps every node's records on disk
  across its restarts; a switch that makes a node list, in `ListKeys`, the
  keys it holds far ahead and made-up keys page after page (`lie list`), and
  a measurement mode for a replica restarted empty with such liars around it
  (`measure.py sync`); `up --no-sync`, with which no node asks its neighbours
  for its records when it starts, so that the check of a replica restarted
  empty can still be measured.
- Counters for the outcomes of the network check (`accepted`,
  `accepted_with_silence`, `superseded`) and for the claims of a higher
  position dropped because they were not shown (`unshown_claims`).
- With the feature `counters`, `Server::take_lookups` returns each lookup the
  node ended since the last call, with its kind, its end, whether it was cut
  short, the requests it sent and its duration, and the most requests the
  node had waiting for an answer at one time; each call starts both again.
  The testbed reads it with `ctl NODE lookups` and `measure.py lookups`, and
  `measure.py publish` leaves out the nodes that are not running.
- Documentation: an integration guide, the evaluation in `EXPERIMENTS.md`
  with its raw data in `experiments/`, and new diagrams in `DESIGN.md`.

### Changed

- Each server admits four application GETs at a time by default. Change
  this with Rust `set_max_concurrent_gets` or Python `max_concurrent_gets=`.
  The `dht_node` retriever joins in the background. The publisher keeps
  waiting for discovery. Both respect `MAX_CONCURRENT_GETS`.

- Startup synchronization now checks new DID placements with bounded
  Kademlia lookups. A completed lookup showing `k` closer respondents
  prevents an extra fetch. Inconclusive checks still allow the usual
  verified fetch. Existing replicas can still receive rotations.

- With a data directory, a replica writes new and changed records on a
  dedicated thread. Other keys in the same shard remain readable. A GET
  that encounters a write of its own key waits up to one second and
  returns `None` on timeout. A full write queue leaves the STORE
  unacknowledged. The record and message formats are unchanged (ADR 0009).

- A replica queues only 32-byte keys for daily republication and for nodes
  that join or return. It reads the current record when ready to send.
  Previously a queued copy could be sent even after a rotation or expiry.
  The daily pass also skips records renewed while it was looking up peers.
- A publication or republication serializes one STORE for all replicas.
  Each send uses one temporary datagram buffer and keeps its own message
  and fragment ids. The wire format and retry rules are unchanged.
- A publication sends the record once more to a replica that sent a
  receipt but no answer, and counts its answer. With dead nodes in its
  table, an empty replica's check outlasts the publisher's copies and it
  answers once, at about 2.05 s. On the testbed, before this change, with
  27 of 127 nodes killed and 0.5% loss, 16 of 400 publications were
  `Degraded`, 15 of them because that answer was lost while the replica
  held the record. In a paired run of both versions, none of 400 was
  degraded with the change, against 8 without it, at the same traffic and
  latency. A replica that sent nothing is not asked again.
- An empty replica whose check verifies a higher position but cannot store
  it answers `CapacityExceeded` when it has no room for it, and nothing
  when its disk refuses the write. It answered `Stale`, so the publisher
  asked it for a record it did not hold and counted a refusal not shown.
- A neighbour answering `ListKeys` counts itself among the `k` nodes
  closest to each key: it listed a key to the node after the `k` closest
  when it was one of them, and that node took a copy beyond the `k`
  closest, which the owner's rotations never reach.
- Opening a persistent store removes no file from its directory: it
  removed every file whose name ended in `.tmp`, those of other programs
  included. A temporary file that a crash leaves is never loaded, and the
  next write of its key replaces it.
- With `k` = 1, a publication whose one replica due is the publishing node
  is `Complete`, one replica of one, when peers answered its lookup: it was
  reported `Degraded`, with one replica unavailable, as if the node were
  cut off. A node that no peer answers still reports `Degraded`.
- `Server::listen` (`listen` in Python) on a server that already listens
  fails with `AlreadyExists` (`RuntimeError` in Python) before it binds
  anything: it started a second socket and set of tasks in place of the
  first, whose tasks kept running with their socket after `stop` and after
  the server was dropped.
- `Server::stop` writes the renewals of a persistent store after its tasks
  have ended, and one write of the file of renewals runs at a time: a
  renewal the node acknowledged while stopping stayed in memory only, and a
  daily flush still running could leave older renewals in the file.
- A node republishes the records it holds once a day instead of every hour,
  those that no other node sent it during the day; buckets are still
  refreshed every hour.
- `Server.stats()` and the `[stats]` log line count the records without
  copying them: each count copied every record the node held, every minute
  for the log line.
- A republication goes to the others of the `k` nodes closest to the key,
  the node that republishes included, as a publication: a replica sent it
  to `k` other nodes, and the node after the `k` closest kept a copy of
  every record, renewed every day.
- A node that joins, after the lookup of its own id, looks up a random id in
  each bucket further away than its closest neighbour, as Kademlia's join
  ends, before it sends records to the nodes it meets and asks its
  neighbours for its own: it knew only the nodes near its id until the
  hourly refresh.
- A receiver takes every fragmented message the sender lets through, up to
  256 KiB: it counted a partly filled last fragment as full and dropped
  messages of 261 801 to 262 144 bytes.
- Record expiries are wall clock times (milliseconds since the Unix epoch)
  instead of the process's monotonic clock, so that a record keeps its TTL
  across a restart. `StorageWriteStatus` and `ReplaceStatus` add
  `WriteFailed`; `rules::decide_locally` takes what the replica holds as a
  `Held` (a record, a marker, or nothing).
- A replica keeps one record per DID and replaces it with any verified
  higher position. A lower position is refused as `Stale`, and another
  record at the same position as `Conflict`, logged as duplicity or as a
  repeated signing.
- `set` and `set_detailed` read no copy first: they find the closest nodes and
  send the record. A replica that refuses it counts only once it shows a
  record that proves the refusal: `signed_again` means a replica showed the
  same document at that position signed again, `other_document` another
  document signed by the key of that position, `newer_version` a valid
  higher position. Any other refusal, or an `InvalidRecord` answer, makes
  the outcome `degraded`, or `replica_conflict` when no replica stored the
  record.
- The Docker demonstration shares the new DID between publisher and retriever
  through a temporary volume.

### Fixed

- When sending records to a new or returning node, the sender now counts
  itself among the replicas closer to each key. With `k = 20`, this keeps
  a known 21st node out and allows a 20th node even when the sender knows
  fewer than 20 other contacts.

- The testbed's `measure.py sync` now observes both passes, attributes
  the target record to its actual installation and saves each round
  atomically. An unfinished pull or a missing measurement fails the series.
  The new S1 runner checks the image and control command before the pilot.

- `set_detailed` now checks a live local record held only on disk before
  publishing and again if the local replica refuses the write. Previously,
  the publisher could report `ReplicaConflict` even when its own copy proved
  `SignedAgain`, `OtherDocument` or `NewerVersion`.

### Removed

- DIDs based on UUIDs, the `auth_signature` of updates, the `Update` request,
  and the `uuid` dependency.
- Ed25519 and RSA signing and verification, `Ed25519KeyManager` in Python,
  and the `ed25519-dalek` and `rsa` dependencies. No record could use them:
  records are signed with ML-DSA-65 only.

### Security

- A lookup stops after 10 s, or after 8 × (`k` + `alpha`) requests (184
  with the default `k` = 20). A peer that answered every request with
  closer nodes made up on the spot kept a lookup going without end: the
  daily republication, which sends one record after another, stopped for
  every record, and so did `set`, `get`, the join of a node, and Python's
  `stop()`, which waits for them. A publication whose lookup stopped with
  nodes left to ask reports `Degraded`, since closer nodes may lack the
  record; a read that has found no valid record by then returns `None`.
- A lookup no longer waits for whole rounds (Kademlia §2.3): as soon as a
  request answers, fails, or goes unanswered for the wait before its first
  resend (500 ms for a node never heard from), it asks the next closest
  node; the request set aside goes on, and its answer still counts. One
  peer that reported 20 made-up nodes closer to the key than the holder, at
  addresses where nobody answers, held four rounds of 2.5 s and the whole
  10 s of a read, which returned `None`, and of a publication, which
  reported `Degraded`; the read now finds the record in about 3 s. The
  check of an empty replica and the quorum read of the Status List still
  ask in rounds.
- A lookup of nodes returns only nodes that answered, the `k` closest of
  them, also when it was cut short: it returned the closest nodes it had
  met, asked or not, and a publication or the daily republication sent its
  record to addresses an attacker had made up. In Rust,
  `ValueSpiderCrawl::find` now returns the first value an answer carries,
  and `SpiderProtocol` adds `set_aside_after`, with a default.
- A lookup takes a contact as its id, IP address and port together, as
  Kademlia does: an id named at several addresses is asked at the one the
  routing table holds, first, and at up to `alpha` others, and a lookup of
  nodes returns it at the table's one if it answered. It asked an id only at the first
  address named for it, so one answer that named the holder at an address
  where nobody listens, or where the attacker answered under the holder's
  id with a forged record, hid the holder from a read. An answer naming an
  id twice counts once, an address that does not parse is dropped, and the
  addresses of one id take one place among the `k` closest. A failure
  counts against a contact only when the request went to the address the
  routing table holds for it.
- The partial messages a node reassembles hold at most 8 MiB, counted on the
  fragments that have arrived, and when a fragment does not fit the oldest
  leave, whoever sent them; a fragment other than the last must be full. The
  limit was 64 partial messages, 8 per address and port, and a full node
  refused the new one: 64 KADF headers of 12 bytes from 8 ports, sent again
  every 10 s, kept every record out of a node (no STORE, no Status List
  update, no answer carrying a record), and a gateway reading 64 DIDs at
  once filled the 64 places with its own answers, so that 15 of 100 reads
  came back empty on the Docker testbed (127 nodes, LAN).
- A routing table holds at most 1583 buckets, whatever ids it is sent. A
  full bucket that does not cover the node's id splits while its depth is
  not a multiple of 5 (Kademlia §4.2), and the depth is now that of the
  bucket's range: it was the prefix its contacts shared, which the sender
  of the ids chooses. 21 ids sharing 251 bits split a far bucket into 253,
  250 of them empty, and 2520 ids from one address made 29 409 buckets: the
  slowest insert took 135 ms with the table locked, and the hourly refresh
  started one lookup per bucket at once. The bucket of an id is now found by
  a binary search. With random ids the table is the same as before.
- A peer can no longer crash the task that sends it a record by answering
  with receipts without end: each receipt makes the next copy wait longer,
  never beyond the call's deadline. About 64 receipts for one STORE
  overflowed the clock, and the panic ended the daily republication until
  the node restarted, a replication to a new node, or the caller's `set`.
  A replication to a new node that ends in a panic also gives its place in
  the queue back: kept, 256 of them stopped every later one.
- One persistent store at a time holds a data directory, through an
  exclusive lock taken before it reads the directory: another
  `ForgetfulStorage::persistent` on it fails with `WouldBlock`
  (`RuntimeError` from `Server(data_dir=...)` in Python) until the first is
  dropped or its process ends; a `Server` dropped without `stop` lets go of
  it once its tasks end, as of its port. Two stores on one directory both
  acknowledged a record for one key, and only the file written last
  survived a restart.
- A durable write whose file was renamed into place but whose directory
  could not be flushed no longer leaves memory behind the disk: a replica
  holds the new record, unconfirmed, and the custody holds the position as
  signed, where it signed that position a second time. Until the file is
  written whole again, durably, nothing confirms or releases that record:
  the same bytes again get no answer at a replica, the custody's
  `pending()` returns `None` and `prepare` an error, and the next attempt
  writes the file again. A flush that succeeds after a failed one does not
  prove that the rename reached the device: a retry was answered
  `AlreadyStored`, and the custody released the record, while a power cut
  could still lose the rename and make the position signable again.
- A renewal of the same bytes no longer moves a record's expiry earlier: it
  keeps the later of the record's last renewal and the clock. A replica
  restarted with its clock set back, as a board without a battery-backed
  clock before it has the network's time, renewed the records its
  neighbours sent it again to the clock's time; once the clock was right
  they had expired with their markers, the replica stopped serving them,
  pruning removed their files, and a lower position of those DIDs went
  through the network check instead of being refused. A record whose file
  was written again because its directory had not been flushed kept the
  short expiry on disk as well. A record written while the clock was ahead
  now keeps that later expiry.
- A replica restarted with a storage budget below what its data directory
  holds no longer forgets the records left out. A live DID record beyond
  the budget stays in its file and is held as the marker of its position,
  so a lower position is stale; its renewal is kept, its own bytes take it
  back once they fit, and a restart with a budget that holds it serves it
  again. Left out of memory with nothing in its place, its key was empty: a
  lower position that no neighbour contradicted was stored over its file,
  and the record was lost for good. The directory is read one file at a
  time: opening it took the memory of every file, whatever the budget. A
  budget that cannot hold even the positions refuses to open
  (`InvalidInput`, `RuntimeError` from `Server(data_dir=...)` in Python).
- When a replica accepts the same bytes after a record held on disk has
  expired, it saves the new expiry before answering `Stored`. Before the
  next pruning pass it used to answer `AlreadyStored` and keep the new
  expiry only in memory. A power cut then left the replica without a live
  copy on restart.
- A replica holding a live record on disk, beyond a lowered storage
  budget, no longer takes another valid record at the same position over
  it. It held that record by its position alone, as the marker of an
  expired record: a smaller record at the same position, signed by its key,
  went through the network check, was stored over the file and served from
  then on. The SHA-256 of the record, already in memory, now tells the two
  apart without reading the file: the replica answers `Conflict` and keeps
  its record, as it does with the record in memory, the synchronization of
  a node that starts does not fetch the other record, and a read or a
  repair does not return it from other nodes. Once the other record's
  signature verifies, the replica reads its own from the file, only to log
  whether the other is the same document signed again or another document
  signed by the key of that position, as it does with the record in memory.
- A record held on disk beyond a lowered storage budget is served, listed,
  sent and renewed again, read from its file when a request or its turn
  needs it, at most eight files at once for other nodes. The replica
  answered as if it did not hold the record: readers went elsewhere, it
  gave no position to an empty replica checking the network, and its
  holders' republications found no room and left it unrenewed, so that it
  expired within a TTL although the replica was still among the closest
  nodes to its key. Its own bytes received again now renew it on disk,
  without the network check.
- The marker of an expired DID record keeps the SHA-256 of the record with
  its position. Another record at that position is refused as a conflict
  once its signature verifies, without the network check, as it is against
  a live record: with the position alone, another record at it, signed by a
  stolen key of that position, was stored once the check found nothing
  higher. A marker costs 48 bytes of the storage budget besides its key,
  where it cost 16. Marker files of earlier versions still load, without
  the SHA-256; an earlier version does not load the new marker files.
- `ForgetfulStorage` checks the current DID marker atomically on write.
  If a marker appeared while a STORE waited for the network, the pending
  write could previously overwrite it. Both `set` and `insert_if_absent`
  now return `Conflict` for a lower position or different bytes at the
  same position when the marker has a digest. Older markers still reject
  lower positions.
- `MlDsaKeyManager.store_private_key` writes the private key readable by its
  owner only (`0600`), through a new file renamed over the old one: it was
  created with the permissions of the umask, usually readable by every user
  of the machine, and a file written over kept its own.
- The Status List no longer goes through the signature cache: it is checked
  with the key in `issuer.bin`, which may be replaced while the node runs,
  and with `sig_cache` on a node kept for an hour accepting a list the
  replaced key signed, or refusing one the new key signed.
- Every record proves its own key from its DID: no node, under any number of
  made-up ids, can make a replica store a record the owner did not sign.
- Theft of the current key does not allow signing another position: each
  position's key is committed in the tree, and its activation code stays
  private until the owner publishes that position.
- A lower position cannot replace a higher one at a replica that holds the
  DID, nor at an empty replica that can see a holder of a higher position.
- One node can no longer stop a DID from being created or rotated: claims of
  a later position, silence and refusals not shown refuse nothing.
- Known limits: an empty replica that sees no higher position may store an
  authentic but superseded record, so readers rely on their credential check
  of the key; made-up ids can still fill routing tables and delay a check.
  See `DESIGN.md` and `EXPERIMENTS.md`.

## Earlier changes

Changes before this file was started are recorded in the Git history. Those
that changed the wire format or the API:

- 2026-11-09: SHA-256 keys, 256-bit node ids and the canonical UUID.
- 2026-11-08: message and fragment ids start at random values.
- 2026-11-07: records signed with ML-DSA-65 from `aws-lc-rs`; ephemeral
  ML-KEM-768 key manager.
- 2026-11-04: network check of empty replicas, `FindHash`, and resends of lost
  requests.
- 2026-09-02: DID records bound to their DHT keys; delete operations and peer
  bans removed.
- 2026-08-22: iterative quorum reads and a two-week record expiry.
- 2026-04-27: application-level fragmentation of post-quantum records.
