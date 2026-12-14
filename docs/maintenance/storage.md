# Storage and persistence

[Contributor guide](../../AGENTS.md) · [Design](../../DESIGN.md) · [Decisions](../adr/README.md)

| File | Role |
|---|---|
| `src/clock.rs` | `LocalClock` for persistent expiry and the custody calendar (ADR 0013), elapsed time alone for RAM |
| `src/storage.rs` | `ForgetfulStorage`: sharded TTL store (`DashMap`), 14-day TTL, byte budget (512 MiB default), `insert_if_absent`, `replace_if`, `live_count`, optional persistence, markers of expired records |
| `src/storage/writer.rs` | Persistent writer, per-key serialization, bounded waits and shutdown (ADR 0009) |
| `src/durable.rs` | The files of a persistent store (`write_durably`, `load_each`, the file of renewals) and the lock of a directory (`lock_dir`), shared with the custody |

## Concurrency and acknowledgements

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

## Recovery, renewal and records beyond the RAM budget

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

## Expired records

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
