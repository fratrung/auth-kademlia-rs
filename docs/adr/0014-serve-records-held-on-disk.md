# 0014. Serve records held on disk beyond the storage budget

Status: Accepted, 2026-12-13. Amends [ADR 0010](0010-preserve-replica-state-on-restart.md)
for a live record held on disk beyond the budget.

## Context

A replica reopened with a budget below what its directory holds keeps a
live DID record that does not fit in its file, with its position, SHA-256
and times in memory (ADR 0010). That record protects its position and its
content, but the replica did not serve it, list it, send it or renew it.
Readers and empty replicas checking the network went to other replicas,
which cost one more step and gave no help against a lower position.
Holders kept republishing the record to the replica, which answered
`CapacityExceeded` without renewing it. The record then expired there
within one TTL, while the replica still counted among the closest nodes
to its key.

## Decision

A live record held on disk is a replica's copy like a record in memory.
Its bytes stay in its file and come into memory only while an answer or a
send needs them.

- `FindValue` reads it from its file and serves it once its bytes hash to
  the SHA-256 in memory. At most `MAX_DISK_READS` (8) files are read at
  once for other nodes. Beyond that, or when the file no longer holds the
  record, the answer is the closest nodes, as for a key not held.
- `FindHash` and the lists of the startup synchronization answer from
  memory, with the position and SHA-256 and no read. The startup pull does
  not fetch a record held on disk again.
- Its own bytes, received again without room in memory, renew it on disk
  and answer `AlreadyStored`, without the network check. The renewal
  reaches the file of renewals with the next flush. With room, they bring
  it back into memory, as before.
- The daily republication and the replication to a new node send it,
  read from its file when its turn comes. They wait for a read instead of
  giving up. A replacement after `Stale` compares with its bytes read back,
  matched by the SHA-256 in memory.
- A local GET and a repair read it from its file.

## Consequences and checks

A lowered budget no longer reduces the replicas of a record. It costs
flash reads and, while a read runs, up to `MAX_DISK_READS` records of
memory outside the budget: 8 × 255 KiB at most, 8 × 6 KB for ordinary
records. Reads do not wear flash. The record files and the wire format do
not change.

A file damaged after the store opened leaves the replica claiming in
`FindHash` and in its lists a record it cannot show. A requester treats
that as a claim without a record, which the rules already allow for.

[Storage tests](../../src/storage.rs) cover renewal without room across a
restart, replacement matched by the SHA-256, reads for a republication
and for a served read, and the bound on reads.
[Handler tests](../../src/protocol/handlers.rs) cover `FindValue` from the
file, `FindHash` from memory and a damaged file.
[Synchronization tests](../../src/protocol/sync.rs) cover the list and the
pull that does not fetch the record again.
