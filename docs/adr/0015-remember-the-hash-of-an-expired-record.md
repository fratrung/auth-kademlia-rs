# 0015. Remember the SHA-256 of an expired record with its position

Status: Accepted, 2026-12-13. Amends [ADR 0006](0006-merkle-committed-rotation-keys.md),
point 6, and [ADR 0007](0007-pull-records-when-a-node-starts.md), point 4.

## Context

Once a DID record expires, a replica keeps the marker of its position for
one more TTL (ADR 0006, point 6), so that a lower position is stale without
asking anyone. The marker held the position and its deadline only. ADR 0006
lets a verified record at that position through the network check "subject
to the same-position conflict rules", but with the position alone the
replica could not tell its record from another one at that position. The
check looks only for a higher position, so another record at it, signed by
a stolen key of that position, was stored once nobody showed a higher one.
Against a record held in memory or on disk the same record is a
`Conflict`.

## Decision

The marker keeps the SHA-256 of the record that expired, with its position
and deadline: 32 more bytes in memory, in its file and in the budget.

- Another record at its position is `Conflict` once its signature
  verifies, without asking anyone, as against a live record. The replica
  no longer has the bytes of the expired record, so its log cannot tell
  the same document signed again from another document.
- The same bytes still go through the network check, as before: the
  replica no longer holds them, so they are not `AlreadyStored`. A higher
  position goes through the check as before.
- A marker can appear after the replica reads the key. At write time
  `ForgetfulStorage::prepare` checks the current marker under the entry
  lock, even before pruning. A lower position or a mismatch with the
  saved digest at the same position returns `Conflict` to the caller
  before reserving memory or changing a file. The STORE handler then
  reads the key again to distinguish `Stale` from `Conflict`.
- The startup pull takes the same record back from a neighbour that lists
  it, and fetches no other record at that position. A GET or a repair does
  not return another record at that position from other nodes.
- `FindValue`, `FindHash` and the lists answer for an expired record as for
  a key the replica does not hold: it cannot show the record.
- A marker file written before this decision, with the position and
  deadline alone, still loads, and refuses nothing at its position, as
  before. A release before this one does not load the new marker files and
  loses only those markers.

## Consequences and checks

The replica refuses different bytes at the same position for as long as
it remembers the digest. The marker still proves nothing to another node, and a
replica that never held the record, or whose marker has expired, still
accepts another one at that position once the check finds nothing higher.
Neither the wire format nor the record files change; only the body of a
marker file grows from 16 to 48 bytes.

[Storage tests](../../src/storage.rs) cover the SHA-256 across a power cut,
from a record in memory and one held on disk, with the marker written before
the cut or by the restart. They also check the new TTL and digest after
restoring the same bytes or writing a higher position.
[File tests](../../src/durable.rs) cover a marker of the earlier format
with the exact memory budget and with one byte less, and writes over it.
[Acceptance tests](../../src/protocol/acceptance_tests.rs) cover another
document, the same document signed again, an invalid signature and the
same bytes. They check GET and repair against a marker, a marker that
appears during a repair, and both a live record and a marker appearing
during the network check of a STORE.
[Synchronization tests](../../src/protocol/sync.rs) cover the
lists and the pull, and [handler tests](../../src/protocol/handlers.rs)
`FindValue` and `FindHash`.
