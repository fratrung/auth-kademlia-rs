# 0010. Preserve replica state across renewals and a smaller storage budget

Status: Accepted, 2026-12-12, amended by [ADR 0014](0014-serve-records-held-on-disk.md).
Amends [ADR 0006](0006-merkle-committed-rotation-keys.md), points 5 and 6,
for a replica reopened with a smaller budget.

## Context

A restart can change the apparent time and the memory available to a
replica. Renewing identical bytes with an earlier clock reading shortened
their lifetime. A replica that could no longer load position 6 forgot it
and could overwrite its file with a smaller record at position 5. Once it
held position 6 by its position alone, as the marker of an expired record,
it could still overwrite the file with a smaller, validly signed record at
position 6, and served that record from then on.

## Decision

- Keep the later of the previous renewal and the local clock when renewing
  identical live bytes. This also applies to a full rewrite after a failed
  directory flush. A renewal can extend the lifetime and can never shorten it.
- Load files one at a time. When a live DID record does not fit, leave the
  file in place and charge the key plus 56 bytes for the position, digest
  and times. Preserve its renewal when rewriting the batch. Give up whole
  records in memory if needed to fit the positions. Refuse to open the store
  if even the positions and expiry markers do not fit.
- A disk-only record is unavailable to GET but still protects its position
  and its content. [ADR 0014](0014-serve-records-held-on-disk.md) amends
  this: it is served, listed, sent and renewed from its file. A lower position is stale. Another record at its
  position, told apart by the digest already in memory without reading the
  file, is a conflict once its signature verifies, as against a record in
  memory; the write itself checks this again under the key's lease. The
  replica then reads the record from its file, only for its log, to tell
  the same document signed again from another document signed by the key
  of that position. The startup pull does not fetch such a record, and a
  GET or a repair does not return one from other nodes. Its identical
  bytes can restore it to RAM when space permits. A verified higher
  position can replace it under the usual rules. Once expired, even
  identical bytes require a durable write before confirmation, and only the
  position is remembered.
- Keep the original marker deadline, one TTL after record expiry. A restart
  grants no extra time. An expired marker no longer protects a position.

## Consequences and checks

Lowering the budget can reduce availability. A replica must have room for
the record to serve it again. A renewal made with a clock too far ahead
can keep a later expiry. This rule assumes usable wall time at first write
and during recovery.

Implemented in `bfb52d8`, `a94122b` and `9aef7e1`. The [storage tests](../../src/storage.rs)
cover a clock set back, unconfirmed rewrites, a reduced budget, restoration
to RAM, preservation of renewals, durable storage after expiry on both
sides of pruning, and another record refused at the position of a disk-only
record. The protocol and synchronization tests check that refusal through
STORE, across a restart, and from a startup list.
