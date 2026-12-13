# 0011. Read a replicated record when its turn to send comes

Status: Accepted, 2026-12-12. Implemented in `9aef7e1`.

## Context

The daily scan and replication to a new neighbour copied the records
before sending them. A queued copy could expire or be superseded by a
rotation while an earlier send or a lookup was in progress.

## Decision

Keep only 32-byte keys in the work list. The daily pass checks eligibility
before looking up the replicas and again when it reads the bytes after the
lookup. The welcome pass reads the live bytes when a send slot opens.
A recently renewed record is still useful to a new neighbour.

For one publication or republication, encode the STORE once and share
those bytes across the calls. Each call uses its own message and fragment
ids and a reusable datagram buffer. Transport copies keep those ids.

## Consequences and checks

The work list grows with the number of keys. Only records in use need a
payload copy. A rotation after the read can still overtake a send. The
receiver's normal admission rules apply. When storage is persistent, reads
follow [ADR 0009](0009-persistent-writes-by-key.md).

Tests delay the [lookup](../../src/protocol/republish.rs) and the first
[welcome sends](../../src/protocol/welcome.rs), then check the bytes sent
after a rotation, renewal or expiry. The [transport tests](../../src/protocol/transport.rs)
check independent ids and byte-identical transport resends.
