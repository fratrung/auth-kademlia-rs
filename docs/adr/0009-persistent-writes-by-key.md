# 0009. Wait for a persistent write by key

Status: Accepted, 2026-12-12.

## Context

A persistent replica used to hold a DashMap entry while replacing the
record file and flushing the file and its directory. The lock covers a
shard. A slow flush delayed reads of other DIDs in that shard and kept a
Tokio worker busy. Moving just the write to another thread would leave
the reader blocked on the shard. Sharing the bounded blocking pool with
signature checks would also let a slow device delay verification.

Releasing the shard raises a question. Suppose the replica holds position
6 and has accepted 7 for writing. Serving 6 throughout the write would
keep reads fast but would let the replica knowingly return a superseded
key during the flush. Serving 7 immediately would expose a record whose
write might still fail before the rename.

## Decision

1. A persistent store has one thread for the server's record writes.
   A writer reserves the key, checks the expected bytes or absence under
   the shard lock, reserves any growth against the storage budget and
   releases the shard before I/O. A competing writer must check again
   once it owns the key. Pruning and synchronous writes use the same
   key reservation. A confirmed duplicate only renews in memory.
2. Keep the reservation until the outcome is installed. Preserve the
   durability rules of ADR 0006. Before rename, failure leaves 6 in place
   and releases the growth reservation. After rename the replica holds 7
   even if the directory flush fails. In that case it withholds
   confirmation until a full rewrite succeeds.
3. GET, FIND_VALUE and FIND_HASH wait asynchronously if the key is busy.
   One deadline of one second covers successive writers at that read.
   On timeout GET returns `None` without a network lookup. The two wire
   requests receive no answer. A waiting writer that times out also
   fails without confirming a write. The deadline bounds the wait to
   access the key. It cannot stop a filesystem operation.
4. Queue at most 64 writes behind the active one. Charge at most 2 MiB
   of key and value buffer capacity across all admitted writes. Refuse
   excess work immediately and release any reserved growth. The sender
   gets no STORE acknowledgement. A receipt only confirms arrival.
   Once admitted, the job owns the reservation even if the handler goes
   away. Shutdown drains those jobs before the final flush of renewals.
5. Keep receive workers available for other traffic. On a persistent
   node all incoming record writes share the 256 places used by STORE
   checks. FIND_VALUE and FIND_HASH have their own 256 places combined.
   An excess request is dropped. A ListKeys page omits busy keys to
   avoid waiting under the routing table lock. Replication checks the
   key again when it is ready to send and skips it on timeout.

Memory-only stores use no writer thread or key registry. The wire format,
verification, position ordering, TTL and storage budget rules stay the same.

## Consequences and checks

This guarantee is local to the moment the reader checks the key. An
update still being verified can arrive too late for that read. A later
rotation can occur before transmission, and another replica can be behind.
An omitted key can be learned from another neighbour or at republication.

A slow device can delay other writes in the queue, exhaust its capacity
or prolong shutdown. The limits are initial engineering choices. Measure
on the target board how often GET encounters a write, how long it waits,
timeouts and refusals, and p50, p95 and p99 for the same DID and other
DIDs. Include startup synchronization, rotation bursts and steady load.

Tests pause a write at the filesystem boundary, read another key in the
same shard and exercise the ordering of a competing write. A signed
rotation checks the receipt, a ping while the writer is paused, and the
value and hash returned after release. Other tests cover timeouts, loss
of the caller, shutdown, restart, both queue limits and errors on either
side of rename.
