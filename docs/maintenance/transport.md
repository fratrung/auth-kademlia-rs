# Transport and concurrency

[Contributor guide](../../AGENTS.md) · [Design](../../DESIGN.md) · [Decisions](../adr/README.md)

| File | Role |
|---|---|
| `src/protocol/mod.rs` | `AuthKademliaProtocol`: the struct, its constructor and its tasks; each other file of `protocol/` holds one part of its methods |
| `src/protocol/messages.rs` | `RpcMessage` (encoded by position: new variants go at the end), `Frame`, `ExpectedResponse` |
| `src/protocol/transport.rs` | KADF fragments and reassembly, `call` and its resends, `handle_datagram`, `InProgress` |
| `src/protocol/client.rs` | Outgoing calls (`call_*`) and `SpiderProtocol`, the requests of the lookups |
| `src/protocol/test_support.rs` | Helpers shared by protocol tests, including raw peers on loopback |
| `src/network/config.rs`, `src/protocol/config.rs` | `ServerConfig`, `Server::try_from`, `AuthKademliaConfig`, defaults and validation |
| `src/network/mod.rs` | Public `Server` API, `listen` and `stop`. See `network/bootstrap.rs` for both join modes |
| `src/fragmentation.rs` | KADF fragmentation and reassembly |
| `src/retransmit.rs` | When to send a request again: `RoundTrips` (RFC 6298), `MAX_RESENDS` |
| `src/counters.rs` | Counters for measurements (feature `counters`) |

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

## Workers, tasks and router locks

- **Receive loop**: round-robin to `available_parallelism()` workers, each
  with an `mpsc::channel(256)`; `try_send` in order, and when all are full the
  loop awaits the base worker (backpressure without drops).
- **Blocking pool**: bounded by the runtime (`max_blocking_threads`, see Tokio
  runtime), which caps concurrent ML-DSA verifications to the cores;
  `AuthKademliaProtocol` carries no semaphore of its own.
- **Tasks**: every task that holds the protocol starts through
  `AuthKademliaProtocol::spawn_task`, never `tokio::spawn`, or it keeps the
  socket bound after shutdown. The exceptions are the requests of a lookup
  and the fetches of the network check (`Fetches`), each in a `JoinSet` its
  owner aborts when it returns or is dropped. `Server::stop` sends `Leave`
  without waiting, cancels the tasks and returns once the socket is
  released; `listen` on a server that already listens is refused
  (`AlreadyExists`) before it binds, and so is an `alpha` below
  `MIN_ALPHA`, 3 (`InvalidInput`). Dropping a `Server` cancels the tasks
  without `Leave`.
- **A STORE for a key the node does not hold** waits for a lookup whose
  answers come through the receive workers, so `handle_datagram` runs it in
  its own task (`spawn_task`), at most `MAX_STORE_LOOKUPS` (256) at once,
  beyond which it is dropped: on the worker, a few such STOREs left the
  lookups without their answers.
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

## Matching responses, retransmission and receipts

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

## Counters (`src/counters.rs`, feature `counters`)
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
