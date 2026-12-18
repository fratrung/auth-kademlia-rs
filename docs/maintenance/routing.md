# Routing, lookups and replication

[Contributor guide](../../AGENTS.md) · [Design](../../DESIGN.md) · [Decisions](../adr/README.md)

| File | Role |
|---|---|
| `src/network/bootstrap.rs` | Inline and background bootstrap, join completion and read concurrency tests |
| `src/protocol/contacts.rs` | Failing and returning contacts, their pings, refresh ids |
| `src/protocol/welcome.rs` | Nodes met through a message: inline insert, replication queue |
| `src/protocol/sync.rs` | The synchronization at start (ADR 0007): `rpc_list_keys`, `spread`, `start_synchronization`, `synchronize`, `write_pulled` |
| `src/network/maintenance.rs` | The end of a join (`finish_join`), refresh of lonely buckets, daily republication (`schedule_republish`), the recovery tick, stats (`ServerStats`), saved state |
| `src/crawling/` | Iterative lookup (Kademlia §2.3): `mod.rs` the types, `SpiderProtocol`, the bounds and `SpiderCrawl`; `bounds.rs` whether a lookup may still ask; `reported.rs` the triples answers report and the result; `without_rounds.rs` and `rounds.rs` the two ways of asking; `value.rs`, `nodes.rs`, `quorum.rs` the lookups of a value, of nodes and of the Status List quorum; `acceptance_tests.rs` the attacks of ADR 0008 |
| `src/routing.rs` | Routing table, k-buckets with replacement lists (§4.1), the health of contacts; `find_neighbors` (exact local top-k), `healthy_closest`, `holds` |
| `src/node.rs` | `Node` (256-bit `long_id`, `socket_addr`); `NodeHeap`, a lookup's shortlist of triples; `select_responsible_nodes`, the `k` closest to a key with this node among them, shared by publication, the Status List and republication |

## Distance and buckets

- XOR distance is computed over the **full 256-bit id** (`Node.long_id: U256`)
  — **no folding**, as Python's `int(node_id.hex(), 16)`. Bucket ranges are
  inclusive `U256` ranges over `[0, 2^256 - 1]`: compute a midpoint as
  `lo + (hi - lo) / 2`, and the width `hi - lo + 1` with `checked_add`, which
  overflows for the whole space (`random_id_in`).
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

## Contact health and recovery

- `bootstrap_background` registers the completion receiver before
  spawning the join through the protocol's task set. The task owns
  only the protocol and join parameters. Stop cancels it and clears
  the receiver. Readers subscribe before checking live contacts.
  Keep the contact notification after insertion and release GET
  permits before waiting for a route or for a retry.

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

## Lookup bounds and results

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

## Joining and replication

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
- **Replication to a new or returning node** (`replicate_to`, §2.5).
  Exclude the recipient when finding the sorted neighbours. The sender
  must be closer to the key than every other existing contact. Count
  contacts closer than the recipient, including the sender if closer.
  Send only when that count is below `k`, even with a sparse table.
  Comparing against the farthest of `k` other contacts admitted rank
  `k + 1` (`welcome_sends_to_rank_twenty_but_not_twenty_one`).
- `schedule_stats_log()` logs a `[stats]` line every 60 s; it counts records
  with `live_count`, which copies none.

## Startup synchronization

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
    merges entries by key. `check_placement` runs up to three node lookups
    concurrently in merge order. Each has 350 ms within two seconds shared
    per pass. The lookup owns its RPC tasks and cancellation drops them.
    Only complete results with no unresponsive IDs and at least `k` answers
    may exclude a new DID via `select_responsible_nodes`. A timeout alone
    leaves the fetch eligible and does not trigger a retry. Preserve
    updates to live records (including disk-only ones), busy keys and
    Status List semantics. Recheck excluded keys before skipping a fetch
    in case a concurrent STORE installed a record. See
    `src/protocol/sync/tests/placement.rs`.
  - The requester fetches per key the highest position listed when it would take it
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
