# Publication, replication rules and reads

[Contributor guide](../../AGENTS.md) · [Design](../../DESIGN.md) · [Decisions](../adr/README.md)

| File | Role |
|---|---|
| `src/protocol/handlers.rs` | `dispatch_request` and the handlers of every request but STORE; verification of a record for a key |
| `src/protocol/store_check.rs` | `rpc_store` and the network check of an empty replica (`network_check`, `Fetches`) |
| `src/protocol/acceptance_tests.rs` | The STORE rules against neighbours that hold, claim, serve, keep silent or answer under made-up ids |
| `src/protocol/republish.rs` | Republication of a held record (`republish`, `republish_to`) and the holder's repair after `Stale` (`take_higher`) |
| `src/network/publish.rs` | SET (`set`, `set_detailed`): a node lookup, the STOREs, the refusals checked against the record (`prove`), the report (`SetReport`, `SetOutcome`) |
| `src/network/publish/retry_tests.rs` | STORE receipts, lost answers and publication retries through a loopback relay with a persistent replica |
| `src/network/read.rs` | GET |
| `src/network/repair.rs` | Repair of a served record (`repair`): a bounded lookup for the expected record, written by the rules of a replica (`install`) |
| `src/network/status_list.rs` | UPDATE of the Status List (`update_status_list`), accepted on a strict majority of at most `alpha` |
| `src/auth_handler/rules.rs` | The STORE rules as pure functions: `decide_locally`, `fetches_claim`, `shows_higher`, `shown_against` |

## Publication and refusals

- **One record per key, replaced by any verified higher position**
  (`decide_locally`): byte-identical bytes return `AlreadyStored` and refresh
  the expiry; a higher position replaces the stored record once its signature
  verifies, whatever positions lie between and whatever its `prev` names; a
  lower position is `Stale`; another record at the stored position is
  `Conflict` once its signature verifies, and the stored record stays. The
  network check runs only at a replica that holds nothing.
- **`set()` publishes every position without a prior value lookup** (ADR 0005,
  open point 27). Check the local copy before the node lookup and again
  on a local refusal, including a live copy held only on disk
  (`current_served`, `Turn::Wait`). Remote candidates plus the local node are
  truncated to `k` (`select_responsible_nodes`); the local copy is written by
  the rules of a replica, without the network check. A refusal (`Conflict`,
  `Stale`) counts only once the replica shows its record (`FindValue`, all at
  once; `shown_against`, then its signature): `SignedAgain` or
  `OtherDocument` by the kind of conflict, `OtherDocument` first, or
  `NewerVersion`. Count unproven `Conflict` and `Stale` responses in
  `unproven_refusals` and `InvalidRecord` in `invalid_rejections`. Do not bring back a value lookup
  before the STOREs, nor a rejection on refusals that are not shown: one node
  under many made-up ids could reach any count.
- There is no UPDATE request for DID records and no replay of earlier
  records: a replica behind, or empty, takes a higher position directly. Do
  not bring back a request that needs the record before it.
- Retrying a publication is safe: a replica holding the same bytes answers
  `AlreadyStored`. Retries must resend the saved bytes: another record at the
  same position, even the same document signed again, is `Conflict`, and the
  owner signs each position once.
- **Publication while cut off**: if no peer answers its lookup but the node
  has known contacts or seeds, `set_detailed` counts one unavailable replica
  and reports `Degraded`. A node that never had contacts or seeds reports
  `Complete 1/1`, and so does a node whose one replica due is itself (`k` =
  1) while peers answered: the answers are counted before the selection of
  the `k` closest.

## STORE on an empty replica

- **An empty replica checks the network before a STORE** (`rpc_store`,
  `network_check`), for every DID record (`store_needs_lookup`; the Status
  List is exempt): it asks the nodes closest to the key for the `seq` and
  SHA-256 of their record (`FindHash`, through `ValueSpiderCrawl::search`),
  giving up after `STORE_LOOKUP_TIMEOUT` (2 s, below `RPC_TIMEOUT`, fetches
  included).
  - It first checks the form of the record for the key (`tree_form`): a
    record whose key is not the tree's at its position is `InvalidRecord` and
    starts no lookup.
  - A replica asks all of them at once (`asking_everyone`), and in a later
    round all the nodes the answers added, so made-up nodes in an earlier
    answer cannot push a node it knows out before it is asked
    (`a_neighbour_cannot_push_a_known_holder_out_of_the_store_check`). A node
    that knows `k` nodes closer to the key than itself is not a replica by
    its own table and keeps `alpha` per round.
  - It fetches one record per distinct claim above `seq`, from the first node
    that made it, at most `k − 1`, each as soon as its claim arrives
    (`fetches_claim`, `Fetches`). A fetched record counts only if it hashes
    to the claim, has the form for the key at a higher position, and its
    signature verifies (`shows_higher`). The first ends the check: the
    replica stores it instead and answers `Stale`; with no room for it,
    `CapacityExceeded`, and no answer when its write fails. Do not answer
    `Stale` there: the sender asks for the record as the proof of the
    refusal. Do not move the fetches after the lookup
    (`a_silent_neighbour_does_not_keep_a_shown_higher_record_out`); taken as
    they arrive, the claims of made-up nodes cannot use up the fetches before
    the nodes the replica knew
    (`made_up_claims_cannot_use_up_the_fetches_before_a_known_holder`).
  - Otherwise it verifies the signature of the record it was sent and stores
    it, also when some nodes did not answer or there was nobody to ask.

  **Silence does not refuse** (ADR 0006, point 11): the record proves its own
  key, so the check only looks for evidence that it has been superseded. Do
  not make the check refuse on silence or on claims: one node answering under
  made-up ids would veto every empty replica (Douceur, "The Sybil Attack").
  Do not switch the check back to `FindValue`: a hash fits in one datagram, a
  record takes 5–6 fragments per holder, and a burst of STOREs made the
  replica drop the holders' answers (then at most 8 messages in reassembly
  per peer). The
  limit that remains is in `DESIGN.md`, section 13.
- There is no DELETE API or RPC: TTL expiry is the only way a record is
  removed.
- Invalid STORE requests return `InvalidRecord` and never add, replace, remove,
  or otherwise mutate routing contacts based on the unauthenticated
  `sender_id`.

## Reads and repair

- `Server::get` admits four active reads by default. A DID network miss
  during background bootstrap may retry once after a successful join.
  Read the floor again after waiting. A write timeout must bypass retry.
  Exercise cancellation and retry with `cargo test --lib network::bootstrap`.
- **A remote DID GET takes no vote**: `find_first_valid` returns the first
  record that passes the tree and signature checks (Kademlia §2.3), discards
  any that fail, and cancels the requests still in flight. The record is the
  owner's, not necessarily its current position: the caller compares the key
  with the key in the VC, so do not treat `get` as proof that a key is
  current. Do not bring the vote back: replicas behind outvote the holder of
  the current position.
- A DID GET with a local copy returns it without asking the network, and no
  GET stores what it finds. **Repair** (`Server::repair`) is the one read that
  writes: the caller passes the record it was served, the position its
  credential names and the SHA-256 of that key; one value lookup, bounded by
  `REPAIR_TIMEOUT` (5 s), goes past copies of the failed record, lower
  positions and records that do not verify, and refuses the expected record
  once a verified higher one has been met. The record found is written by
  the rules of a replica (`install`). Do not make GET write: it would store
  whatever a node served.
- **Republication repairs the holder** (`AuthKademliaProtocol::republish`): when
  replicas answer `Stale`, the holder asks one of them, drawn at random, for
  its record (`FindValue`), and takes it if a replica would (`decide_locally`
  gives `VerifyAndReplace`, the signature verifies, `replace_if`). One fetch
  per record and republication bounds what made-up refusals cost; the random
  draw keeps one node that always refuses from blocking every repair. It
  sends to the `k` closest, the holder included (`select_responsible_nodes`,
  as `set`), never to `k` others: that kept `k` + 1 copies.

## Status List

- The Status List GET keeps a quorum derived from `alpha`, not independently
  configurable: with `alpha = 3`, two byte-identical record responses, or
  `None`.
- `STATUS_LIST_KEY = digest("status-list")` is verified with the issuer's key,
  not the DID owner's. `issuer.bin` holds the issuer's raw ML-DSA-65 public
  key (1952 B; an old 1312 B Dilithium-2 key is refused by its length), read
  at each issuer verification; if absent, only `STATUS_LIST_KEY` operations
  fail, and `scripts/dht_node.rs` logs a warning at startup.
