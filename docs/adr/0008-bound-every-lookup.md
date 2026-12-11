# 0008. Lookups without rounds, within a bound of time and requests

Status: Accepted, 2026-12-10 (proposed 2026-11-29). Points 1 to 3 of the
Decision record a change already made (commit `10122ef`, 2026-11-28).
Points 4 and 5, decided on 2026-12-02, correct two effects of that change
and are implemented (commit `c3976b2`, 2026-12-04). Point 6, decided and
implemented on 2026-12-04, closes a third way to keep a node out of a
lookup. The measurements of Open point A were taken from 2026-12-04 to
2026-12-07, and the degraded publications they show, with nodes gone, are
explained there.

## Context

A node lookup is Kademlia's: "Of the k nodes the initiator has heard of
closest to the target, it picks α that it has not yet queried and resends
the FIND_NODE RPC to them. Nodes that fail to respond quickly are removed
from consideration until and unless they do respond. If a round of
FIND_NODEs fails to return a node any closer than the closest already seen,
the initiator resends the FIND_NODE to all of the k closest nodes it has
not already queried. The lookup terminates when the initiator has queried
and gotten responses from the k closest nodes it has seen" ([KADEMLIA],
section 2.3). A value lookup does the same with FIND_VALUE and "halts
immediately when any node returns the value" (same section).

In an honest network the rule ends the lookup quickly: "most operations take
⌈log n⌉ + c time for some small constant c" ([KADEMLIA], section 3), shown
for node ids that are "randomly chosen" and buckets that hold a contact in
every range where a node exists. The paper does not consider a node that
lies in its answers.

The threat model here does: "Malicious nodes that answer requests with
anything, or not at all, under as many made-up ids as they like"
(`DESIGN.md`, section 2). Ids cost nothing and nothing binds one to an
address. A peer asked during a lookup can answer each request with `k` nodes
made up on the spot, each closer to the target than every node seen so
far, all at its own address, and then answer for each of them in turn.
Among the `k` closest nodes the initiator has seen there is then always one
it has not queried, and the rule never ends the lookup. An answer counts for
at most `k` nodes, as FIND_NODE returns `k`, but nothing bounded the number
of answers: not the time, not the requests, and not the memory of the
lookup, which keeps every node it meets so that a node beyond the `k`
closest can take the place of one that did not answer.

Two callers had a deadline of their own: the network check of an empty
replica (2 s, `STORE_LOOKUP_TIMEOUT`) and the repair (5 s,
`REPAIR_TIMEOUT`). The others waited for the lookup to end: the
publication, the read of a DID, the read and the update of the Status
List, the join (the lookup of the node's own id and the refresh of the
buckets further away), the hourly refresh of lonely buckets, and the daily
republication. The republication handles one record after another, so one
lookup without end stopped it for every record the node holds, and with it
the repair of a holder after `Stale`, until the node restarted. The Python
binding holds the server for reading during each operation and `stop()`
waits to hold it for writing, so `stop()` waited too. A security review
found it on 2026-11-28; the tests of the acceptance cases reproduce it.

The bounds of `10122ef` end every lookup. A second review, of that commit,
found two effects of them on 2026-11-28 and reproduced both with probes:

- **Silent made-up nodes hide the holder.** A round waited for every
  request it sent, and a request to a node that never answers waits
  `RPC_TIMEOUT`, 2.5 s. A peer that answers in the first round with `k`
  nodes made up closer to the key than any real node, at addresses that do
  not answer, fills the next rounds with them: four such rounds use the
  10 s before the lookup asks the holders that honest peers reported in the
  same first round. The read returns nothing, the repair fails, the
  publication is `Degraded`. It takes one attacker id among the reader's
  contacts, or `alpha` of them met in the answers of the first round,
  closer to the key than the holders; ids cost nothing. It does not take
  the `k` nodes closest to the
  key, which `DESIGN.md`, section 2, leaves out of scope. By the review's
  reading of the code, the same lookup reached the holder after about six
  rounds, 15 s, before `10122ef`, when the peer of the paragraph above could
  also hold it for ever.
- **A lookup cut short returns nodes never asked.** It returned the `k`
  closest nodes it had seen, asked or not; under the attack above the nodes
  never asked are the made-up ones. The publication sends them STOREs, the
  daily republication does the same without any sign, the join and the
  update of the Status List use them too, and each record, about 7 KB with
  two resends, goes to addresses the attacker chose. The probe found 12
  nodes returned, 9 never asked, 8 of them made up. `AGENTS.md`,
  `DESIGN.md` and the message of `10122ef` say that a lookup cut short
  returns "the closest nodes that answered", which the code does not do.

Both come from the two places where this lookup is not the one of the
paper. It waits for the slowest request of a round, where "this recursion
can begin before all α of the previous RPCs have returned" and nodes that
fail to respond quickly are set aside "until and unless they do respond"
([KADEMLIA], section 2.3), which the abstract presents as queries "that
tolerate node failures without imposing timeout delays on users". And its
result is not limited to nodes that answered, where the paper's lookup ends
once it "has queried and gotten responses from the k closest nodes it has
seen".

The first review found a third way to keep a holder out of a lookup, older
than `10122ef` and cheaper, since it needs no id close to the key. A lookup
knows a node by its id alone: the first answer that names an id gives it
its address, a node that does not answer is left out of the lookup by its
id, and the routing table counts the failure against its contact with that
id, wherever the request went. A peer that answers first can name the
holders without an address, or at addresses that do not answer: each
request fails, and the same holders, named afterwards by honest peers with
their addresses, are never asked. It can also name them at its own
addresses and answer there under their ids: the lookup keeps those, and
again never asks the holders. In Kademlia a node reports "<IP address, UDP
port, Node ID> triples" ([KADEMLIA], section 2.3): a contact is the whole
triple, not its id alone.

## Decision

1. **The rule of Kademlia stays, with two bounds.** A lookup still ends
   once it has queried, and heard from, the `k` closest nodes it has seen.
   It also ends at whichever of two bounds comes first:
   - **Time.** No request starts `LOOKUP_DEADLINE` (10 s) after the lookup
     started. A lookup of nodes still waits for the requests in flight,
     each at most `RPC_TIMEOUT`, so it ends at most 2.5 s after the bound.
     A lookup of a value stops waiting at 10 s, or at the deadline of its
     caller if that comes first, and the requests still in flight are
     aborted. In `10122ef` the bound was on rounds; with point 4 there are
     none.
   - **Requests.** At most 8 × (`k` + `alpha`) nodes are asked, 184 with
     `k` = 20 and `alpha` = 3; the lookup asks no more than the requests
     left. The resends of one request are one request.
2. **Cut short.** A lookup that ends at a bound while some of the `k`
   closest nodes it has seen are still to ask is cut short, and the node
   logs a warning.
3. **What a caller does with a lookup cut short.**

   | Caller | Before `10122ef` | Now |
   |---|---|---|
   | Publication | Waited without end | Sends its STOREs to the nodes of point 5, counts one replica not reached and reports `Degraded`, even when every node found stored the record, since closer nodes may lack it; the owner publishes again with the same bytes |
   | Read of a DID | Waited without end | The search is incomplete: without a valid record by then, the read returns nothing, which does not mean that the DID has no record |
   | Read of the Status List | Waited without end | No quorum by then: nothing |
   | Network check of an empty replica, repair | Their own deadlines, 2 s and 5 s | Unchanged: both come before the bound |
   | Update of the Status List, join, daily republication | Waited without end | Use the nodes of point 5 |
   | Refresh of buckets, at the join and hourly | Waited without end | Ends; it uses no result, only the contacts met on the way |

4. **No rounds; a slow node is set aside.** As in [KADEMLIA], section 2.3:
   - The lookup keeps at most `alpha` requests waiting. As soon as one of
     them answers, fails or is set aside, it asks the closest node it has
     seen and not yet asked. It does not wait for the slowest request of a
     round.
   - A request is set aside when its node has not answered within the wait
     before the first resend of that request (`src/retransmit.rs`): 500 ms
     to a node never measured, otherwise three round trips of that node, or
     the smoothed round trip plus four times its variation if larger,
     within 20 ms and 1 s. It is the wait after which the node already
     takes the request as possibly lost; no new constant is needed. The
     request goes on, with its resends, until `RPC_TIMEOUT`.
   - A node set aside is not asked again and holds no place among the
     `alpha`. If it answers before `RPC_TIMEOUT`, it counts as a node that
     answered and the nodes it reports join the lookup; otherwise it is
     dropped from the lookup, as a node that does not answer is today.
   - Until it answers or is dropped, a node set aside still counts among
     the `k` closest seen, so a lookup of nodes does not end while one of
     them may still answer: in an honest network a slow node among the `k`
     closest is still found, as with rounds.
   - When `alpha` answers in a row bring no node closer than the closest
     already seen, the lookup asks every one of the `k` closest it has not
     asked: the paper's rule for "a round of FIND_NODEs" that "fails to
     return a node any closer", with the last `alpha` answers in place of a
     round.
   - A lookup of a value still ends at the first valid record and aborts
     the requests in flight.

   rust-libp2p works the same way, with one time where this uses two
   ([LIBP2P-CLOSEST]). A request past its time, 10 s by default, no
   longer counts towards the parallelism, "though they might still be
   ongoing and their results can still be delivered to the iterator";
   until then, if its node is among the closest, it holds the end of the
   lookup. After `alpha` answers that bring no closer node it allows up
   to `k` requests at once, and its result holds only the nodes that
   answered. Here a request frees its place at the wait before its first
   resend, since within the bound of point 1 a time of 10 s would never
   set one aside, and holds the end until `RPC_TIMEOUT`.

   This applies to every lookup that asks `alpha` nodes at a time: the
   publication, the read of a DID, the repair, the update of the Status
   List, the join, the refresh of buckets and the daily republication. Two
   lookups keep their rounds:
   - **The network check of an empty replica.** It asks every node it
     knows at once, then, in a later round, every node the answers added,
     and waits for each until its own deadline, 2 s, below `RPC_TIMEOUT`.
     It looks for claims of a higher position, not for the closest nodes,
     and its rounds keep the claims of made-up nodes, asked only after the
     round that names them, from using up its fetches before the nodes it
     knew (`made_up_claims_cannot_use_up_the_fetches_before_a_known_holder`).
     Without rounds, the made-up nodes of a fast peer could answer before a
     slow holder the replica knew.
   - **The quorum read of the Status List.** Each round asks at most as
     many nodes as the votes still missing. Without rounds the answers that
     come first would be the votes, and the list has no version yet, so
     that an old list the issuer signed can be served again: who votes is
     to be decided with the version of the list (Not in this ADR). Until
     then the silent made-up nodes of the Context can still leave this
     read without a quorum.
5. **The result holds only nodes that answered.** A lookup of nodes
   returns the `k` closest of all the nodes that answered during the
   lookup, whether it ended by the rule or at a bound. A lookup that ended
   by the rule returns the same nodes as before, since it has heard from
   the `k` closest it has seen. Leaving out of the `k` closest seen those
   never asked would not do: an attacker that fills the `k` closest with
   made-up nodes would leave few nodes or none. The test
   `a_node_lookup_that_keeps_meeting_closer_nodes_stops_at_its_budget`
   expects three nodes that were never asked, and changes with it.
6. **A contact is a triple: Node ID, IP address, port.** As in
   [KADEMLIA], section 2.3, a reported node is "<IP address, UDP port, Node
   ID>", and the lookup and the routing table take the whole triple as the
   contact, not the id alone. The id alone still places a node in the key
   space: two triples with one id are one node, at one distance from the
   key.
   - **What an answer brings.**
     - A triple without an IP address or a port, or whose address does not
       parse, is dropped from the answer, as if the peer had not named it.
     - An answer names each id once: a later triple with the same id in
       the same answer is dropped.
   - **Whom the lookup asks.**
     - A triple that does not answer leaves the lookup, and only that
       triple: the same id at another IP address or port, named by any
       peer, is still asked there, also while the first request is
       waiting.
     - An id is asked at every triple named for it, up to `alpha` triples
       per id in one lookup, even after it answered at one of them. An
       answer at one triple does not show that the triple is the node's,
       since nothing binds an id to an address (Context), and a record
       that fails its checks is discarded, as from any node, and the read
       goes on. Each triple is one request. The bound of `alpha` keeps one
       id named at many triples from using up the requests; since an
       answer names each id once, a peer fills those places only with
       `alpha` answers. Honest peers name a node at one triple, so in an
       honest network nothing changes. The triple the routing table holds
       for the id, and a peer the lookup starts from, are asked besides
       those `alpha`: counted among them, `alpha` answers naming the id at
       wrong triples before an honest peer would keep the lookup from
       asking it at the triple the table holds.
     - Among the triples of one id, the one the routing table holds for
       it, if the table does not know it is failing, is asked first. A
       k-bucket keeps "the oldest live contacts" and "one cannot flush
       nodes' routing state by flooding the system with new nodes"
       ([KADEMLIA], section 2.2): the lookup prefers the same contact. The
       table holds that triple until it fails: a message from the same id
       at another address does not change it, so for a node the reader
       knew a peer cannot replace it with one message. The other triples
       are still asked, so a node that moved is still found.
     - The `k` closest the lookup works on are `k` distinct ids: the
       triples of one id hold one place among them. Otherwise a peer that
       names each of the `k` closest also at triples of its own would fill
       half of them, and the lookup would end after asking `k` / 2 nodes.
       The lookup ends once every triple of the `k` closest ids has
       answered or left the lookup; a triple set aside holds the end as in
       point 4.
     - A reported triple is not asked if the routing table holds that
       triple and knows it is not responding; the same id at another IP
       address or port is asked, as a node that changed its address.
   - **What a lookup of nodes returns.** Each id once (point 5): at the
     triple the routing table holds for it, if that triple answered;
     otherwise at the first of its triples that answered. A node that
     changed its address while the old one still answers is returned at
     the old one, which the table also keeps; nodes here seldom change
     their addresses.
   - **The routing table.** A failure counts against a contact, in the
     bucket or among its replacements, only when the request went to the
     triple the table holds for that id.

   One answer that names a holder at a wrong address then costs one more
   request, not the holder, whether the address is silent or answers under
   the holder's id. Two limits remain, both a matter of admission (Not in
   this ADR):
   - For a holder the reader's routing table does not hold, `alpha`
     answers that each name it at another wrong triple before an honest
     peer does still use up its places: as many attacker ids as the silent
     made-up nodes need to deny a read (point 7).
   - For a node the reader's routing table does not hold, a peer that
     answers under its id at a triple of its own, before the node does,
     is the triple a lookup of nodes returns for that id, and the
     publication sends it the STORE meant for the node. A read still asks
     the node at its own triple. A message under that id from a triple of
     the peer, whose source address can be forged, can also put that
     triple in the table first. Before this point the first triple named
     was kept, and the peer that answers first names first, so this is no
     worse.
7. **The numbers.**
   - 8 × (`k` + `alpha`): a simulation of honest networks ran 100 to
     10 000 nodes, each node knowing all the others or `k` per bucket. In
     it, a lookup asked at most 18 nodes with `k` = 3, 16 with `k` = 5 and
     26 with `k` = 20 (`alpha` = 3), and 35 with `k` = 25 (`alpha` = 5).
     With one node in ten gone, the most was 20, 18, 38 and 44, against
     bounds of 48, 64, 184 and 240. On the testbed, at 127 nodes, the most
     was 49 of 240, in the empty replicas' check at `k` = 25 (Open
     point A).
   - 10 s: the slowest publication recorded on the testbed, lookup and
     STOREs, took 5.06 s, two request timeouts (127 nodes, `k` = 20, WAN
     Europe with 0.5% loss, an image without resends,
     `experiments/2026-11-03-store-check`). With resends the slowest
     recorded is 2.5 s (`EXPERIMENTS.md`, 127 nodes, WAN Europe with 0.5%
     loss). A request to a node that is gone waits 2.5 s, so 10 s is four
     such requests in a row. With 27 of 127 nodes gone, no lookup without
     rounds was cut short, and the slowest lookup of nodes took 5.6 s (Open
     point A).
   - Both bounds are needed. With the bound on requests alone, a peer that
     answers each request just before its timeout holds a lookup for about
     184 / 3 ≈ 61 requests of 2.5 s in a row, about 150 s. With the bound
     on time alone, a peer that answers at once on a LAN draws thousands of
     requests in 10 s.
   - Memory: a lookup keeps at most `k` nodes per answer, so about 3 700
     with `k` = 20, plus the contacts it started from. Requests set aside
     go on until `RPC_TIMEOUT`, so more than `alpha` can be waiting, never
     more than the 184 of the bound on requests.
   - Silent made-up nodes, with point 4: a read asks three of them every
     500 ms, since none of them was ever measured. One answer brings at
     most `k` = 20 of them. With attacker ids that each report their own
     20 (several ids reporting the same 20 cost no more than one), as
     measured in virtual time by the tests of
     `src/crawling/acceptance_tests.rs` (`k` = 20, `alpha` = 3; a lookup of
     nodes waits for the last made-up nodes among the `k` closest until
     their requests time out, point 4):

     | Attacker ids met by the reader | Made-up nodes to set aside | Read, with rounds | Read, without rounds | Lookup of nodes, without rounds |
     |---|---|---|---|---|
     | 1 | 20 | Nothing at 10 s, 12 of them asked | Found in 3 s | 5.5 s, the holder among the nodes |
     | 2 | 40 | Nothing at 10 s | Found in 6.5 s | 9 s, the holder among the nodes |
     | 3 | 60 | Nothing at 10 s | Nothing at 10 s | 12 s, cut short, only nodes that answered |

## Consequences

Every lookup ends: a lookup of nodes within about 12.5 s, a lookup of a
value within 10 s, with at most 184 requests and the memory above (`k` =
20, `alpha` = 3). A record whose lookup is attacked holds the daily
republication for that time, its STOREs and one fetch after `Stale`, then
the republication goes on with the next record. `stop()` no longer waits
without end for an operation in progress.

A node that does not answer holds up the next request of a lookup for
the wait before its first resend, 500 ms at most for a node never
measured, instead of 2.5 s for the whole round, and a read finds a holder
that honest peers reported unless the attacker brings three answers of
silent made-up nodes or more. A holder named at a wrong address, silent or
answering under its id, is still asked at the triple honest peers give,
and a failure at a wrong address no longer counts against its contact in
the routing table. A publication on a lookup cut short sends no STORE to a
node that never answered.

What stays open: a bound limits how long an attacker holds a lookup, not
whether it denies its result. Made-up nodes that answer, as in the Context,
are never set aside: they hold a lookup until its bound, the read returns
nothing, and, since they answered, the publication sends them its STOREs
and is `Degraded`. So do three or more attacker ids met by the reader with
silent made-up nodes, or that name a holder the reader's routing table does
not hold at `alpha` wrong triples before honest peers do. A peer that answers under a holder's id at its own triple,
before the holder, takes the holder's place in a lookup of nodes and the
STORE meant for it, unless the reader's routing table already holds the
holder (point 6). Ids cost nothing, and nothing binds one to
an address; no rule of the lookup stops this while they do (Not in this
ADR). Before `10122ef` the same peer denied the
result for ever and stopped every later record of the republication. The
quorum read of the Status List keeps its rounds, and with them the effect
of silent made-up nodes of the Context, until the version of the list is
decided.

In an honest network a lookup no longer stops asking while it waits for
a node that is gone. A lookup of nodes still waits for one among the `k`
closest until its request times out, as for a slow node among them, which
may still answer: there it ends as late as with rounds. A lookup can send more requests than with rounds, since a node set
aside is replaced while its request goes on. An honest lookup can still be
cut short where requests are slow and nodes gone: the publication is then
`Degraded` and the owner publishes again later, and a read returns nothing.
Measured (Open point A), honest lookups without rounds:
- They sent as many requests as with rounds, at most one or two more.
- With 27 of 127 nodes gone, none was cut short, against 4 with rounds.
- The slowest lookup of nodes took 5.6 s instead of 10 s, and the
  slowest read 0.53 s instead of 2.53 s.
- In the simulation, with one node in ten gone, 18 lookups of nodes of
  40 000 were cut short, against 924 with rounds.

With point 6 a lookup can send up to `alpha` more requests per id,
only for ids named at several triples, which honest peers do not do; they
count within the bound on requests.

Each lookup cut short logs one warning, and an attacker can cause one per
lookup.

Point 6 changes the Rust API of the lookup, not the messages between
nodes: the list of nodes a lookup keeps (`NodeHeap`) and the answers of a
round (`find_round`) are keyed by the triple instead of the id, and a
lookup asks the routing table which reported triples it holds, and which
of them it knows are failing, in one question (`SpiderProtocol::held_among`,
in place of `failing_among`).

## Open points

These were settled before the status became Accepted.

**A. The numbers.** The simulation of point 7 is to be run again and kept
in `experiments/` with its script, as the other campaigns are. Points 4 to
6 are to be measured against `554c71b` on the testbed, at `k` = 20,
`alpha` = 3 and at `k` = 25, `alpha` = 5, about 100 to 127 nodes, with
nodes leaving and limited CPUs:

- per lookup: the requests it sends, its duration, and the slowest honest
  lookups (the 99th percentile);
- per operation: the share of reads that find the record, how often a
  publication is `Degraded`, and how many of its copies a reader can
  actually read once the publication has returned;
- per node: the most requests waiting for an answer at one time, with
  several lookups running at once on the same node, as on a gateway that
  reads for many devices. A request set aside still waits until it times
  out, so these add up across lookups: the bound on requests holds per
  lookup, not per node.

An honest network must not do worse than with rounds, and the bounds must
rest on measurements on devices like those this targets. A limit on the
requests a node keeps waiting across all its lookups is a separate change,
made only if these measurements call for one.

Measured from 2026-12-04 to 2026-12-07 (`EXPERIMENTS.md`, K1; data and
scripts in `experiments/2026-12-04-lookup-bounds/`). `554c71b` has the
bounds of `10122ef` and the storage fix that followed it. On the testbed
it carries the other fixes of `a35500a`, so the two versions differ only
in their lookups. The testbed has 127 nodes, under five conditions: LAN;
WAN Europe; the same with 0.5% loss; with 27 nodes killed; and with every
container limited to 0.5 CPU.

- **Per lookup.**
  - Requests are those of rounds: `k` for a lookup of nodes, `alpha` for
    most reads, and at most 49 of 240.
  - With nodes killed, no lookup was cut short, against 4 with rounds.
  - The 99th percentile of the lookups of nodes fell from up to 10.01 s
    to 5.06 s at most, and the slowest from 10.06 s to 5.58 s.
- **Per operation.**
  - Every read found the record: 12 600 per network, 9 900 with nodes
    killed.
  - With nodes killed, 16 of 400 publications were `Degraded`, against 18
    with rounds. Each missed one replica, once two, where rounds missed
    up to five. Under loss, 1 of 200, against none.
  - Once a publication had returned, the nodes asked held as many
    copies as it reported stored, or one fewer, never fewer than that;
    the publisher, not asked, is one of the `k` closest in 356 of the
    369 rounds with one fewer. Each of the `k` closest running nodes but
    the publisher, whose storage was not looked at, held a copy in 1 945
    of 2 000 rounds: in every round without nodes killed or loss, in 397
    of 400 with loss alone (`EXPERIMENTS.md`, K1).
- **Per node.**
  - During the publications no node kept more than 58 requests waiting
    (115 with rounds).
  - A gateway reading 64 DIDs at once kept at most 245 waiting (255 with
    rounds) and found every record. Its socket receive buffer
    overflowed in both versions (`DESIGN.md`, section 13), in 28 of the
    40 parts of 16 or 64 reads. Every read still found its record, in 8
    of those parts without any resend.
  - The measurements do not call for a limit on the requests a node
    keeps waiting.

**Settled, 2026-12-10.**
- **A degraded publication with nodes gone lost a confirmation, not a
  copy, in 16 of 17.** A replica that holds nothing checks the network
  before it stores, and waits up to 2 s for the dead nodes in its table.
  It sends the publisher a receipt at once, so the publisher's two
  resends, within the first half second, get only receipts. At about
  2.05 s the replica stores the record and answers once, in one datagram.
  Under 0.5% loss that answer is sometimes lost: the publisher has no
  resend left, its STORE times out 2.5 s after it was sent, and it counts
  the replica as not reached.
  - All 17 degraded publications without rounds ended 2.53 to 2.59 s
    after they started, or 5.0 s when their lookup had also waited for a
    dead node: one timeout of a STORE after the lookup.
  - In 16 of them the nodes that held the record were as many as the
    replicas expected, not as many as had confirmed. In 15 each of the
    `k` closest running nodes held it, in 2 counting the publisher's own
    copy, which was not asked; in the other the publisher had taken the
    21st closest in place of one of them.
  - In the 17th, at 5.0 s with containers limited to 0.5 CPU, one of the
    25 closest held no copy right after the publication returned. Whether
    it never had the record or wrote it late, the data cannot tell.
  - With rounds, in 14 of 18 the nodes that held the record were as
    many as the replicas expected. The other 4 missed three to five
    replicas, after a lookup cut short at 10 s; without rounds no lookup
    was cut short.
  - Without nodes gone the check takes milliseconds, and a resend finds
    the record stored (`AlreadyStored`). Under loss alone, with no node
    gone, it happened once.

  The cause is in how the publisher waits for a STORE's answer, not in
  the lookups.
- **Devices of the target class** are measured with the embedded node,
  once the open parts of the design are settled and the known bugs
  fixed. The 0.5 CPU limit per container, on a desktop host, stood in
  for them here. On the testbed no honest lookup came near the bounds.

## Alternatives rejected

**A deadline in each caller only.** Each new caller would need one, and a
caller that forgets it stalls; the republication would need one per record.
The bound belongs to the lookup, which every caller shares.

**One bound only.** See point 7: each alone leaves the lookup open to the
peer that the other bound stops.

**A bound on rounds.** A round asks `alpha` nodes, or every node left when
a round met no closer node; the requests are what a lookup costs. With
point 4 there are no rounds.

**Ending when a round meets no closer node.** Kademlia then asks every one
of the `k` closest not yet asked (section 2.3), and the attacker of the
Context always reports closer nodes.

**Refusing reported nodes that seem too close to the target.** The
initiator cannot check closeness: a real node can be as close to a key as
any made-up one.

**A shorter request timeout.** It would drop slow honest nodes, and the
answers of their STOREs. Setting a node aside lets the lookup go on and
still takes its late answer.

**Lowering the nodes reported by a peer whose earlier nodes did not
answer.** A count per IP address of the peers that reported silent nodes,
whose later reports would be asked last. No paper or implementation we
found does it. It keys on addresses that honest nodes share behind a NAT,
and that the tests share on loopback, and it does nothing against made-up
nodes that answer. Point 4 makes silent nodes cheap without it.

**A limit on how many of the `k` closest one answer can bring.** With
point 4 the silent nodes of one answer cost about 3 s. Made-up nodes that
answer each bring the next ones, so a limit per answer does not hold
against them.

## Not in this ADR

- The daily republication still handles one record at a time: a record can
  take about 17 s at worst (a lookup of 12.5 s, its STOREs and one fetch
  after `Stale`, 2.5 s each), so a full node's round can take hours. A small,
  fixed concurrency is a separate change.
- Made-up ids that answer enter the routing table and split its buckets;
  bounding the table is a separate change. In the test of the republication
  it slows each round in debug builds.
- **Who may hold an id.** Made-up nodes that answer, and several attacker
  ids near a key, are a matter of admission: which nodes may join, which
  ids they get, and how a node proves its id when it answers, since
  answers do not carry the id of the node that answers; with it, which of
  the triples of one id a lookup of nodes keeps when several answer
  (point 6). That is a separate ADR.
- **Lookups over disjoint paths** ([S/KADEMLIA], section 4.4): the
  initiator splits the `k` closest nodes it knows among `d` lookups, and
  "each node is only used once during the whole lookup process". To be
  evaluated after the ADR on admission, against several members that lie
  together. The paper leaves out how to store over such a lookup ("attacks
  on data storage are not regarded in this paper"), and sending a record
  to more than the `k` closest is not Kademlia's store.
- **The quorum read of the Status List** keeps its rounds (point 4): who
  votes, without rounds, is to be decided with the version of the list,
  in the ADR on the Status List.
- The outcome a publication reports (`Complete`, `Degraded`) and the copy
  the owner keeps of its own record are a separate ADR, and so is the
  outcome a read reports: it returns nothing both when its lookup ended
  without finding a record and when it was cut short (point 3), which the
  lookup tells apart. A lookup that ended without finding a record does
  not show that the DID has none: made-up nodes that answer, closer to
  the key than the holders and naming only one another, end it so.

## Acceptance cases

Lookups use made-up peers and virtual time, except the publication and the
republication, which use real nodes over loopback.

| Case | Expected result |
|---|---|
| A lookup of nodes whose peer answers every request with `k` closer nodes made up on the spot | It stops after 8 × (`k` + `alpha`) requests, cut short |
| A lookup of a value (read, quorum of the Status List) with the same peer | It stops after 8 × (`k` + `alpha`) requests; the read is incomplete, the quorum gives nothing |
| A lookup of nodes whose peer answers after 1 s with closer nodes | No request starts after 10 s; it ends within one answer delay of it |
| A lookup of a value whose peer answers after 1.5 s, with no deadline from its caller | It stops waiting at 10 s |
| A lookup that asked every node it met | It is not cut short |
| A publication whose lookup was cut short, and every node found stored the record | `Degraded`, one replica not reached |
| A republication with a neighbour that always reports closer nodes | It ends, within the bound on requests |
| A lookup of nodes cut short | Every node returned answered, and they are the `k` closest of those that answered |
| A peer reports in the first answer 20 silent nodes closer than the holder that two honest peers report | The read finds the record in about 3 s, after the 20 are set aside |
| Two such peers, 40 silent nodes | The read finds the record within the bound |
| A node among the `k` closest answers after 1.5 s, with no attacker | The lookup of nodes returns it among the nodes that answered |
| `alpha` answers in a row bring no closer node | The lookup asks every one of the `k` closest it has not asked |
| No attacker: 300 nodes with Kademlia's routing tables, answering in 10 to 190 ms | A newcomer's lookup of nodes returns the `k` nodes of the network closest to the key, as with rounds |
| The network check of an empty replica, with made-up claims and a known holder | Unchanged: the claims of made-up nodes do not use up the fetches before the holder |
| A peer names the holder without an IP address or a port, or at an address that does not parse; another names it at its triple | The holder is asked at its triple, the read finds its record, and a lookup of nodes returns it |
| One answer names the same id at several triples | Only the first is asked |
| A peer names the holder at a triple that does not answer, another names it at its own, while the first request is still waiting | The holder is asked at its triple and counts as a node that answered, at that triple |
| A peer names the holder at a triple of its own and answers there under the holder's id with a forged record; an honest peer names the holder at its triple | The forged record is discarded and the read finds the holder's record |
| Peers name one id at more than `alpha` triples that do not answer | It is asked at `alpha` of them, no more |
| The routing table holds the holder at its triple, not among the peers the lookup starts from; `alpha` peers, asked first, name it at triples of their own where nobody answers, and an honest peer, asked later, at its triple | The holder is asked at its triple and the read finds its record |
| A peer names each of the `k` closest also at triples of its own, which answer under their ids | The lookup of nodes asks every one of the `k` closest ids and returns `k` distinct ids |
| The routing table holds a node at a triple it knows is not responding; peers name the node at that triple and at another | It is asked at the other triple, not at that one |
| The routing table holds the holder at its triple, not failing; a peer names the holder at a triple of its own and answers there first under its id | The holder's triple is asked first, and the lookup of nodes returns the holder at it |
| A request to an id at a triple other than the one the routing table holds, in the bucket or among its replacements, does not answer | The contact counts no failure and stays where it is; a failure at its own triple still counts |

## References

Checked on the sources on 2026-11-29; section 2.3 of [KADEMLIA] and the
whole of [S/KADEMLIA] read again on 2026-12-02, section 2.2 of [KADEMLIA]
on 2026-12-04. Section numbers of
[KADEMLIA] are those of the LNCS version below.

- [KADEMLIA] P. Maymounkov, D. Mazières, "Kademlia: A Peer-to-peer
  Information System Based on the XOR Metric", IPTPS 2002, abstract and
  sections 2.2, 2.3 and 3.
  https://pdos.csail.mit.edu/~petar/papers/maymounkov-kademlia-lncs.pdf
- [S/KADEMLIA] I. Baumgart, S. Mies, "S/Kademlia: A practicable approach
  towards secure key-based routing", ICPADS 2007,
  doi:10.1109/ICPADS.2007.4447808, sections 3.3 and 4.4.
  https://publikationen.bibliothek.kit.edu/1000087134
- [LIBP2P-CLOSEST] rust-libp2p, `protocols/kad/src/query/peers/closest.rs`,
  the iterator of a lookup of the closest nodes, read on 2026-12-02.
  https://github.com/libp2p/rust-libp2p/blob/master/protocols/kad/src/query/peers/closest.rs
