# AuthKademlia-RS design

This document explains how AuthKademlia-RS works and why: what a node stores,
how records are published, read and rotated, and what each choice defends
against. It describes the protocol, not the API: see `README.md` for usage,
`docs/integration.md` for what an application must do, and `AGENTS.md` for
the code map. The figures are PNG images drawn from their sources in
`docs/design/`, so that they show where Mermaid or LaTeX is not drawn, as in
the GitHub mobile app: the message sequences from Mermaid (`*.mmd`), the tree,
the derivation of a DID and the architecture from TikZ (`*.tex`).

## Contents

1. [Purpose and architecture](#1-purpose-and-architecture)
2. [Threat model and security properties](#2-threat-model-and-security-properties)
3. [Identifiers, records and the tree of keys](#3-identifiers-records-and-the-tree-of-keys)
4. [Transport](#4-transport)
5. [Routing](#5-routing)
6. [Publication (SET)](#6-publication-set)
7. [Storing at a replica (STORE)](#7-storing-at-a-replica-store)
8. [Reading (GET)](#8-reading-get)
9. [Key rotation](#9-key-rotation)
10. [Status List](#10-status-list)
11. [Replication, churn and expiry](#11-replication-churn-and-expiry)
12. [Concurrency and resource bounds](#12-concurrency-and-resource-bounds)
13. [Known limits](#13-known-limits)
14. [How behaviour is measured](#14-how-behaviour-is-measured)
15. [References](#15-references)

## 1. Purpose and architecture

AuthKademlia is the Verifiable Data Registry (VDR) of the `did:iiot` method
[Trungadi 2025]. It stores two kinds of records: DID Documents, which hold a
device's post-quantum public key (ML-DSA-65 [FIPS 204]), and the Status List
of revoked credentials, signed by an issuer.

The DHT is Kademlia [Maymounkov 2002] with one change that shapes everything
else: **a node stores a value only if it is an authenticated record**, a DID
Document signed by a key its DID commits to, or the Status List signed by the
issuer.

### Architecture

![Two nodes side by side, the owner's and a replica, each a stack of network API, protocol, lookups and routing, and transport, with crypto and storage beside it; the application above the owner's node uses its network API and the custody; the protocols exchange STORE, FIND_VALUE, FindHash and FIND_NODE, the lookups closer nodes, the transports UDP datagrams](docs/design/architecture.png)

*Source: [`docs/design/architecture.tex`](docs/design/architecture.tex).*

A node is one Rust process; the application above it, in Python through the
PyO3 binding or in Rust, decides what to publish and when.

| Component | Role | Section |
|---|---|---|
| Network API | Publication of any position, reads and repairs, the Status List; hourly refresh, daily republication, maintenance of contacts | 6, 8, 10, 11 |
| Protocol | The RPC handlers; the rules a replica applies to a record; the network check of an empty replica | 7 |
| Lookups and routing | Kademlia's k-buckets and iterative lookups | 5 |
| Transport | UDP datagrams, fragments of large records, receipts and resends | 4 |
| Crypto | ML-DSA-65 signatures of records; ephemeral ML-KEM-768 key pairs for the application | 3 |
| Storage | Records with a 14-day TTL and a byte budget; a cache of signature verifications | 3, 12 |

The Python binding releases the GIL before entering Rust, so signature
verifications, which are CPU-bound, run on every core while the application
stays in Python.

## 2. Threat model and security properties

The DHT must hold up against:

- **A network attacker** who reads all traffic and sends packets of its own,
  from as many ports as it likes, next to any node. In the testbed this
  attacker cannot modify or drop the owner's packets. If it could, it would
  still not forge a signature, but it could deny service.
- **Malicious nodes** that answer requests with anything, or not at all,
  under as many made-up ids as they like.
- **Forged records**: anyone can generate a key pair and sign a document that
  claims a DID. It is refused everywhere, since the DID commits to every key
  that may sign for it (section 3).
- **Replayed records**: anyone can resend a genuine record the owner has
  since superseded.

Out of scope for the DHT, by design:

- **Who owns a DID.** The binding between a DID and a device is the
  Verifiable Credential: the application compares the public key in the DID
  Document with the key in the VC (section 8).
- **An attacker who controls every node close to a DID.** It cannot forge a
  record, but it decides which of the owner's records, if any, that DID
  resolves to. Kademlia's defences against such eclipse attacks (many
  disjoint lookups, costly node ids) are not implemented.

The DID is the hash of a genesis that commits the first document and the
root of a Merkle tree of 64 keys, one per position (ADR 0006). It stays the
same across rotations, nobody can write a document for another device's DID,
and each position carries the proof of its own key: a replica needs nothing
published before it. The keys of later positions are committed but not
exposed until used, as KERI's pre-rotated keys held in reserve [KERI].

### Security properties

Each property, the mechanism that provides it, and what it rests on:

| Property | Mechanism | Holds while | Section |
|---|---|---|---|
| **Authenticity** of a record: the owner signed it | The key of its position reaches the root its DID commits to, and the ML-DSA-65 signature verifies; every node checks both before storing or returning a record | SHA-256 resists collisions and second preimages; ML-DSA-65 is unbroken | 3 |
| **Control** of a DID: only its owner can publish a position | The key and activation code of each position are committed in the tree; the code stays private until the position is published | The seeds and codes of unpublished positions stay secret | 3, 9 |
| **Order**: a lower position does not replace a higher one | `seq` at a replica that holds the DID; at an empty one, a higher record that a node shows | At an empty replica, one holder of the higher position answers in time | 7 |
| **Answers** come from the nodes asked | Message ids drawn at random, matched with the source address | The attacker cannot read the traffic | 4 |
| **Availability** of a record | `k` replicas; republication by the holders and by the owner | One holder, or the owner, is online | 11, 13 |
| **Bounded resources** under load | Storage budget, bounded reassembly, bounded queues, lookups and fetches | | 4, 5, 7, 12 |
| **Post-quantum** security | ML-DSA-65 for records; key agreement by ephemeral ML-KEM-768, outside the DHT | | 3 |

Not provided: that a record read is the owner's current one, or that the
device behind the DID is the one expected. The application compares the
public key with the key in the Verifiable Credential (section 8).

## 3. Identifiers, records and the tree of keys

| Item | Definition |
|---|---|
| Node id | 256 bits. Distance is the XOR of the full 256 bits, never folded |
| DID | `did:iiot:` and the base64url, without padding (43 characters), of the SHA-256 of the canonical genesis (below) |
| DHT key of a DID | The DID's suffix, decoded: the 32 bytes of that hash |
| DHT key of the Status List | `SHA-256("status-list")` |
| Record | `algorithm (12 B) | signature | DID Document (canonical JSON)` |

The algorithm field must be `ML-DSA-65` (ADR 0003): a record with any other
is refused, so no DID is published with a key a quantum computer breaks. The
signature is pure ML-DSA with an empty context, 3309 bytes. The document has
one key, a JWK of the type RFC 9964 defines [RFC 9964]: `{"kty": "AKP",
"alg": "ML-DSA-65", "pub": <base64url>}`.

Documents are in a canonical form, so that one document has one hash:
printable ASCII only, integers within ±(2^53 − 1) without fraction or
exponent, sorted keys and no whitespace, and the bytes must equal their
re-serialization. A record is at most 255 KiB, so that a STORE carrying it
fits in the longest message the transport carries (section 4); the custody
refuses a longer one before it activates the position.

### The tree and the genesis

![The tree of a DID, drawn with 8 of its 64 leaves: each leaf the hash of a position, its key and its activation code; the path from leaf 5 to the root in bold, the siblings the record carries shaded; the root in the genesis, whose hash is the DID](docs/design/key-tree.png)

*Source: [`docs/design/key-tree.tex`](docs/design/key-tree.tex).*

At provisioning the owner generates, for each of 64 positions, an ML-DSA-65
key pair from a 32-byte seed and an independent random 32-byte activation
code. Leaf `i` is SHA-256(`0x00` ‖ `i` as 4 bytes big-endian ‖ raw public
key ‖ code), and an internal node SHA-256(`0x01` ‖ left ‖ right): the two
prefixes keep a leaf from being read as a node, as in Certificate
Transparency [RFC 9162, §2.1.1], and the index is written as LMS writes its
leaf number [RFC 8554, §5.4]. Positions 0 to 62 sign documents; 63 is
reserved. A record carries its position and path as an XMSS or LMS
signature carries its leaf index and authentication path [RFC 8391]
[RFC 8554], but each leaf holds a many-time ML-DSA-65 key, not a one-time
key.

The genesis is a JSON object of exactly six members: `hashAlg` `"SHA-256"`,
`height` 6, `initialBodyHash`, `root`, `sigAlg` `"ML-DSA-65"` and `version`
1. Its canonical bytes hash to the DID. `initialBodyHash` is the SHA-256 of
the **body** of position 0: its document without `id` and `treeProof`, with
its own DID written as the placeholder `did:iiot:self` wherever a string
value is the DID or a DID URL of it (`#`, `?` or `/` after it). The owner
writes that body before the DID exists, and the DID then fixes it. A signed
document that holds the placeholder is refused, so the body cannot be
ambiguous.

Every document carries:

- `seq`: its position, the index of its leaf, from 0 to 62;
- `prev`: absent at 0; after it, the base64url SHA-256 of the record the
  owner published before. Only its form is checked: positions need not
  follow each other, and no replica needs that record;
- `treeProof`: exactly `code`, the activation code of the position, `genesis`
  and `path`, the six siblings from the leaf's up to the one below the root
  (192 bytes). Bit `i` of `seq` is 1 when the node at level `i` is a right
  child.

A record is accepted for a key only if:

1. **Form and tree:** the document is canonical and holds no placeholder;
   its `id` is a DID whose suffix is canonical (it encodes back to itself,
   so one DID is one key) and decodes to the key; `seq` is from 0 to 62;
   `prev` is absent at 0 and well formed after; the genesis has its six
   fixed members and hashes to the key; the leaf of the document's key and
   code at `seq` reaches the genesis root through the path; and at position
   0 the body hashes to `initialBodyHash`. No signature is verified yet.
2. **Signature:** the document's key has `kty` `AKP` and the `alg` of the
   record's algorithm field, and the signature verifies over the canonical
   JSON with that key, which step 1 tied to the DID.

A verification result can be cached under the SHA-256 of the record (one hour,
4096 entries). A cache miss is a full verification, never a bypass. Only DID
records are cached, whose key is in the record: the Status List is checked
with the key in `issuer.bin`, which may be replaced while the node runs, so
every list is verified again.

**Why an activation code.** A leaked private key of a position not yet
published is useless without that position's code, which the owner never
releases: the owner skips that position for good. A code becomes public with
the record of its position, so it guards a position only until then.

### Creating a DID

![Derivation of a DID: seeds give the key pairs, keys and codes the leaves, the leaves the root; the body of position 0 gives initialBodyHash; both enter the genesis, whose SHA-256 is the DID; document 0 is completed with the DID and the proof of leaf 0, and signed](docs/design/did-creation.png)

*Source: [`docs/design/did-creation.tex`](docs/design/did-creation.tex).*

A device creates its DID once, before publishing anything: it builds its
tree, writes the body of position 0 with `did:iiot:self` in place of its own
DID, and hashes the genesis of the two. The hash is both the DID and the DHT
key. It then writes the DID into the document, adds `id` and the `treeProof`
of position 0, signs it with the key of position 0, and publishes it with SET
(section 6). The library's custody does all of it (section 9).

## 4. Transport

Nodes talk over UDP. A message is a `bincode` envelope
`(message id, is request, message)`. Requests and answers are matched by
message id and by the peer's address, and an answer of the wrong type is
discarded. Each request draws its message id at random, never one a pending
request holds, so a node that does not read the traffic cannot answer in
another node's place: an answer counts only if its id is pending for the
address it comes from.

Post-quantum records are about 7 KB, more than one datagram, so every message
is split into fragments of at most 1400 bytes with a 12-byte header (`KADF`,
fragment id, index, total). Every fragment but the last is full. A message
is at most 256 KB, so at most 188 fragments. Partial messages are kept 10 s
and hold at most 8 MiB in all, counted on the fragments that have arrived,
never on the total a fragment announces, which any sender can make up. When a
fragment does not fit, the oldest partial messages leave, whoever sent them.
The fragments of an honest message leave one after the other, so it is whole
within milliseconds; the oldest are those that lost a fragment, which a
resent request brings back whole, and those a sender opens and never
completes, under whatever address it writes. This is the remedy [RFC 8900]
gives for the exhaustion of reassembly buffers, flushing them when
necessary; FreeBSD reuses its oldest reassembly queue [FreeBSD ip_reass],
and Linux bounds the memory of IP fragments in bytes [Linux ip-sysctl]. The
bound was 64 partial messages, 8 per peer, and a full node refused the new
one: 64 headers of 12 bytes kept every record out of it for 10 s, and a
gateway reading 64 DIDs at once, three answers carrying a record for each,
filled it by itself and some reads came back empty. Hashes still fit in one
datagram, which is why the STORE check asks for them (section 7).

| Request | Answer | Purpose |
|---|---|---|
| `Ping` | `Pong` | Liveness and discovery |
| `FindNode` | `FindNodeResult` | The closest nodes to a key |
| `FindValue` | `FindValueHit` or `FindValueNodes` | A record, or closer nodes |
| `FindHash` | `FindHashHit` or `FindValueNodes` | The position and SHA-256 of the record a node holds (section 7) |
| `Store` | `Received`, then `StoreResult` | Store a record of any position (section 7) |
| `UpdateStatusList` | `Received`, then `UpdateStatusListResult` | New Status List from the issuer |
| `Leave` | none | Graceful departure |

A request waits at most 2.5 s for its answer. UDP loses datagrams, so a
request with no sign of its peer after a few round trips is sent again, the
same datagrams with the same message id, at most twice, waiting twice as long
each time. The wait is three round trips of that peer, or the smoothed round
trip plus four times its variation if that is longer (RFC 6298), between 20 ms
and 1 s, and 500 ms for a peer never measured. A round trip is measured only
on a request sent once, since the answer to a resent one could belong to
either copy (Karn's algorithm).

A request that carries a record is answered only once the record is handled,
which at an empty replica includes the network check of section 7, two or
three round trips. Such a request gets a receipt, `Received`, as soon as it
arrives. The sender then does not resend the record while it waits, and a
later copy only asks for an answer that may have been lost: a replica that has
stored the record answers it at once with "already stored". A copy that
arrives while the request is still being handled is recognised (same sender,
same bytes) and gets the receipt again, without a second check. This is the
classic scheme of remote procedure calls over datagrams (Birrell and Nelson,
1984): retransmission, acknowledgement of long calls, suppression of
duplicates.

When the check waits for dead nodes, up to its limit of 2 s, every copy
arrives during it and the replica's one answer comes after them, at about
2.05 s. If that answer is lost, nothing asks for it again. A publication
therefore sends the record once more, as a new request, to a replica that
sent a receipt and no answer by the end of the 2.5 s: the check is over by
then, and the replica answers "already stored" in a round trip. A replica
that sent nothing is not asked again, so a dead node costs no more wait. On
the testbed, before this resend, with 27 of 127 nodes killed and 0.5% loss,
16 of 400 publications were degraded, 15 of them by such a lost answer,
with as many copies in place as replicas expected (`EXPERIMENTS.md`, K1).
With the resend, in a paired run of both versions on the same conditions,
none of 400 was degraded, against 8 without it (`EXPERIMENTS.md`, P1).

![Sequence diagram of a request carrying a record: fragments, an immediate receipt, a lost answer, the resend under the same id, and the answer accepted only for the pending id](docs/design/transport.png)

*Source: [`docs/design/transport.mmd`](docs/design/transport.mmd).*

Without resends a single lost datagram cost the whole 2.5 s timeout. Measured
with 0.5% loss, 30 nodes and k=5, under the earlier rule that refused a STORE
when a node did not answer, 26 of 80 publications lost a replica without
resends and none of 80 with them.

Nodes of earlier releases cannot decode the records or the messages of this
one, so all nodes of a network must run the same release.

## 5. Routing

The routing table is Kademlia's: k-buckets over the 256-bit space, split when
they cover the node's own id or when the depth is not a multiple of 5
(Kademlia §4.2). The depth is that of the bucket's range, "the length of the
prefix shared by all nodes in the k-bucket's range", not the prefix its
contacts share, as in Python: the sender of an id chooses it, and 21 ids
sharing 251 bits split a far bucket into 253. A table holds at most 1583
buckets. A lookup asks `alpha` nodes at a time and moves towards the key
until the `k` closest nodes it knows have all answered. Defaults: `k = 20`,
`alpha = 3`. It does not wait for rounds (Kademlia §2.3): as soon as a
request answers, fails, or goes unanswered for the wait before its first
resend (section 4), 500 ms for a node never heard from, the lookup asks the
next closest node.
A request set aside goes on until its timeout, and its answer still counts;
among the `k` closest it also holds the end of the lookup, so a slow node
there is still found. When `alpha` answers in a row bring no closer node,
the lookup asks every one of the `k` closest it has not asked. Waiting for
whole rounds, a peer that reported 20 made-up nodes closer to the key than
the holder, at addresses where nobody answers, spent four rounds of 2.5 s
and the whole lookup on them; now they cost about 3 s. The check of an
empty replica (section 7) and the quorum read of the Status List (section
10) still ask in rounds.

A lookup also stops after 10 s, or after 8 × (`k` + `alpha`) requests: a
peer that answers every request with closer nodes made up on the spot kept
a lookup going without end, and with it the daily republication of every
record. In a simulation of honest networks of 100 to 10 000 nodes a lookup
sent at most 63 requests with `k = 20`, of the 184 allowed. A lookup stopped
with nodes left to ask is cut short: a publication on it is degraded
(section 6), and a read that has not found a valid record by then returns
nothing. Whether cut short or not, a lookup of nodes returns the `k`
closest of the nodes that answered: a publication sends no STORE to a node
that was never asked, or never answered.

A contact is a triple: an id, an IP address and a port (Kademlia §2.3).
Nothing binds an id to an address, so any peer can name a node at an address
of its choosing: one where nobody answers, or one where the peer answers
itself under the node's id. A lookup therefore drops a triple whose address
does not parse, takes each id once from one answer, and asks an id at the
triple the routing table holds, first, and at up to `alpha` other triples
peers name for it; a triple that fails leaves the lookup, not the id. The triples of one
id hold one place among the `k` closest, so they cannot push other nodes out.
A lookup of nodes returns each id once: at the triple the routing table holds,
if that triple answered, otherwise at the first that answered. Until December
2026 only the first triple named for an id was asked, and one answer naming
the holder at a wrong address hid the holder from the lookup; it now costs one
more request.

A node that sends a message enters the routing table at once (Kademlia §2.2),
however busy the node is sending records to other new nodes (section 11). When
its bucket is full and cannot split, the bucket's oldest contact is pinged to
learn whether it is still there, and the newcomer waits in the replacement
list. That ping runs once at a time per contact, so a flood of made-up
identities does not turn every message into a ping. Until November 2026 a node
met while another was being sent its records was dropped instead. A lookup
would usually find it again in a large network, but not in a small one: after
one bootstrap pass of 30 nodes with `k = 20`, half of the nodes knew at most
20-22 of the 29 others, against 26-27 now.

Unresponsive contacts follow Kademlia §4.1 rather than being dropped at the
first timeout. A failure starts an exponential backoff (5 s to 300 s), and
after 5 failures in a row the contact is stale: it is replaced if a replacement
exists, otherwise kept but not advertised. Any answer clears the failures. A
failure counts only when the request went to the triple the table holds for the
contact: a request to its id at an address another peer named says nothing of
it. A lookup does not re-ask a triple that failed during it, nor a triple the
table holds and knows is failing, even when other nodes keep reporting it. A once-per-second
maintenance tick pings failing contacts whose backoff has elapsed and, when the
node has no live contact, retries its bootstrap seeds.

## 6. Publication (SET)

![Sequence diagram of a publication: lookup of the k closest nodes, STORE to each replica, and the records of the replicas that refused](docs/design/publish.png)

*Source: [`docs/design/publish.mmd`](docs/design/publish.mmd).*

SET publishes a record of any position: the first publication of a DID and
every rotation are the same operation. The publisher checks its own copy,
including a live record held only on disk. If that copy proves a conflict
or a higher position, publication stops here. Otherwise a node lookup finds
the `k` closest nodes and the publisher sends them the record as STORE,
itself included if it is one of them. There is no prior value lookup.
The replicas check the network themselves (section 7). A replica that refuses
counts only once it shows why: the owner asks it for its record, checks that
a replica holding it would refuse, and verifies it. The outcome is reported
per replica:

- **Complete:** every replica stored the record. Replicas are the nodes that
  answered the lookup; a node that did not is not counted as one.
- **Degraded:** at least one replica stored it, but some did not answer the
  STORE, had no room, or refused it without showing why
  (`unproven_refusals`), or the lookup was cut short (section 5), so closer
  nodes may lack it.
- **Rejected:** a replica showed another valid record at the same position,
  the same document signed again (`signed_again`) or another document
  signed by the key of that position (`other_document`), or a valid higher
  position (`newer_version`); or the record is invalid, or no replica
  stored it. When replicas show several, another document decides, then
  the same document signed again: a leaked key is reported even when
  another replica holds the owner's second signature.

No number of refusals that are not shown rejects a publication: one node
answering under many made-up ids could reach any number [Douceur 2002].

A retry of the same record is safe: replicas that already hold it answer
`AlreadyStored`, and the retry completes the ones that missed it.

## 7. Storing at a replica (STORE)

A replica first checks the form of the record and its key against the tree
(section 3, step 1). Then it decides by what it holds for the key, a record
or the marker of an expired one (section 11), on its own unless it holds
neither:

| The replica holds | The record received, at position N | Answer |
|---|---|---|
| anything, or nothing | not canonical, or its key and code do not reach the root at N | `InvalidRecord`; nobody is asked |
| the same bytes | | `AlreadyStored`; nothing verified, the expiry refreshed |
| a record at M < N | its signature verifies | `Stored`: it replaces M, by a compare and swap that fails if the record changed meanwhile |
| a record at M > N, or the marker of M > N | | `Stale`; nobody is asked |
| another record at N | its signature verifies | `Conflict`: the held record stays |
| a record, or the marker of N of another record | its signature does not verify | `InvalidRecord` |
| the marker of N, of another record | its signature verifies | `Conflict`; nobody is asked |
| nothing, or the marker of M < N, or of N with the same bytes | | the network check below |

The positions between M and N are not needed. A `Conflict` is logged as a
repeated signing when the document is the same, as duplicity when it
differs: only the owner, or a thief of that position's key, could have
signed it. The marker remembers the position of an expired record, and the
SHA-256 of its bytes, for one more TTL (ADR 0015).

A replica that holds nothing knows the record is the owner's, since it
proves its own key, but not whether the owner has published a higher
position since: a replayed record would otherwise bring back an old key. So
an empty replica asks the network before storing:

![Sequence diagram of a STORE to an empty replica: form check, FindHash to the closest nodes, the fetch of higher claims, then Stale with the higher record stored, or the record stored](docs/design/store-check.png)

*Source: [`docs/design/store-check.mmd`](docs/design/store-check.mmd).*

1. It checks the form and tree of section 3, without the signature. A record
   that does not belong to the key is `InvalidRecord`, and nobody is asked: a
   malformed or forged STORE does not cost a lookup.
2. It sends `FindHash` to the nodes closest to the key, asking for the
   position and SHA-256 of the record they hold, all of them rather than
   stopping at the first answer, and leaves no cached copy behind. A replica
   asks them all at once, not three at a time as a GET does: a node asked
   late could be pushed out of the lookup by made-up nodes closer to the key
   in an earlier answer. A node that knows `k` nodes closer to the key than
   itself is not a replica and keeps three at a time. The check ends after
   2 s, fetches included.
3. For each distinct claim of a higher position, it asks the first node
   that made it for its record (`FindValue`) as soon as the claim arrives,
   while the lookup goes on, at most `k − 1` of them. A record counts only if
   it hashes to the claim, has the form of section 3 for the key at a higher
   position, and its signature verifies.
4. **A higher record verified:** the check ends there; the replica stores
   it instead and answers `Stale`. One is enough, however many nodes claim
   lower positions, and the nodes still silent are not waited for. With no
   room for it the replica answers `CapacityExceeded`, and nothing when its
   disk refuses the write: `Stale` promises the record the sender asks for
   as proof. The record it was sent stays out either way.
5. **Otherwise:** it verifies the signature of the record it was sent and
   stores it, whether every node answered, some did not, or it knew nobody
   to ask.

**Why silence does not refuse.** Saltzer and Schroeder's fail-safe default is
to "base access decisions on permission rather than exclusion"
[Saltzer 1975]. Here the permission is the record itself: it proves, from
the DID alone, that the owner signed it. The check looks only for a fact that
withdraws it, a higher record, and a claim that cannot be shown or a node
that stays silent is no such fact. Under the earlier rules, where a record
could not prove its own key, the answers of other nodes were the only
evidence of authenticity, so silence had to refuse; one silent node then
kept an empty replica empty.

**Why hashes, not records.** A node holding the record answers with its
SHA-256, 32 bytes in one datagram, instead of a whole record, about 7 KB in
five or six fragments. With records, every check cost about `k` records, and
a burst of STOREs made the replica receive more fragmented answers from the
same holder than its reassembly limit allows, so it dropped them. The
replica fetches whole records only for claims above the position it was
sent, so a check without such claims fetches nothing, and made-up claims
cost at most `k − 1` fetches. SHA-256 resists second preimages, so a node
cannot serve another record under the hash of a genuine one.

**What it costs.** One lookup per STORE at an empty replica, small answers
only, and a fetch only when a node claims a higher position. A STORE to an
empty replica takes a few round trips longer.

**What it does not do.** It is a read before write without consensus. It
hears every node the replica knows, not every node that exists: a node that
answers with made-up nodes closer to the key can still push out of the
lookup a holder the replica learns of only from another answer, before it is
asked. When no holder of a higher position answers in time, the replica
stores an authentic but superseded record (section 13).

The check runs outside the workers that read incoming datagrams (section 12),
because the answers to its own lookup arrive through those workers. Run on a
worker, 8 such STOREs at once left their lookups without answers.

![Sequence diagram of two attacks on a restarted replica: a forged record refused by its form before any lookup, and a replayed genuine record replaced by the higher one a holder shows](docs/design/attack.png)

*Source: [`docs/design/attack.mmd`](docs/design/attack.mmd).*

## 8. Reading (GET)

![Sequence diagram of a GET: local copy, or iterative FIND_VALUE until the first record whose key is in the tree and whose signature verifies; then, when the key fails the credential, the repair of the expected record](docs/design/get.png)

*Source: [`docs/design/get.mmd`](docs/design/get.mmd).*

A node that holds a valid copy returns it at once, without asking the
network. Otherwise it runs the Kademlia value lookup and, as in Kademlia
§2.3, stops at the first record that passes the checks of section 3. A record
that fails is discarded and the lookup goes on, so one bad replica cannot end
a read. A GET stores nothing it finds.

There is no vote among replicas. A record proves on its own that the owner
signed it, and a vote would not tell which position is current: replicas
behind would outvote the one that holds the latest. A GET therefore proves
that the record is the owner's, not that it is the current position. **The
application must compare the public key with the key in the Verifiable
Credential**, and that protects against a superseded record only if the
credential of a superseded key is revoked, or expires, at rotation.

**Repair.** When the key a node serves fails the credential, the application
knows from that credential which position and key it expects, and asks for
them (`repair`). The node runs one value lookup, bounded at 5 s, that goes
past copies of the record that failed, lower positions and records that do
not verify, and takes the first verified record at the expected position
with the expected key. A verified higher record met first supersedes it, and
the repair finds nothing. The record found is written as a replica writes a
STORE: it replaces a lower position, never a higher one nor another record
at its own, so a writer that stored a higher record meanwhile wins. The next
GET serves it locally. A repaired record is an ordinary stored record, on a
node among the `k` closest to the DID or not. Only the repair writes what a
lookup found, because the application has checked it against a credential;
a GET that wrote would store whatever a node served.

## 9. Key rotation

![Sequence diagram of a rotation: STORE of position 5 to a replica holding 3, which replaces it, to one already holding 5, and to an empty one, which checks the network](docs/design/rotation.png)

*Source: [`docs/design/rotation.mmd`](docs/design/rotation.mmd).*

A rotation replaces the ML-DSA-65 key, the only key of the document, and
needs new VCs. Key agreement between devices happens outside the DHT, with
ephemeral keys (ADR 0003), so no KEM key is published or rotated. A rotation
is the publication of a higher position with SET: its key is the one the
tree commits to at that position, so a replica holding any lower position
checks it on its own, with the path in the record and one signature, and
replaces what it holds. Nothing else is sent: a replica behind by several
positions, or one that holds nothing, takes the new record directly.

1. The owner picks the position due by its schedule, above every position
   activated so far, and saves it as the highest activated before signing,
   so that a restart never reopens a lower one. This order is the one
   SP 800-208 requires for the index of a stateful hash-based key
   [SP 800-208, §8.1, §9.1]; here a reopened position does not break
   ML-DSA-65, but creates two records at one position.
2. It builds the document of that position, with `prev` naming the record
   published before, signs it once with that position's key, and saves it.
3. It publishes it with SET (section 6). The positions skipped, for example
   after an outage, are never released: their codes stay private.
4. A replica already holding the record answers `AlreadyStored` without
   verifying: retrying a publication is safe, as for an idempotent request
   [RFC 9110 §9.2.2] [Hohpe 2003]. The retry must resend the same bytes: a
   second signature of the same position is refused as a conflict.

A thief of the current key cannot rotate: a higher position needs its own
key and its code, neither of them released. It can sign another document at
the current position, whose code is public; the owner answers by publishing
the next position at once, before its slot, which replaces both wherever it
arrives, and by having the stolen key's credential revoked. The decision to
rotate early and its authorization belong to the application, not to the
DHT.

An old record cannot be replayed as current at a replica that holds a higher
one (`Stale`), nor at an empty replica while a holder of a higher one
answers its check. No node reads a clock to decide a position.

**Custody.** The owner's side of these steps is the `Custody` trait
(`src/custody/`), so that a backend inside a trusted execution environment
can replace the first one, in files, and produce the same records. The
application writes one template of its document; the custody fills in
`seq`, `prev` and the position's key, adds the DID and the proof, and signs,
so a code never passes through the application before its record. It signs
a position only when its slot has come: from a start `T`, every interval
`D`, the position due is `floor((now - T) / D)`, or the highest activated if
greater; position 0, signed at provisioning since the genesis commits its
body, is due until `T + D`, also before `T`. It writes a new position as the highest activated, flushed to the
device, before returning its record; within the slot it returns the same
bytes again, and it never signs below the highest activated. Before its slot
only the next position that is not skipped can be activated, once, with an
authorization the application's verifier accepts (the issuer's, in this
project); the position due then becomes that one, so the next falls due at
its normal boundary. A position whose key has leaked is skipped for good.
Once a record is published, the secrets of the positions below it are
erased. The file backend keeps the seeds and codes, the calendar and the
records in a directory only the process's user can read, and one instance
at a time holds it, through an exclusive lock: each instance decides from
its own copy of the state, so two would each sign the next position. Each
of its files ends with the SHA-256 of its other bytes, and a file that does
not match it is refused rather than trusted: one bit the device flipped in
the highest activated position would sign that position again, one in the
calendar would consume positions early or stop the rotation. The secrets are
checked only when a position is signed, so a custody whose secrets are
damaged still serves its published record. It trusts the device's files
and the time supplied at opening
([ADR 0013](docs/adr/0013-validate-time-before-opening-files.md)).
Enforcing the calendar against the host needs a backend that keeps its
own time and state.

## 10. Status List

The Status List lists revoked credentials and is signed by the issuer with
ML-DSA-65, whose raw public key (1952 bytes) every node reads from
`issuer.bin`. Because it changes more often
than DID Documents, reads use a quorum: with `alpha = 3`, two byte-identical
copies out of at most three, the local copy counting as one. A split with no
majority returns nothing. The issuer publishes the first list with SET and
replaces it with `UpdateStatusList`, which succeeds on a strict majority of
at most `alpha` replicas. It is exempt from the STORE check of section 7,
which is about DID records. The list carries no version yet, so nodes accept
any list the issuer signed, an older one included.

## 11. Replication, churn and expiry

- **New nodes** receive the records they become responsible for (Kademlia
  §2.5): when a node learns of a new contact, it sends that contact the records
  for which the contact is among the `k` closest nodes it knows, counting
  itself. Only the closest existing node in that local view sends. An
  incomplete routing table can still admit extra copies.
  These STOREs go through the rules of section 7. Finding those records means
  scanning the whole storage, so new nodes wait for their records in a queue,
  one at a time (section 12). A node beyond the queue's bound is still added
  to the routing table and gets its records from the next republication.
- **A node that starts with records**, such as a replica restarted from its
  data directory (see Restarts below), sends them to nobody until it has
  joined: a lookup of its own id, then a lookup of a random id in each
  bucket further away than its closest neighbour, as Kademlia's join ends
  (section 2.3), at the end of `bootstrap` or in the recovery once a contact
  answers. Until then its table holds the few nodes met first,
  so it takes itself for one of the closest nodes to keys it is far from, and
  would send records, possibly superseded while it was down, to nodes outside
  the `k` closest. No other node's republication reaches those nodes: they
  would serve the old position to their own reads until their own
  republication is refused as stale and repairs them. In the testbed, before
  this rule, 461 of 2520 reads after a rotation returned an older position.
  The nodes it meets meanwhile still enter its table, and get their records
  from the republication.
- **Returning nodes** are treated as new and refilled the same way when a
  neighbour failed to reach them while they were down, at least 2.5 s before
  they came back. A node whose absence nobody noticed, because it restarted
  within about a second or because no neighbour sent it anything meanwhile,
  stays in their tables as if it had never left, and none of them sends it
  anything: it asks for its records itself (synchronization, below).
- **Republication:** once a day each node sends the records that no other
  node sent it during the day to the others of the `k` closest nodes, itself
  included, as a publication chooses them: sent to `k` other nodes, a
  replica's republication gave a copy to the node after the `k` closest,
  renewed every day, `k` + 1 copies of every record; buckets that no
  lookup touched are still refreshed every hour. A day, well within the TTL
  of 14, costs each record one round a day rather than one an hour; a node
  that restarts does not wait for it, since it asks its neighbours for its
  records (synchronization, below). An empty replica stores what it is sent unless a node
  shows it a higher position, and a replica behind takes any higher position,
  so the holders alone refill the replicas that came back empty and move on
  those left behind. A replica that refuses a republication as `Stale` may
  hold a higher position the holder lacks: the holder asks one of these
  replicas, drawn at random, for its record, and takes it if a replica
  holding its own would, a verified higher position. One fetch per record and
  republication bounds what made-up refusals cost, and the random draw keeps
  one node that always refuses without showing anything from blocking every
  repair.
- **The owner's republication:** at least every 24 hours, and whenever it comes
  back online, the owner sends its current record again with the saved bytes.
  It restores the copies when no holder is left, and replaces a superseded
  record an empty replica took (section 13).

![Sequence diagram of a holder's republication: stored by a replica that restarted empty, refused as stale by one holding a higher position, whose record the holder then takes, and the owner's republication when no holder is left](docs/design/repair.png)

*Source: [`docs/design/repair.mmd`](docs/design/repair.mmd).*

- **Synchronization at start** (ADR 0007): every node, each time it starts
  listening, once it has joined (at the end of `bootstrap` from a seed that
  answered, or, once no bootstrap is running, in the recovery as soon as a
  contact answers: a node with no seeds, or whose seeds did not answer
  while another node reached it), asks its
  neighbours for the records it should hold. The join's lookups in the
  buckets further away than its closest neighbour help fill its table.
  With the lookup of its own id alone, a node with `k = 3` knew 4 or 5
  of the 9 other testbed nodes and missed the one honest replica in 2
  of 20 restarts. With the extra lookups it selected 6 to 9 neighbours
  across both 10-node series on 2026-12-14. With two liars it missed
  an available honest replica in 1 of 20 restarts. Both passes selected
  the same six neighbours in that round. The trace records the selection,
  leaving open which other contacts the node knew
  ([S1, sections 17 and 21](EXPERIMENTS.md#21-s1-through-both-passes-on-bf87ed7)).
  Of the
  nodes it knows, those that answered and its contacts that are not
  failing, it asks `max(alpha, ceil(k/2), 10)` among the `max(k, that
  number)` closest: the closest first, then each time the one farthest, by
  XOR, from the nearest of those already chosen, one per IP address. Nodes
  far from each other are close to different keys: in a simulation with
  random ids and `k = 20`, the 10 closest held no copy of 0.5% to 0.85% of
  the keys a node should hold, 10 spread in this way of 0.05% or none, as
  all 20 do. With a small `k` the other holders of a key are few and all
  close to the node, so it asks the 10 closest: with `k = 3`, the 3 closest
  held no copy of 4% to 6% of the keys, the 10 closest of none. Each
  lists the keys of the records it holds of which the node is one of the `k`
  closest it knows, counting itself among them as a publication counts the
  publisher: left out, a neighbour among the `k` closest listed a key to
  the node after them, a copy beyond the `k` closest that rotations never
  reach. Each key comes with the position and SHA-256 of its record, in
  key order, one datagram of 19 keys per page; the next request names the
  last key received. The node
  waits for the lists 5 s at most and merges the pages received by then,
  so a neighbour slow to send its pages holds the fetches back no longer.
  For each distinct new DID candidate, the receiver looks up the nodes
  closest to that key and applies the publication placement rule. It skips
  a fetch only when a complete lookup with no known failures puts the
  receiver outside the closest `k`. A timeout, a short result or an
  exhausted budget leaves the key eligible. Local contacts can be stale.
  A live replica in memory or on disk can still take a rotation even
  outside the closest `k`. This check does not apply to the Status List.
  It takes, per eligible key, the highest position listed, only if it lacks the key or
  holds a lower position, the keys listed by more neighbours first: a key it
  should hold is listed by most of them, a key one neighbour made up by that
  one alone. It fetches the record from a neighbour that listed it
  (`FindValue`), and writes it by the rules of a replica, as a repair does,
  only if it hashes to the entry, is in the tree at that position, and its
  signature verifies; otherwise it goes on to the next neighbour that listed
  it, then to a lower position. A node restarted from its data directory
  thus takes the rotations and the records published while it was down, and
  one that missed nothing spends the lists only, about 14 KB with DID records
  and `k = 20`. A neighbour that lists a key it does not show refuses
  nothing. A second pass or a republication can supply it. A neighbour that twice
  does not show a record it listed is asked for no more records: it says it
  holds none, shows another one at the position listed or below, or one
  that fails its checks, which no honest neighbour does, since positions
  only rise and the owner signs each once, or it does not answer, the
  request sent again included, so it has most likely left. One that shows
  a higher position is still asked, since its list may predate a rotation.

![After join the receiver merges ListKeys pages, checks new DID placements with FindNode and fetches eligible records. Only a partial first pass triggers a retry.](docs/design/sync.png)

*Source: [`docs/design/sync.mmd`](docs/design/sync.mmd).*

- **Expiry:** records expire 14 days after they were written or last
  renewed. There is no delete. An application that needs a record to stay
  must publish it again before then. Once a DID record expires, the replica
  keeps only its key, its position and the SHA-256 of its bytes, the
  marker, for 14 more days from that expiry: a replay of a lower position
  meanwhile is stale even if no node answers its check, and another record
  at that position is a conflict (ADR 0015). The same bytes go through the
  check, since the replica no longer holds them. Only a stored, verified
  record sets a marker, and nothing extends it. A marker can appear while
  a request waits for the network. The store checks the current position
  and digest again under the entry lock before reserving space. This also
  covers a record that has expired but has yet to be pruned.
- **Restarts:** a replica given a data directory keeps each record in a file
  and serves it again after a power cut, with the rest of its TTL, before any
  other node answers. A new or changed record is on the device before the
  replica acknowledges it; if the disk refuses the write, nothing changes
  and the replica does not answer, so the sender counts it as unavailable.
  If only the flush of the directory fails, the new file is already in
  place: the replica holds the new record in memory too, as a restart
  would, and still does not answer, since a power cut may lose it. It
  answers the same bytes again only once it has written the file whole
  again, durably: a flush that succeeds after a failed one does not prove
  that the rename reached the device. The owner's custody likewise
  returns a record only once the state that holds its position as signed
  is durable.
  One store at a time holds a data directory, through an exclusive lock
  taken before it reads anything: two stores on one directory each
  decided from their own copy of it, both acknowledged a record for one
  key, and only the file written last survived.
  A renewal of the same bytes only moves the expiry, and never earlier, so
  the record file is not written again: once a day the expiries that
  renewals moved later are written all in one file, each with the SHA-256
  of the record it renews, so that it never extends a record written after
  it. A node that stops writes
  them once it no longer answers STOREs, and one write of that file runs at
  a time. A power cut loses at most
  a day of TTL, which the next renewal gives back. Writing the expiry in each
  record file made every flush rewrite every record, about 7 KB to move 8
  bytes. A file is replaced by writing a temporary one,
  flushing it, renaming it over the old one and flushing the directory, so a
  power cut leaves the old file or the new one. A temporary file a crash
  leaves is never loaded, and the next write of its key replaces it; an
  opening removes no file, since the directory may hold files of other
  programs. The marker of an expired
  record lives in the same file. Each file ends with the SHA-256 of its
  other bytes, and a file that does not match it, such as one with a bit
  the device flipped, is not loaded: the replica would otherwise serve a
  record whose signature no longer verifies, keep it against the valid one,
  and return it from a repair. Without a data directory a replica restarts
  empty, and takes its records back from its neighbours (synchronization,
  above).
  A replica opens its directory one file at a time, within its storage
  budget: opening holds what the budget keeps, the names of the files and
  the file of renewals, and one record at a time, where it read every file
  first. When the budget was lowered below what the directory holds, a
  live DID record beyond it stays in its file and is held by its position
  and the SHA-256 of its bytes: a lower position is stale, and its renewal
  is kept. It is still a copy of the replica (ADR 0014): a read from
  another node gets it from its file, at most eight files at once, beyond
  which the node answers as for a key it does not hold; `FindHash` and the
  lists of the synchronization answer from memory; the republication and
  the replication to a new node send it, read when its turn comes; and its
  own bytes, received again without room, renew it on disk. Another record
  at its position is a conflict once its signature verifies, as it would be with
  the record in memory: the SHA-256 tells the two apart without reading the
  file, and the write itself checks it again. Once the signature verifies,
  the replica reads its record from the file, only to log, as it would with
  the record in memory, whether the other record is the same document signed
  again, an error of the owner, or another document signed by the key of that
  position, a sign that the key may be in other hands and that the owner
  should rotate. The synchronization does not
  fetch such a record, and a read or a repair does not return one from
  other nodes. While the record is live, the replica
  can take it back into memory when it receives the same bytes and has room
  for them, or when it restarts with a sufficient budget. A higher position
  replaces it. After expiry, accepting the same bytes requires a durable
  write with a fresh expiry, even if pruning has
  yet to replace the file with a marker. Previously, leaving a record out
  of memory left its key empty. A lower position that no neighbour
  contradicted could overwrite its file. Held by its position alone, as the
  marker of an expired record, a smaller valid record at its position was
  stored over its file and served. The store refuses to open if the
  budget cannot hold even the positions.

## 12. Concurrency and resource bounds

- One task reads the socket and hands datagrams round-robin to one worker per
  core. When every worker's queue is full, reading waits instead of dropping.
- Signature verification runs on a blocking pool capped at the number of cores,
  so that a small ARM board is not swamped by threads. The caller builds the
  Tokio runtime with that cap.
- A STORE that needs the check of section 7 runs in its own task, at most 256
  at once. Beyond that the STORE is dropped, as an overloaded node drops
  datagrams. Each check fetches at most `k − 1` records.
- Storage holds at most 512 MiB by default and never evicts a live record to
  make room: a full node answers `CapacityExceeded`. A marker costs its key
  and 48 bytes, a record held on disk beyond the budget (section 11,
  Restarts) its key and 56 bytes.
- With a data directory, a dedicated thread writes new and changed records
  (ADR 0009). A writer reserves one key and releases the shard before I/O.
  Up to 64 writes wait behind the active one. Their keys and records,
  including the active write, fit in 2 MiB. A full queue leaves a STORE
  unanswered. Identical confirmed bytes renew in memory. Expiry and the
  daily flush run on the blocking pool.
- The server admits four concurrent application GETs by default.
  A DID read during a background join can start at the first live
  contact. An unsuccessful network lookup started during that join
  gets one more attempt if the join discovers peers. Waiting for a
  route or join completion releases capacity. Each attempt checks
  local storage and the remembered position again.
- A GET that encounters a local write of its key waits up to one second.
  On timeout it returns `None` without a lookup. FIND_VALUE and FIND_HASH
  give no answer on timeout. Persistent nodes handle record writes within
  the 256 places for STOREs and those reads in up to 256 separate tasks,
  leaving receive workers free for other requests and replies. The bounds
  apply separately. An excess request is dropped.
- One task per `listen` asks the neighbours for records at startup
  (section 11). Each pass takes at most 64 pages per neighbour in 5 s,
  checks placement with up to three concurrent node lookups (350 ms each,
  two seconds shared), fetches four records at once and at most two per neighbour, and ends
  within 30 s. An incomplete list, a missing fetch, temporary write
  contention or a deadline makes a pass partial. Only a partial first
  pass gets one retry, after a random 30–35 s. It uses fresh lists from
  current healthy contacts and skips records already held. A full store
  or a write failure stops the pull without retry. A complete pass cannot
  account for keys omitted from the lists. A neighbour that lists keys
  it never shows costs two fetches at most. A neighbour builds one page at a time, whoever
  asks: a request that comes meanwhile gets no answer, which bounds its scans
  of the storage however many addresses ask. There is no allowance per
  address: a `FindValue` already brings back a whole record from any
  address, and a sender over UDP can write another source address in each
  request.
- Partial messages hold at most 8 MiB, and the oldest leave when a fragment
  does not fit (section 4).
- Both the daily pass and replication to a new node queue 32-byte keys.
  The daily pass skips a lookup if the record is no longer due. After the
  lookup it checks age and expiry while copying the current record under
  one storage lock. A new node needs even recently renewed records, so
  each of its four concurrent sends takes the current live bytes when
  its turn comes. No storage lock spans network I/O. A rotation after
  that read can still cross a STORE already in flight.
- A publication or republication shares one serialized STORE across the
  replica calls. Each call writes its own message id into the first
  fragment in a private datagram buffer. A resend uses the same frame
  and ids to regenerate the same datagrams. A new call after a receipt
  without an answer gets its own ids.
- Sending new nodes their records (section 11) scans the whole storage, so one
  scan runs at a time and at most 256 nodes wait for it. The bound is on the
  records, not on the routing table: a node met beyond it is still added. The
  scan reads the routing table 256 records at a time, so a node making contact
  meanwhile does not wait for the whole scan to enter the table.
- The routing table sits behind Tokio's `RwLock`, which is fair: a waiting
  writer goes before readers that come after it. A lookup therefore runs each
  request to a peer as its own task. Between two answers the lookup reads or writes the table, and a request
  may be waiting to write it, because a node met in an answer enters the table.
  If the lookup polled its requests itself, it would stop polling them while it
  waits for the table. The lock would then be handed to a request nobody polls,
  and the whole node would stop. This is the "futurelock" of [Oxide RFD 609],
  which recommends a `JoinSet` for such sets of requests. It happened in the
  testbed with 127 nodes, `k = 20`: a node stopped answering two seconds after
  the first publication. The quorum read of the Status List, which waits for
  every answer of a round before touching the table (`join_all`), is not
  affected.

## 13. Known limits

- **A complete pass can miss a replica.** The receiver checks only keys
  its neighbours list. In the [154-node control](experiments/2026-12-16-restart/README.md)
  the receiver ranked 20th but saw no keys. Both later GETs resolved the
  DID remotely and left its storage empty. In [2G](experiments/2026-12-17-retry/README.md)
  even a complete second pass could miss a returning holder whose
  contact had yet to recover. Completion describes the visible work.
- **Placement can change after a lookup.** A timeout or an exhausted
  budget leaves a new candidate eligible for a verified fetch. Even a
  correct placement can become an extra copy when a closer peer returns.
  In [2F](experiments/2026-12-17-readiness/README.md) node-71 moved from
  20th among available peers to 21st. Later rotations can bypass that
  copy. A DID GET may return it locally while its signature still verifies.
  Callers needing a specific position must compare the credential and
  use explicit repair as described in section 8.
- **An empty replica can store a superseded record.** When no holder of a
  higher position answers its check in time, because there is none among the
  nodes it knows, because made-up nodes pushed it out of the lookup, or
  because of a partition, it stores the authentic but older record it is
  sent. A node that synchronizes at start can do the same when the
  only position its neighbours show is the older one. It serves it until a higher one reaches it, from a holder's
  republication or the owner's, which it then takes. Meanwhile readers rely
  on the credential check of section 8, and repair their copy.
- **Made-up ids cannot forge, but they cost.** A node answering under many
  ids can delay a check up to its deadline, make the replica fetch up to
  `k − 1` records, and fill routing tables, up to 1583 buckets (section 5),
  whose hourly refresh then starts one lookup per bucket, all at once. Its
  made-up nodes are asked only after the answer that names them, so their
  claims come after those of the nodes a replica knew: they hide a higher
  record only from a replica that knew no node holding it (or from a node
  far from the key, which asks `alpha` nodes at a time and may meet them
  first). It cannot make a replica
  store a record the owner did not sign. For a node the publisher's routing
  table does not hold, a peer that answers under its id at an address of its
  own, before the node does, is where the publication sends that node's
  STORE; a read still asks the node at its own address.
- **An answer counts for the address it comes from.** Message ids are drawn
  at random for each request, so a node that does not read the traffic cannot
  answer for another; one that reads it can, and then hide a higher record
  from an empty replica as above.
- **A flood of fragments still pushes honest messages out.** A sender that
  opens new partial messages faster than an honest message completes, tens
  of thousands within a few milliseconds, under forged addresses if it
  likes, pushes that message out of reassembly. Such a flood also fills the
  link, and only the network can stop it. A node that asks for more answers
  carrying a record at once than 8 MiB holds, about a thousand, loses the
  oldest of them the same way.
- **A node that asks for many records at once can lose answers in its
  socket.** The node leaves the socket's receive buffer at the system
  default (`net.core.rmem_default`, 212992 bytes on the test machine), and
  UDP has no flow control: answers that arrive faster than the node reads
  them are dropped by the kernel before reassembly sees them [RFC 8085,
  §5]. A read asks `alpha` nodes at once and ends with the first valid
  record, so it may not need a lost answer; if it does, a resend asks for
  it again. On the testbed, 127 nodes on one machine, a gateway reading
  64 records at once dropped up to about 1 400 datagrams. Every read
  still found its record, also where the gateway sent no resend; the
  slowest took 24 ms, or 415 ms with every container limited to 0.5 CPU
  (`EXPERIMENTS.md`, K1). In the integration test, every node in one
  process on loopback, the same 64 reads lost thousands of datagrams and
  some came back empty.
  This is the incast of synchronized reads [Phanishayee 2008], where a
  larger buffer only moves the threshold: an application that reads many
  DIDs keeps a few reads in flight (the gateway test keeps eight),
  regulating the bursts it causes [RFC 8085, §3.1.6]. The node sets no
  limit of its own on the requests it keeps waiting: the measurements did
  not call for one (ADR 0008). The check of an empty replica is such a
  node when the nodes it asks claim higher records: it fetches every claim
  at once, up to `k − 1` records, and no application regulates it. With 18
  liars of 19 replicas on the testbed, in one run of two three of 20
  restarted replicas dropped 6 datagrams each and a rotation took up to
  239 ms; every one took the right record (`EXPERIMENTS.md`, section 20).
- **A stolen key of a published position** can sign another document at
  that position, which holders refuse and an empty replica that sees no
  higher position may store. The owner's next position supersedes it.
- **A copy of all the seeds and codes** gives every future position to its
  holder: the DID must be replaced. A lost store ends rotation the same way.
- **The file custody trusts its host.** A party that can write its files or
  supply a false time at startup can move the calendar. A party that
  controls the files can also recompute their hashes. A custody restored
  from an older backup can sign a published position again.
- **A damaged custody stops.** It refuses to open, or to sign once its
  secrets are damaged, and repairs nothing: it can be restored only from a
  copy at least as recent, otherwise the DID must be replaced.
- **A tree has 63 positions.** Once position 62 is published the DID cannot
  rotate again; moving to a new tree is not defined yet.
- **The host supplies time at startup.** A persistent replica and a file
  custody require synchronized Linux time or a current UTC sample verified
  by the platform before opening files. A wrong initial reference can
  expire records early, extend their lifetimes or advance the calendar.
  An open instance uses elapsed time from that reference, including
  suspend on Linux. A step of the wall clock cannot move it. Disk
  expiries remain Unix times across restarts. A memory-only replica
  needs only elapsed time ([ADR 0013](docs/adr/0013-validate-time-before-opening-files.md)).
- **The data directory is trusted.** The hash at the end of each file
  catches what the device damaged, not what a party that can write the
  directory changes: it can recompute the hash. Records read from it are
  verified again before a GET returns them, but such a party can plant a
  marker that makes the replica refuse a DID's lower positions for its
  lifetime.

## 14. How behaviour is measured

`testbed/` runs one node per Docker container, with latency and loss emulated
by `tc netem` from published backbone measurements (LAN, WAN Europe, WAN
Trans-Atlantic), and an attacker that reads all the containers' traffic. It
sends forged records (the owner's DID and the public proof of the position
it saw, its own key): one per rotation (`race`), many at once (`burst`), a
position 1 right after each position 0 (`successor`), or to every node all
the time (`persist`); and it can answer `FindHash` for other nodes under
guessed ids (`spoof`). A testbed-only switch makes chosen nodes lie in
`FindHash`. Measurement modes time publications, rotations with replicas
restarted empty, and count copies over time under churn. See
`testbed/README.md` for the commands, and `EXPERIMENTS.md` for the
experiments and their results.

## 15. References

- [Birrell 1984] A. D. Birrell and B. J. Nelson, "Implementing Remote Procedure
  Calls", *ACM Transactions on Computer Systems* 2(1), 1984.
- [Douceur 2002] J. R. Douceur, "The Sybil Attack", IPTPS 2002.
  https://doi.org/10.1007/3-540-45748-8_24
- [FIPS 204] NIST, "Module-Lattice-Based Digital Signature Standard", FIPS
  204, August 2024.
- [FreeBSD ip_reass] FreeBSD, `sys/netinet/ip_reass.c`, `ipq_reuse`.
  https://github.com/freebsd/freebsd-src/blob/main/sys/netinet/ip_reass.c
- [Hohpe 2003] G. Hohpe and B. Woolf, *Enterprise Integration Patterns*,
  Addison-Wesley, 2003, "Idempotent Receiver".
- [Karn 1987] P. Karn and C. Partridge, "Improving Round-Trip Time Estimates in
  Reliable Transport Protocols", ACM SIGCOMM 1987.
- [KERI] Trust over IP, "Key Event Receipt Infrastructure (KERI)", v1.1,
  "Pre-rotation" and "Reserve Rotation".
  https://trustoverip.github.io/kswg-keri-specification/
- [Linux ip-sysctl] The Linux kernel documentation, "IP Sysctl",
  `ipfrag_high_thresh`. https://docs.kernel.org/networking/ip-sysctl.html
- [Maymounkov 2002] P. Maymounkov and D. Mazières, "Kademlia: A Peer-to-peer
  Information System Based on the XOR Metric", IPTPS 2002.
- [Oxide RFD 609] Oxide Computer Company, "Futurelock", RFD 609, 2025.
  https://rfd.shared.oxide.computer/rfd/0609
- [Phanishayee 2008] A. Phanishayee, E. Krevat, V. Vasudevan, D. G.
  Andersen, G. R. Ganger, G. A. Gibson and S. Seshan, "Measurement and
  Analysis of TCP Throughput Collapse in Cluster-based Storage Systems",
  USENIX FAST 2008, §1, §4.3.
  https://www.usenix.org/legacy/events/fast08/tech/full_papers/phanishayee/phanishayee_html/index.html
- [RFC 6298] V. Paxson, M. Allman, J. Chu and M. Sargent, "Computing TCP's
  Retransmission Timer", RFC 6298, 2011.
- [RFC 8085] L. Eggert, G. Fairhurst and G. Shepherd, "UDP Usage
  Guidelines", RFC 8085 (BCP 145), 2017, §3.1.6, §5.
  https://www.rfc-editor.org/rfc/rfc8085
- [RFC 8391] A. Huelsing, D. Butin, S. Gazdag, J. Rijneveld and A. Mohaisen,
  "XMSS: eXtended Merkle Signature Scheme", RFC 8391, 2018, §4.1.8.
- [RFC 8554] D. McGrew, M. Curcio and S. Fluhrer, "Leighton-Micali Hash-Based
  Signatures", RFC 8554, 2019, §5.4.
- [RFC 8900] "IP Fragmentation Considered Fragile", RFC 8900, 2020, §3.7.
  https://www.rfc-editor.org/rfc/rfc8900
- [RFC 9110] R. Fielding, M. Nottingham and J. Reschke, "HTTP Semantics",
  RFC 9110, 2022, §9.2.2 "Idempotent Methods".
- [RFC 9162] B. Laurie, E. Messeri and R. Stradling, "Certificate
  Transparency Version 2.0", RFC 9162, 2021, §2.1.1.
- [RFC 9964] "ML-DSA for JOSE and COSE", RFC 9964, May 2026.
- [Saltzer 1975] J. H. Saltzer and M. D. Schroeder, "The Protection of
  Information in Computer Systems", *Proceedings of the IEEE* 63(9), 1975,
  section I-A-3.
- [SP 800-208] D. A. Cooper et al., "Recommendation for Stateful Hash-Based
  Signature Schemes", NIST SP 800-208, 2020.
  https://doi.org/10.6028/NIST.SP.800-208
- [Trungadi 2025] F. Trungadi et al., "Securing Modbus in legacy industrial
  control systems: A decentralized approach using Proxies, Post-Quantum
  Cryptography and Self-Sovereign Identity", *Journal of Information Security
  and Applications* 94 (2025) 104199. https://doi.org/10.1016/j.jisa.2025.104199
