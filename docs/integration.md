# Integration guide

This guide is for developers of applications that create, rotate, publish and
resolve `did:iiot` identifiers with AuthKademlia-RS, from Python or from Rust.
It states what the application must do for the guarantees of
[DESIGN.md](../DESIGN.md) to hold; DESIGN.md explains why.

## Contents

1. [Responsibilities](#1-responsibilities)
2. [Running a node](#2-running-a-node)
3. [Record format](#3-record-format)
4. [Creating a DID](#4-creating-a-did)
5. [Publishing a record](#5-publishing-a-record)
6. [Rotating the key](#6-rotating-the-key)
7. [Republishing](#7-republishing)
8. [Resolving a DID](#8-resolving-a-did)
9. [Key custody](#9-key-custody)
10. [The Status List](#10-the-status-list)
11. [Migrating from UUID-based DIDs](#11-migrating-from-uuid-based-dids)

## 1. Responsibilities

| The node | The application |
|---|---|
| Checks the form of every record, its key against the tree its DID commits to, and its signature | Writes the template of its document; its custody builds the tree, the genesis and the DID ([section 4](#4-creating-a-did)) |
| Keeps one record per DID, replaced by any verified higher position | Keeps the custody's directory as private as a key; the custody releases a code only with its position |
| Before an empty replica stores a record, looks for a node that shows a higher one | Publishes the record the custody prepares, and resends the saved bytes on every retry |
| Republishes the records it holds every day, and takes a higher one a replica shows | Prepares the position due; the custody signs each position once and never one below the highest activated |
| Returns a verified record on a read, and on request fetches the one a credential names | Republishes its current record at least once every 24 hours, and decides whether the key it reads is trusted |

## 2. Running a node

Build the Python module with `maturin develop --features python` (see the
[README](../README.md#python)). Every method of `Server` returns a coroutine.

```python
import os
import authkademlia_py

async def start(port: int, seeds: list[tuple[str, int]]) -> authkademlia_py.Server:
    node_id = bytes.fromhex(os.environ["NODE_ID"])
    node = authkademlia_py.Server(node_id=node_id, ksize=20, alpha=3, sig_cache=True)
    await node.listen(port, "0.0.0.0")
    await node.bootstrap(seeds)
    return node
```

- Use the same `ksize` and `alpha` on every node of a network: replica sets
  and the Status List quorum derive from them. The Python constructor
  raises `ValueError` for zero `ksize`, `alpha` below 3 or an invalid
  `max_concurrent_gets` before opening the data directory.
- `listen` once per node: while it listens, another `listen` raises
  `RuntimeError`. To move it to another port, `await node.stop()` first.
- After joining, the node asks neighbours for missing records in the
  background. If the first pass is partial it can try once more after
  30–35 seconds. A full store or a disk write failure stops the pull.
  Check the log for the outcome of each pass. A complete pass covers
  the lists the neighbours supplied.
- `sig_cache=True` keeps the results of signature verifications for an hour;
  it pays off when the same records are read repeatedly.
- `data_dir="/var/lib/dht"` keeps the records the node holds on disk, so that
  after a power cut it serves them again, with the rest of their TTL, before
  any other node answers. A new record is on disk before the node
  acknowledges it; renewed expiries are written every `flush_secs` (86400,
  one day, by default), all in one file: a record file is written only when
  its record changes. One node at a time holds a `data_dir`: another
  `Server` on it, in the same process or another, raises `RuntimeError`
  until the first is garbage collected or its process ends; a node not
  stopped first lets go of it a moment later, once its tasks end. A
  `max_storage_bytes` below what `data_dir` holds leaves the records beyond
  it on disk: the node still serves, sends and renews them, reading each
  from its file when it is asked for it, and refuses their lower positions
  and other records at their positions; one that cannot hold even their
  positions raises `RuntimeError`. Without `data_dir` a restarted node starts empty.
  Either way, once it has joined, the node asks its neighbours for the
  records it should hold and takes those it lacks or holds at a lower
  position, such as a rotation published while it was down. On a device,
  prefer a persistent directory: it serves its records before any other node
  answers.
- `issuer_path` is needed only on nodes that verify the Status List
  ([section 10](#10-the-status-list)).
- Signature verification releases the GIL and runs on every core.
- `await node.stop()` notifies the neighbours and releases the socket.
- `await node.stats()` returns the size of the routing table, the storage use
  and the signature cache entries.

A Rust application uses `auth_kademlia_rs::network::Server` with the same
operations, inside a Tokio runtime whose blocking pool is bounded by the
number of cores, as [`examples/publish_did.rs`](../examples/publish_did.rs)
shows. The owner's side of sections 4 to 9 is the `Custody` trait of
`auth_kademlia_rs::custody`, kept in files by `FileCustody`, with the same
operations as the Python class; `auth_handler::owner::OwnerTree` holds a
tree's secrets in memory, for tests and examples. The formats are in
`auth_handler::tree` (`Tree`, `Genesis`, `document_at`) and
`auth_handler::did` (`canonical_bytes`, `key_of_did`).

### Rust configuration

Import `ServerConfig`, `AuthKademliaConfig` and `Server` from
`auth_kademlia_rs::network`. Start with `ServerConfig::new(verifier)`
and pass the settings to `Server::try_from(config)?`. The [Rust
example](../README.md#rust) sets a stable ID. A fresh configuration
uses a random ID, a memory store with the default TTL, four concurrent
GETs, and `AuthKademliaConfig::default()` (k=20, alpha=3).

Set `config.storage` to `Some(Arc::new(store))` to supply a store.
The verification cache is off by default. Set
`config.signature_cache_capacity = Some(DEFAULT_SIGNATURE_CACHE_CAPACITY)`
to share 4,096 entries between the server and protocol, or supply another
positive capacity. The constant is in the same module. Use `None` to
disable caching. In Python `sig_cache=True` selects 4,096 entries.

The Rust constructor returns `InvalidInput` for invalid network settings,
a zero cache capacity or a GET limit outside the Tokio semaphore range.
Call `config.validate()?` before acquiring resources when needed.
Each `listen` builds an `AuthKademliaProtocol` with a fresh routing table.

### Routing identity

Assign each device a unique random 32-byte routing ID during provisioning.
For example, run `python3 -c 'import secrets; print(secrets.token_hex(32))'`
once per device and keep the result in its configuration. Reuse it after a
restart, including when the device keeps records only in RAM. Two live
nodes sharing an ID compete for the same routing entry. The ID is public
and independent of the DIDs the application publishes.

| Entry point | How to supply the same ID at every start |
|---|---|
| `dht_node` | Set `NODE_ID` to exactly 64 hexadecimal digits. A malformed value stops startup before the store opens. |
| Rust | Set `config.node_id = Some(id)` with `id: [u8; 32]`. |
| Python | Pass `node_id=` with 32 bytes. The example above reads the environment in the application. |

Omitting `NODE_ID` in the binary logs a warning and generates a temporary
ID. The library generates a fresh ID for each new server constructed with
`None`. A data directory retains records only. Stopping and listening
again on the same server preserves its ID.

Each listen begins with an empty routing table. Bootstrap with the current
seed addresses. Repeating bootstrap can discover additional contacts, but
the startup pull runs at most once per listen. An unchanged ID keeps the
same XOR distances to the same keys. The set of live nodes can change
which records this node should hold.

### Reading during bootstrap

For a reader, replace the blocking step in the example with
`await node.bootstrap_background(seeds)`. This schedules discovery
and lets the application issue GETs immediately. The original
`await node.bootstrap(seeds)` still waits and returns the discovered
addresses. Choose one entry point per join.

```python
node = authkademlia_py.Server(node_id=node_id, max_concurrent_gets=4)
await node.listen(port, "0.0.0.0")
try:
    await node.bootstrap_background(seeds)
    record = await node.get(did)
    joined = await node.wait_bootstrap()
finally:
    await node.stop()
```

In Rust, configure the limit with `server.set_max_concurrent_gets(4)?`.
After `listen`, call `server.bootstrap_background(seeds)?`, then
`server.get(&did).await`. Rust also exposes `server.bootstrap_pending()`.
Starting a second background join while one is active returns an error.

A local DID is checked immediately once the read is admitted. On a
local miss the reader waits for a live contact or the end of discovery.
If a lookup started during the join finds no valid copy, the reader
waits for successful completion and tries once more, checking local
storage and the remembered position again. A timeout waiting for a
local write ends the read without a network lookup. Status List reads
retain their quorum rules. GET never installs a replica.

`wait_bootstrap()` resolves to a boolean for the last background join
of this listen. It is true when the initial lookup returned responding
peers. It does not report completion of replica synchronization or
track later reconnections. Use it before publishing if the application
started a background join. After a failed join, check
`(await node.stats())["live_routing_nodes"]` for current connectivity.
Maintenance retries seeds during isolation. A GET returning `None`
does not establish that the DID is absent from the network.

The per-server limit covers active application GETs, including local
reads and Status List reads. Waiting for the first contact or waiting
to retry releases the slot. Excess callers await capacity in FIFO
order. Cancellation releases capacity. Bound outstanding requests in
the application as well, since each waiting caller retains its future.
The setting is independent of the DHT lookup parameter `alpha`.

### Time at startup

A persistent `Server` and the file custody require a trusted UTC reference
before touching their directories. By default Linux must report a
synchronized clock. A failed clock query or an unsynchronized clock raises
`RuntimeError` in Python. Retry after synchronization. The `dht_node`
binary with `DATA_DIR` exits on failure. Keep the directory intact.

Share one reference with `clock=` when the node and owner run together.
For an offline device, replace `LocalClock.synchronized()` with
`LocalClock.from_verified_utc(unix_ms)` only after checking the RTC and
its accuracy. The latter is required on systems without the Linux query.
Pass current Unix **milliseconds**. A timestamp saved at shutdown cannot
account for downtime.

```python
clock = authkademlia_py.LocalClock.synchronized()
node = authkademlia_py.Server(node_id=bytes.fromhex(os.environ["NODE_ID"]),
                             data_dir="/var/lib/dht", clock=clock)
owner = authkademlia_py.Custody("/var/lib/device/custody", clock=clock)
```

In Rust, pass a clone of `auth_kademlia_rs::LocalClock` as the last
argument of `ForgetfulStorage::persistent_with_clock`,
`FileCustody::provision_with_clock` or `FileCustody::open_with_clock`.
A memory-only server needs no UTC reference.

The clock advances by elapsed time, including suspend on Linux. An
adjustment to the system date leaves an open instance on its original
reference. If it drifts outside the device's tolerance, stop the node
and owner, verify time and reopen them with a fresh reference. Do the
same after every restart. See [ADR 0013](adr/0013-validate-time-before-opening-files.md).

## 3. Record format

A record is the signed DID Document, prefixed by its algorithm and signature:

```
| algorithm (12 bytes: "ML-DSA-65", NUL-padded) | signature (3309 bytes) | DID Document |
```

The signature is ML-DSA-65 over the document bytes, by the key the document
declares. That key must be the one the DID commits to at the document's
position: every DID commits, through its genesis, to a Merkle tree of 64
leaves, and leaf `i` holds the key and a random 32-byte activation code of
position `i`. Positions 0 to 62 sign documents; 63 is reserved. A node
refuses as invalid any record that breaks one of the following
requirements.

![The tree of a DID](design/key-tree.png)

**Fields.**

| Field | Content |
|---|---|
| `id` | The DID. It never changes. |
| `verificationMethod[0].publicKeyJwk` | The key of the position: `{"kty": "AKP", "alg": "ML-DSA-65", "pub": <base64url of the 1952-byte raw public key>}`. `MlDsaKeyManager.get_jose_format(public_key)` returns it. |
| `seq` | The position, from 0 to 62. Positions need not follow each other: after 2 the owner may publish 5. |
| `prev` | Absent at position 0. After it, the base64url SHA-256 of the whole record the owner published before. Nodes check only its form. |
| `treeProof` | Exactly three members: `code`, the activation code of the position (43 characters); `genesis`, the object whose hash is the DID; `path`, the six sibling hashes from the leaf to the root (192 bytes, 256 characters). |

The genesis holds exactly `hashAlg` (`"SHA-256"`), `height` (6),
`initialBodyHash`, `root`, `sigAlg` (`"ML-DSA-65"`) and `version` (1).
`initialBodyHash` is the SHA-256 of the body of position 0: its document
without `id` and `treeProof`, with the placeholder `did:iiot:self` wherever
the DID appears. Base64url is always without padding; a hash is 43
characters.

**Canonical form.** The document bytes must be exactly those of
`json.dumps(doc, sort_keys=True, separators=(",", ":"))`:

- keys and strings in printable ASCII only (from space to `~`);
- integers within ±(2^53 − 1), and no floating-point numbers;
- keys sorted, no whitespace.

A signed document must not contain the placeholder `did:iiot:self`, which
only bodies use.

**Reference helpers.** The following functions use only the Python standard
library. They give the root, the initial body hash and the DID of the test
vector in `src/auth_handler/tree.rs`
(`the_python_test_vector_gives_the_same_did`).

```python
import base64
import hashlib
import json

PLACEHOLDER = "did:iiot:self"
MAX_INTEGER = 2**53 - 1
ALGORITHM = b"ML-DSA-65".ljust(12, b"\0")
SIGNATURE_LEN = 3309
HEIGHT = 6
POSITIONS = 2**HEIGHT     # 0 to 62 sign documents
RESERVED = POSITIONS - 1  # 63 is never used


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def sha256(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


def _check(value) -> None:
    printable = lambda s: all(0x20 <= ord(c) <= 0x7E for c in s)
    if isinstance(value, bool) or value is None:
        return
    if isinstance(value, int):
        if abs(value) > MAX_INTEGER:
            raise ValueError("integer beyond 2^53 - 1")
    elif isinstance(value, str):
        if not printable(value):
            raise ValueError("character outside printable ASCII")
    elif isinstance(value, list):
        for item in value:
            _check(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or not printable(key):
                raise ValueError("key outside printable ASCII")
            _check(item)
    else:
        raise ValueError(f"no canonical form for {type(value).__name__}")


def canonical(doc: dict) -> bytes:
    """The bytes every node expects: sorted keys, no whitespace."""
    _check(doc)
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()


def replace_did(value, old: str, new: str):
    """Replace `old` by `new` in every string value that is `old` or a DID URL
    of it (`old#...`, `old?...`, `old/...`). Object keys are left unchanged."""
    if isinstance(value, str):
        if value == old or (value.startswith(old) and value[len(old)] in "#?/"):
            return new + value[len(old):]
        return value
    if isinstance(value, list):
        return [replace_did(item, old, new) for item in value]
    if isinstance(value, dict):
        return {key: replace_did(item, old, new) for key, item in value.items()}
    return value


def leaf(position: int, public_key: bytes, code: bytes) -> bytes:
    return sha256(b"\x00" + position.to_bytes(4, "big") + public_key + code)


def node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def tree(leaves: list[bytes]) -> list[list[bytes]]:
    """Every level of the tree, from the 64 leaves up to the root."""
    levels = [leaves]
    while len(levels[-1]) > 1:
        below = levels[-1]
        levels.append([node(below[n], below[n + 1]) for n in range(0, len(below), 2)])
    return levels


def path(levels: list[list[bytes]], position: int) -> bytes:
    """The 192-byte membership path of a position: its sibling at each level,
    the leaf's sibling first."""
    siblings = b""
    for level in levels[:HEIGHT]:
        siblings += level[position ^ 1]
        position //= 2
    return siblings


def genesis(initial_body_hash: bytes, root: bytes) -> dict:
    return {
        "hashAlg": "SHA-256",
        "height": HEIGHT,
        "initialBodyHash": b64(initial_body_hash),
        "root": b64(root),
        "sigAlg": "ML-DSA-65",
        "version": 1,
    }


def did_of(genesis: dict) -> str:
    return "did:iiot:" + b64(sha256(canonical(genesis)))


def body(public_key: bytes, seq: int, previous_record: bytes | None = None,
         services=()) -> dict:
    """The body of position `seq`: its own DID written as the placeholder,
    no `id`, no `treeProof`."""
    doc = {
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": PLACEHOLDER + "#k0",
            "type": "JsonWebKey2020",
            "controller": PLACEHOLDER,
            "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-65", "pub": b64(public_key)},
        }],
        "authentication": [PLACEHOLDER + "#k0"],
        "service": list(services),
        "seq": seq,
    }
    if previous_record is not None:
        doc["prev"] = b64(sha256(previous_record))
    return doc


def document(body: dict, genesis: dict, code: bytes, path: bytes) -> dict:
    """The document to sign: the DID in place of the placeholder, `id`, and
    `treeProof` with the genesis, the code and the path of the position."""
    did = did_of(genesis)
    doc = replace_did(body, PLACEHOLDER, did)
    doc["id"] = did
    doc["treeProof"] = {"code": b64(code), "genesis": genesis, "path": b64(path)}
    return doc


def signed_record(key_manager, private_key: bytes, doc: dict) -> bytes:
    data = canonical(doc)
    return ALGORITHM + key_manager.sign(private_key, data) + data


def parse_record(record: bytes):
    algorithm = record[:12].rstrip(b"\0").decode()
    signature = record[12:12 + SIGNATURE_LEN]
    doc = json.loads(record[12 + SIGNATURE_LEN:])
    return algorithm, signature, doc
```

Services are written with the placeholder (`did:iiot:self#device`):
`document` puts the DID in its place.

An application that publishes through a custody (section 4) needs none of
these helpers: the custody builds and signs every document. They describe
the format, and let a test or a tool check a record.

## 4. Creating a DID

The DID is the hash of the genesis, so it fixes the body of position 0 and
every key and code of the tree. Nothing about a DID can be added to the
tree later.

![Creating a DID](design/did-creation.png)

The owner's secrets live in a custody, a directory the application never
reads: `Custody` generates them, signs every position and keeps the records,
and no method returns a private key, a seed or a code no record has
released.

```python
import json

import authkademlia_py

WEEK = 7 * 24 * 3600


def template(services=()) -> str:
    """The document of every position, as the custody completes it: no
    `id`, `seq`, `prev` or `treeProof`, no `pub` in the key, and the
    placeholder wherever the document names its own DID."""
    return json.dumps({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "verificationMethod": [{
            "id": PLACEHOLDER + "#k0",
            "type": "JsonWebKey2020",
            "controller": PLACEHOLDER,
            "publicKeyJwk": {"kty": "AKP", "alg": "ML-DSA-65"},
        }],
        "authentication": [PLACEHOLDER + "#k0"],
        "service": list(services),
    })


services = [{
    "id": PLACEHOLDER + "#device",
    "type": "DeviceAgent",
    "serviceEndpoint": "https://device.example/agent",
}]
clock = authkademlia_py.LocalClock.synchronized()
custody = authkademlia_py.Custody.provision(
    "/var/lib/device/custody", template(services),
    start_secs=clock.now_ms() // 1000, interval_secs=WEEK, clock=clock)
did = custody.did
record_0 = custody.pending()
```

`provision` does every step of the diagram, and returns once its files are
on the device:

1. It draws a random seed and a random activation code for each of the 64
   positions, the reserved one included: its leaf completes the tree. It
   derives each public key from its seed and computes the leaves and the
   root.
2. It completes the template as the body of position 0: `seq` 0 and the
   key of position 0.
3. It builds the genesis from the hash of that body and the root. The DID
   is `did:iiot:` followed by the base64url SHA-256 of the canonical
   genesis; the DHT key is the hash itself.
4. It completes the document with the DID, `id` and `treeProof`, signs it
   with the key of position 0, and keeps it as the record prepared,
   `pending()`, with position 0 as the highest activated.

The calendar is fixed here: position 0 is due from provisioning until
`start_secs + interval_secs`, also before `start_secs`, and one more
position falls due every `interval_secs` from then (a week or a month is a
deployment choice). A directory that already holds a custody is refused: a DID is
provisioned once.

## 5. Publishing a record

Every position, the first included, is published with the same call, and
the custody is told once a replica holds it:

```python
result = await node.set_detailed(did, record)
if result["status"] != "rejected":
    custody.mark_published(record)
```

`result["status"]` is `complete`, `degraded` or `rejected`; `result["reason"]`
explains a rejection, and `result["report"]` counts the answers of the
replicas (`expected_replicas`, `acknowledged_replicas`, `unavailable_nodes`,
`conflict_rejections`, `stale_rejections`, `unproven_refusals`, and others).
A replica that refuses the record counts only once it shows why:
`set_detailed` asks it for its record, checks that it proves the refusal and
verifies it. A refusal it cannot back up only means that replica did not
store the record, and is counted in `unproven_refusals`.

The publisher checks its own copy first, even when it holds that copy
only on disk. If the record proves a conflict or a higher position,
`set_detailed` returns the reason before contacting any replica. In that
case all report counts are zero.

| Outcome | Meaning | Action |
|---|---|---|
| `complete` | Every replica that answered holds the record | None |
| `degraded` | Some replicas did not acknowledge it, refused it without showing why, or may have been missed by a lookup cut short | Retry later with the same bytes |
| `rejected`, `unavailable`, `no_responsible_nodes` or `capacity_exceeded` | No replica took it | Retry later with the same bytes |
| `rejected`, `invalid_record` | The record does not verify for the DID, so it never left the node; or no replica stored it and replicas called it invalid | Fix the construction of the document |
| `rejected`, `signed_again` | A replica showed the same document at this position, signed again | The position was signed twice: publish only the saved record |
| `rejected`, `other_document` | A replica showed another document at this position, signed by its key | Unless the application signed that document, the key of this position has leaked: see [section 9](#9-key-custody) |
| `rejected`, `newer_version` | A replica showed a valid record of this DID at a higher position | If the application published it and its saved state is behind, raise the highest activated position to it and go on from there. Otherwise the keys and codes of the tree have leaked, and the device needs a new DID |
| `rejected`, `replica_conflict` | No replica stored it, and those that refused showed nothing to back up the refusal | Retry later with the same bytes; if it persists, a node near the DID may be lying |

`set(did, record)` is the short form: `True` for complete, `False` for
degraded or unavailable, `None` for a rejected record.

A retry with byte-identical data is always safe: a replica that already holds
it answers that it does. Never sign a position again to retry: FIPS 204
makes randomized signing the default, so a second signature of the same
document is a different record, which replicas refuse as a conflict.

## 6. Rotating the key

A rotation publishes a higher position, signed by its own key. A replica
checks that key against the tree and replaces the lower position it holds;
it needs no record in between, and the owner sends nothing else. A change of
services or endpoints is also a rotation.

```python
async def rotate(node, custody, services):
    """Publish the position due: a new record when its slot has come,
    otherwise the record already signed for it."""
    due = custody.due()
    if due["status"] != "due":
        return due      # skipped: wait for the next slot; exhausted: a new DID
    record = custody.prepare(due["position"], template(services))
    result = await node.set_detailed(custody.did, record)
    if result["status"] != "rejected":
        custody.mark_published(record)
    return result
```

The custody keeps the order that makes a rotation safe across a crash:

1. **The position due.** From the start `T`, every interval `D`, the
   position due is `floor((now - T) / D)`, or the highest activated if it is
   higher. Position 0 is signed at provisioning and is due until `T + D`,
   also before `T`: a device provisioned today for service from tomorrow
   can publish 0 at once, and 1 falls due at `T + D`. `prepare` signs only that one, and a request for any other is
   refused (`ValueError`), however often it is made.
2. **Saved before it leaves.** A new position is written as the highest
   activated, flushed to the device, before `prepare` returns its record. A
   restart, or a clock set back, never reopens a lower position. When the
   disk fails once the new state is in place, `prepare` raises
   `RuntimeError` and keeps the position as signed; neither `prepare` nor
   `pending()` returns its record until the custody has written that state
   again, durably, on a later call.
3. **Signed once.** Within the slot, `prepare` returns the same bytes again,
   also after a restart; another template for a position already signed is
   refused. Retries therefore always resend the saved bytes.
4. **`prev`** names the record published before.
5. **Published on request.** The record stays `pending()` until
   `mark_published`: the application can have the issuer certify the new
   key before it publishes, and keeps using the published one meanwhile.
   Once a record is published, the custody erases the seeds and codes of
   the positions below it.

After an outage the device prepares the position due directly: back in the
slot of 5 after publishing 2, it prepares 5 with `prev` naming record 2, and
the codes of 3 and 4 are never released. When the calendar passes position
62, `due()` reports `exhausted`: the device needs a new DID.

**Before its slot.** When the current key has leaked, revoking its
credential leaves the device without a usable key until the next boundary.
The next position can then be activated at once, with an authorization the
application checks:

```python
def verify(did: str, position: int, authorization: bytes) -> bool:
    """True if the issuer signed `authorization` for `did` and `position`."""
    ...

record = custody.activate_early(position, template(services), authorization, verify)
```

The custody calls `verify` before it signs anything, and only for the next
position that is neither activated nor skipped: never a lower one, a
skipped one or 63, and never the same one twice. The position due is then
the greater of the calendar's and this one, so the next position falls due
at its normal boundary. The format of the authorization and who signs it
belong to the application.

## 7. Republishing

At least once every 24 hours, and whenever the device comes back online,
send the published record again with the saved bytes:

```python
await node.set_detailed(custody.did, custody.published())
```

Replicas holding the record republish it every day, a node that restarts
asks its neighbours for its records at once, and an empty replica stores a
verified record unless a node shows it a higher one, so replicas that lose
their copy get it back from the others. The owner's republication
restores the copies when no replica is left to send them. A copy that nobody
sends again expires after 14 days.

Nodes keep only the current record, and so does the owner: the records
before it are needed neither for retries nor by any replica.

## 8. Resolving a DID

```python
record = await node.get(did)              # bytes, or None
if record is not None:
    algorithm, signature, doc = parse_record(record)
    public_key = doc["verificationMethod"][0]["publicKeyJwk"]["pub"]
    position = doc["seq"]
```

With a data directory, if this node is writing the DID when `get` checks
it, the read waits up to one second. On timeout it returns `None` without
asking peers. The write continues. Retry the read if needed. A timeout
does not establish that the DID is absent.

A record returned by `get` is one the owner signed: its key is the one its
DID commits to at its position, and its signature verifies. It is not proof
that the position is the current one: a replica can be behind, and an empty
replica that saw no higher position stores the record it is offered. The
application decides whether to trust the key, for example by comparing it
with the key bound in the device's Verifiable Credential. That protects
against a superseded record only if the credential of a superseded key is
revoked, or expires, at rotation.

A node that holds a copy serves it without asking the network, so a node
that missed a rotation keeps serving the old position. When the key fails
the credential and the credential names a higher position, ask the node to
repair its copy:

```python
repaired = await node.repair(did, record, expected_seq, sha256(expected_key))
```

`expected_seq` and `expected_key`, the raw public key, come from the
credential the application has checked. The node looks in the network for
that record, for at most 5 seconds, verifies it, and stores it in place of
the old one: the next `get` serves it locally. `repair` returns the record,
or `None` when no node showed it, or when a higher position than the expected
one turned up, which means the credential is itself out of date. A `get`
never stores what it finds; only `repair` does, because the application has
checked what it asked for.

Accept a DID from outside only in canonical form: `did:iiot:` followed by 43
base64url characters that decode to 32 bytes and encode back to the same
text. Python's `base64.urlsafe_b64decode` accepts non-canonical trailing bits,
so compare the re-encoding:

```python
def is_canonical_did(did: str) -> bool:
    suffix = did.removeprefix("did:iiot:")
    if suffix == did or len(suffix) != 43:
        return False
    try:
        raw = base64.urlsafe_b64decode(suffix + "=")
    except ValueError:
        return False
    return len(raw) == 32 and b64(raw) == suffix
```

## 9. Key custody

- **The custody's directory** holds the seeds and codes of the 64 positions
  (`secrets`), the public tree and calendar (`tree`), and the records
  (`state`), readable by the process's user alone. Whoever can read
  `secrets` holds every future position: keep the directory on encrypted
  storage and back it up as a private key. A copy restored from an older
  backup has an older highest activated position, and can sign again a
  position already published.
- **One `Custody` at a time** holds a directory, in one process or
  several, until it is garbage collected or its process ends: another
  `Custody(dir)` or `Custody.provision(dir, ...)` raises `RuntimeError`
  meanwhile. Each instance decides from its own copy of the state, and two
  would each sign the next position. The lock is advisory and holds on a
  local file system: keep the directory on a local disk, and never run a
  copy of it on a second device.
- **A damaged file is refused.** Each file of the custody ends with the
  SHA-256 of its other bytes. If the storage changes a byte of `tree` or
  `state`, `Custody(dir)` raises `RuntimeError` rather than decide from a
  wrong state: a flipped bit could otherwise sign a published position
  again or move the calendar. A damaged `secrets` raises it in the calls
  that read it: `prepare`, `activate_early` and `mark_published`. With damaged secrets the custody
  still opens, so `published()` keeps serving the republication. The custody
  repairs nothing: restore the directory only from a copy at least as recent
  as the damaged one, or provision a new DID.
- **The file backend trusts the device's clock and files.** Whoever can
  write them can move the calendar; enforcing it against the host needs a
  backend inside a TEE or a secure element, behind the same Rust trait
  (`auth_kademlia_rs::custody::Custody`), with the same record format.
- **A code stays private** until the record of its position leaves the
  custody, which `prepare` or `activate_early` returns.
- **After a rotation**, `mark_published` erases the seeds and codes below the
  published position. Retries resend saved bytes and need no key.
- **A stolen current key** cannot sign a higher position, which needs that
  position's key and its unreleased code. It can sign another document at
  the current position, whose code is public: replicas holding the genuine
  one refuse it, but an empty replica may store it. Publish the next
  position at once with `activate_early`, and have the credential of the
  stolen key revoked. When to rotate early, and with what authorization, is
  the application's decision, typically signed by the issuer, which issues
  the new credential; the nodes never see it.
- **A leaked seed of a future position**: `custody.skip(position)`. It is
  never signed nor its code released, across restarts; when it falls due,
  `due()` reports `skipped` until the next one.
- **A lost custody**: no further rotation is possible, and the device needs
  a new DID.

## 10. The Status List

The issuer publishes the revocation list under the key `status-list`, signed
with the issuer key whose raw ML-DSA-65 public key nodes read from the file
passed as `issuer_path`:

```python
await node.set("status-list", signed_list)            # the first list
await node.update_status_list(signed_list)            # every later one
status_list = await node.get("status-list")
```

`update_status_list` returns `True` when a strict majority of the replicas
took the list, `False` otherwise, and `None` when no list is published yet or
the signature does not verify. A read of the Status List requires two
byte-identical answers (with `alpha` = 3). The list carries no version yet, so
nodes accept any list the issuer signed, an older one included
([DESIGN.md](../DESIGN.md), "Status List").

## 11. Migrating from UUID-based DIDs

This release changes the format of DIDs, of documents and of the messages
between nodes. Nodes of earlier releases cannot exchange messages with nodes
of this one, so a network is upgraded as a whole. Records published before
cannot be carried over: each device creates a new DID, and credentials bound
to the old one are issued again.

| Before | Now |
|---|---|
| `did:iiot:<UUID>`; the DHT key is the SHA-256 of the UUID | `did:iiot:<SHA-256 of the genesis>`; the DHT key is the decoded hash |
| Documents without `seq`, `prev` and `treeProof` | Canonical JSON, checked by every node, with `seq` (the position), `prev` after position 0, and `treeProof` |
| `update(key, value, auth_signature)`, the new record signed again with the old key | `set(did, record)` for every position: the tree authorizes the key of each position |
| `set_detailed` report without stale counts | `stale_rejections` and `unproven_refusals`; reason `newer_version`; `signed_again` or `other_document` only when a replica shows another record at the same position |
| `update("status-list", value, None)` | `update_status_list(value)` |
| `Ed25519KeyManager` | Removed: records are signed with ML-DSA-65 only |
| — | `Custody`: the owner's seeds, codes, calendar and records |
| — | `MlDsaKeyManager.keypair_from_seed(seed)` |

The application now provisions a custody for each DID, publishes the records
it prepares, and republishes at least once every 24 hours.
