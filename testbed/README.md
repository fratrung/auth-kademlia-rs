# Testbed

A network of DHT nodes in Docker containers, with network latency and packet
loss emulated by `tc netem`. It is meant for watching the protocol on a
network that behaves like a real one: lookups that cross several nodes, replies
that get lost, replicas that are unreachable during a rotation.

Modes:
- **Interactive** (`testbed.py`): start a network and drive single nodes.
- **Attack** (`attack.py`), built on the interactive network: an attacker that
  reads the traffic and sends forged records of the DIDs it sees, or spoofed
  answers to the check of an empty replica.
- **Measurement** (`measure.py`): publication time, and when other nodes can
  read the record; rotations with replicas restarted empty and nodes that lie
  in `FindHash`; copies of a record over time while nodes crash; replicas lost
  while the owner is offline, and what readers get then. With
  `--counters`, also what every node sent, read from the
  library's counters (`src/counters.rs`, on in the testbed image). The traffic
  tables below were measured from the host, before the counters existed.

The testbed binaries (`testbed_node`, `testbed_attacker`) are built only with
`--features testbed`, which the image enables; a normal build of the library
does not include them.

Every experiment run on this testbed, the case it checks, its result and its
raw data are listed in [Experiments and results](#experiments-and-results).

## Requirements

- Docker with Compose v2 (`docker compose`).
- A Linux kernel with `sch_netem`. Containers get `NET_ADMIN` only to run `tc`
  on their own interface.
- Python 3, standard library only.
- Beyond about 30 nodes, a larger neighbour table and a longer receive backlog
  on the host (see below).

### More than about 30 nodes on one machine

Raise the host's neighbour table limits and its per-CPU receive backlog
before `up`:

```
sudo sysctl -w net.ipv4.neigh.default.gc_thresh1=4096 net.ipv4.neigh.default.gc_thresh2=16384 net.ipv4.neigh.default.gc_thresh3=32768
sudo sysctl -w net.core.netdev_max_backlog=16384
```

The values last until the next reboot. Why: to send a datagram to another
container, a node's kernel needs that container's MAC address, which it learns
with ARP and keeps in the neighbour table. Fixed IP addresses do not avoid
this. The containers share the host's kernel, and the table's limit counts the
entries of every container together: by default at most 1024
(`gc_thresh3`). A node talks to the nodes it meets in its lookups, so N nodes
need up to N × (N − 1) entries: 870 for 30 nodes, about 16,000 for 127. Beyond
the limit the kernel refuses to send to addresses it cannot record. In a real
deployment each node has its own kernel and needs at most N − 1 entries.

How it showed up: with 127 nodes, k=20 and the default limit, 14 nodes still
had no contact 120 s after start, and one reached the seeds only after about 3
minutes. Their sends failed inside the kernel (`SndbufErrors` in
`/proc/net/snmp` in the container), and the host's kernel log said
`neighbour: arp_cache: neighbor table overflow!`. With the limits above, all
127 nodes had contacts 1 s after start and no send failed.

**The receive backlog.** A datagram from one container to another crosses two
`veth` pairs and the bridge, all in the host's kernel. Each `veth` hands it to
a per-CPU queue of at most `netdev_max_backlog` packets (1000 by default), and
a packet arriving at a full queue is dropped. A broadcast, such as an ARP
request, is copied to every port of the bridge, 127 packets at once. The drop
is silent for the testbed: `tc` shows none, the containers' `RcvbufErrors`
stay at 0; it shows in the second column of `/proc/net/softnet_stat` and as
`tx_dropped` on the host side of the `veth`s (`ip -s link`). On 2026-11-04,
127 nodes, WAN Europe without emulated loss: in 10 publications 34 of about
27,000 datagrams sent never arrived, and the nodes sent requests again (59
times); in 40 publications 99 of 792 STORE checks lasted 1 to 2 s. With
16384, 10 publications lost none (27,987 sent, 27,987 received), no check
lasted more than 200 ms, and no request to a peer never measured was sent
again. A
real deployment does not have this queue shared by every node. Runs before
that date may contain such drops.

Reading every node's counters around each publication (`measure.py
publish --counters`) needs more. On 2026-12-13, with 127 nodes and 27 of
them killed, the host dropped 4,746 datagrams at 16384 within 20
publications. At 65536 it dropped none in the 350 steps that followed
(`experiments/2026-12-13-publication-retry/`):

```
sudo sysctl -w net.core.netdev_max_backlog=65536
```

## Quick start

```bash
testbed/testbed.py up --nodes 10 --k 3 --alpha 3 --profile wan-eu
testbed/testbed.py status                 # contacts and records per node
testbed/testbed.py ctl node-3 publish     # node-3 creates and publishes its DID
testbed/testbed.py get node-3 --from node-5
testbed/testbed.py ctl node-3 update      # key rotation
testbed/testbed.py logs -f                # every node, follow
testbed/testbed.py down
```

`up` builds the image first (under a minute with a warm cache); pass
`--no-build` to reuse it.

## The network

`up` writes `testbed/.generated/compose.yaml` and starts it:

| Option | Default | Meaning |
|---|---|---|
| `--nodes` | 10 | Number of nodes, `node-1` .. `node-N` |
| `--k`, `--alpha` | 20, 3 | Kademlia parameters, the same on every node |
| `--seeds` | 3 | `node-1` .. `node-S` are the bootstrap nodes |
| `--background-bootstrap` | off | Open control during discovery. Check `bootstrap_pending` in node stats before workloads requiring a completed join. |
| `--max-concurrent-gets` | 4 | Positive limit on concurrent application GETs per server. |
| `--profile` | `lan` | Network profile, see below |
| `--delay` | from the profile | One-way delay in ms, overrides the profile |
| `--jitter` | 0 | Jitter in ms, normal distribution |
| `--loss` | 0 | Loss in %, per direction |
| `--cpus` | none | CPU limit per container, e.g. `0.5` |
| `--log` | `warn,testbed_node=info` | `RUST_LOG` of every node |
| `--subnet` | `10.213` | First two octets of the /16 the nodes live in |
| `--data-dir` | off | Every node keeps its records in `/app/data` (`DATA_DIR`), across its restarts |
| `--no-sync` | off | No node asks its neighbours for its records when it starts (`SYNC=0`), as before ADR 0007: a replica restarted empty stays empty until a STORE reaches it, so that the check of an empty replica can be measured on it |

**Bootstrap.** Every node receives the addresses of all the seeds and
bootstraps from them, seeds included (without themselves). A node that starts
before its seeds keeps retrying them, as the library does on its own (P1).
`up` returns when every node has at least one live contact, and stops at once
if a container exits.

**Signature cache.** Every node runs with the signature cache off, its
default (`SIG_CACHE` is not set): measured times include the full ML-DSA-65
verification of every record a node reads or stores. Keep it off in
campaigns; the cache is an optimization, measured in an experiment of its
own.

**Identity.** A node's id is derived from its name, and storage lives in
memory. A node stopped or killed and started again comes back with the same id
and no records, as after a crash. With `--data-dir` it comes back with the
records it held, as a replica with a data directory after a power cut: the
directory is inside the container, so `down` deletes it.

## Network profiles

`tc netem` runs on each container's egress, so a request and its reply cross
two delays: each container gets half the round-trip time. Loss also applies
once per direction.

| Profile | RTT | Source |
|---|---|---|
| `lan` | no delay added | Switch hops take microseconds. The Docker bridge alone measured 0.16 ms on the development machine; `rtt` shows it. |
| `wan-eu` | 13.6 ms | Verizon, Europe, September 2026 average |
| `wan-eu-target` | 30 ms | Verizon, Europe, target |
| `wan-atlantic` | 70.4 ms | Verizon, Trans-Atlantic, September 2026 average |
| `wan-atlantic-target` | 90 ms | Verizon, Trans-Atlantic, target |

Verizon measures with ICMP pings every 5 minutes between backbone routers and
publishes the monthly average
([IP latency statistics](https://www.verizon.com/business/terms/latency/)). The
RTT between two real devices is higher, because the access networks add to it:
the `-target` profiles are the pessimistic variants.

For loss, realistic values are small. Verizon's target is at least 99.5% of
packets delivered, that is up to 0.5% loss. ITU-T Y.1541 sets an IP packet loss
ratio of 10⁻³ (0.1%) for its classes 0 to 4; this figure comes from
reproductions of the table, not from the ITU text in force. Values such as 1%
or 5% are stress tests. Verizon publishes only averages, so jitter is off by
default; Y.1541 bounds delay variation at 50 ms for classes 0 and 1.

## Commands

| Command | What it does |
|---|---|
| `status` | Live contacts, contacts and records of every node |
| `ctl NODE info` | Name, address, node id, DID, current position and signing key |
| `ctl NODE new` | Create a new DID (its tree and position 0) without publishing it |
| `ctl NODE publish` | Create the node's DID on first use and publish position 0; again, it sends the same record |
| `ctl NODE update` | Rotate the ML-DSA-65 key: publish the next position, signed by its own key, with `set` |
| `ctl NODE republish` | Send the current record again with the saved bytes, as the owner does at least every 24 hours |
| `ctl NODE discard` | Drop a rotation that was not confirmed; the next `update` signs the same position again, which replicas that took the first refuse as a conflict |
| `ctl NODE push DID` | Send the record this node holds for a DID to the `k` nodes closest to its key, as the hourly republication does, and count the answers; `repaired` says whether a replica that refused it as stale showed a higher record this node took |
| `ctl NODE lie on` / `lie v0` / `lie list` / `lie off` | Answer every `FindHash` with a made-up position far ahead, or with position 0 under a made-up hash, neither of which it can show; or answer `ListKeys` with the keys it holds far ahead under made-up hashes, then made-up keys page after page; or stop (testbed builds only) |
| `ctl NODE get DID` | Read a DID; `get TARGET --from NODE` also takes a node name |
| `ctl NODE storage` | Records this node holds, with their signing key |
| `ctl NODE sync DID` | Local signing key for the DID, its installation source, live record count and startup passes. No network lookup |
| `ctl NODE counters` | What this node sent since it started (`src/counters.rs`) |
| `ctl NODE lookups` | The lookups this node ended since the last `lookups`, and the most requests it had waiting at one time; then starts both again |
| `ctl NODE routing` | This node's closest contacts |
| `netem NODE` | Change one node's emulation live: `--profile`, `--delay`, `--jitter`, `--loss` |
| `rtt A B` | Ping from A to B |
| `pause` / `unpause NODES` | Freeze nodes, as if hung: they stop answering |
| `stop` / `start NODES` | Stop nodes (they send `Leave`) and start them again, empty (with `--data-dir`, with their records) |
| `kill NODES` | Crash nodes: no `Leave`. `start` brings them back with the same id and no records (with `--data-dir`, with their records) |
| `logs [NODE] [-f]` | Logs of one node or of all |

Signing keys are shown as the first 6 bytes of their SHA-256, so positions can
be told apart. An update that is not confirmed stays pending: `update` again
retries the same record, as a retry must.

**Logs.** Each node logs one line per command it runs (outcome, replicas,
time), its contacts every 30 s, and the library's warnings, such as peers that
did not answer and records refused. Pass `--log info` or `--log debug` to `up`
for the library's own logs.

## Example: a replica that misses a rotation

```bash
testbed/testbed.py up --nodes 10 --k 3 --profile wan-eu --no-build
testbed/testbed.py ctl node-3 publish
for n in $(seq 1 10); do testbed/testbed.py ctl node-$n storage; done   # find the 3 replicas
testbed/testbed.py pause node-10          # one of them
testbed/testbed.py ctl node-3 update      # confirmed after one RPC timeout
testbed/testbed.py unpause node-10
testbed/testbed.py ctl node-10 storage    # still the old position
testbed/testbed.py ctl node-3 republish   # the owner sends the current record again
testbed/testbed.py ctl node-10 storage    # the current position
```

Node-10, which holds an older position, takes the owner's next `update` or
`republish` directly, however many positions it missed: it checks the new
record against its DID alone. The holders' hourly republication moves it on
too. Before ADR 0005 nothing repaired it, and on 2026-11-03 this run also showed the owner locked out: while node-10 was
frozen, node-3 entered the k closest and took a copy; once node-10 came back,
node-3 left them, its copy stayed behind, and its next rotation was refused.

## Attack mode

`testbed/attack.py` adds an attacker to a running network. It runs in the host
network namespace, where it sees every container's traffic, as on a shared
medium or a mirror port. It can read and send, but not change or drop packets:
changing the owner's record would break its self-signature anyway.

It takes the DID from the requests it sees and forges a record of it: the
position after the one it saw, or a position 1 after a position 0, with the
public proof of the record it saw and a key of its own. A forged record
passes the signature check, but its key is not the tree's at its position,
so every replica refuses it by its form, before any lookup. Under ADR 0005,
where the tables below were measured, a later version could be forged and
only the check of an empty replica stopped it. The attacker sits next to every node: netem delays
only the containers' egress. `--delay` moves it farther away. Modes (`start
--mode`):

| Mode | What it does |
|---|---|
| `race` (default) | For each rotation (a STORE of a position above 0), one forged STORE to the same replica, racing the owner's |
| `burst` | For each rotation, `--burst` (64) forged STOREs at once from `--ports` (16) ports. Many lookups at once can make the replica drop answers: it tests what the replica does then |
| `successor` | For each STORE of a position 0, a forged position 1 after it to the same replica, at once |
| `spoof` | For each `FindHash` it sees, `--burst` (64) answers claiming a position far ahead, sent to the asking replica from the address and port of the node asked (a raw socket writes the IP header), under random message ids. `--spoof-ids observed` uses the ids read on the wire instead: the control, which shows the answers reach the replica and that the id is what stops them |
| `persist` | Learns DIDs from the STOREs it sees and, every `--period` ms (100), sends a forged STORE for each DID seen in the last `--did-ttl` s (20) to every node. It covers every moment a node lacks the record |

```bash
testbed/testbed.py up --nodes 10 --k 3 --profile wan-eu --no-build
testbed/attack.py start [--mode race|burst|successor|spoof|persist] [--delay MS]
testbed/attack.py race --rounds 20 [--owner node-1]      # with race or burst
testbed/attack.py restart --rounds 20 [--owner node-1]   # with persist, or none
testbed/attack.py restart --rounds 20 --no-crash         # with successor
testbed/attack.py logs
testbed/attack.py stop                    # `testbed.py down` removes it too
```

`restart` repeats a round without a rotation: the owner publishes a new DID, one
of its replicas crashes and restarts empty, and after `--wait` seconds (3) it
reports what the replica holds, how many nodes hold a forged record, and how
many plain reads return it. With `--no-crash` nothing restarts: only
publication under attack, for example to compare traffic. `start --image TAG`
runs the attacker from another image than the network's, so that the same
attacker can be used against different builds.

`race` repeats a round: the owner publishes a new DID, one of its replicas
crashes and restarts empty, the owner rotates its keys. It reports what the
restarted replica holds afterwards (the owner's record, the attacker's, the old
one, nothing), the owner's outcome, the other replicas, how many plain reads
from other nodes return the forged record, and the answers the attacker got.
The state "before" is read about 0.1 s before the update, so a replica can be
refilled in between. `testbed.py up --image TAG` runs another build, for
example one without a fix, built with `testbed.py build --tag TAG --context DIR`.

Every build labels its image with the commit of the directory it was built
from (`org.opencontainers.image.revision`, the OCI annotation), ending in
`-dirty` when any file differs from that commit, untracked ones included,
or `unknown` outside a git repository. `up` writes that revision and the
image's immutable id to `.generated/config.json` (`image_revision`,
`image_id`), so every measurement's file, which holds the configuration,
names the source and the image that produced it: a tag can be built again
from another commit. Every measurement's file also holds its arguments.

Results on 2026-11-03, 10 nodes, k=3, alpha=3, attacker without extra delay:

| Network | Code | Attacker wins | Owner's outcome | Plain reads returning the forged record |
|---|---|---|---|---|
| LAN | before P3 point b | 0/20, 0/10 (every forged STORE got `Conflict`) | confirmed | 0 |
| LAN | with point b | 1/20 | confirmed 20/20 | 0/60 |
| WAN Europe | before point b | 20/20 | confirmed 20/20 | 14/60 |
| WAN Europe | with point b | 17/20 | confirmed 20/20 | 15/60 |
| WAN Trans-Atlantic | with point b | 16/20 | confirmed 20/20 | 15/60 |

- In LAN, in these first runs, the neighbours refilled a restarted replica
  within about 0.1 s, so the update rarely found it empty. Later runs, in LAN
  and WAN, found it still empty: see below.
- In WAN the refill is slower. When the replica is still empty, the attacker
  wins every time: it sends 0.3-0.7 ms after seeing the UPDATE, while the owner
  needs one more round trip to send its own STORE (P3 point b).
- The owner always sees "confirmed": the majority of the other replicas is
  enough, so it does not learn that one replica holds a forged record.
- The forged record stays: the owner's next update cannot verify against it.
  Readers that check the key against the VC skip it; plain reads get it about
  one time in four.

### With the STORE check

An empty replica now asks the nodes closest to the DID for the hash of their
record before storing, and refuses when one holds another record, when one
does not answer, or when it knows nobody to ask (`DESIGN.md`, section 7).
Same network, 2026-11-03.

`race` attacker:

| Network | Attacker wins | Plain reads returning the forged record | Restarted replica empty after the update |
|---|---|---|---|
| LAN | 0/20 | 0/60 | 12/20 |
| WAN Europe | 0/20 | 0/60 | 6/20 |
| WAN Trans-Atlantic | 0/20 | 0/60 | 6/20 |

`burst` attacker, WAN Europe:

| Check | Forged records stored | Restarted replica empty after the update |
|---|---|---|
| accepts on silence, whole records as answers | 1, in 53 bursts | 4/20 |
| refuses on silence, whole records | 0, in 48 | 12/20 |
| refuses on silence, hashes | 0, in 53 | 7/20 |

`persist` attacker with `restart`, WAN Europe:

| Check | Restarted replica with the forged record | Nodes holding a forged record | Plain reads returning it |
|---|---|---|---|
| none | 19/20 | 141/180 | 58/60 |
| accepts on silence and with nobody to ask | 6/20 | 7/180 | 3/60 |
| refuses on silence, accepts with nobody to ask | 6/20 | 6/180 | 10/60 |
| refuses on silence and with nobody to ask, hashes | 0/20 | 6/180, all in one round | 3/60 |

Traffic, `persist` with `restart --no-crash`, 10 rounds in 43 s: the nodes sent
92,492 KiB when the check received whole records, 4,675 KiB with hashes.

- No forged record reached a replica through a race or a burst. The bursts'
  unanswered STOREs were refused or dropped without being stored.
- The restarted replica often stays empty after the update. While another
  replica still holds the old version, the owner's STORE of the new one is
  refused (a known gap of the check). With whole records as answers, a burst
  also made the replica lose answers and refuse; with hashes it does so less.
- Without the check, a persistent attacker poisons most of the network: every
  node that lacks the record takes the forged one, and plain reads find it.
  With nobody to ask counted as "nobody holds it", a node that had just
  restarted accepted the forged record before it knew any contact.
- With the final check, the forged records of the last row all came from one
  round: the attacker learned the DID from the owner's first STOREs and sent
  forged ones to the other nodes before any replica had stored the owner's
  record, so their checks found nothing. A first publication stays open to an
  attacker that sees it, in a window of a few tens of milliseconds.
- In the runs without an attacker, a replica that crashed and was back within
  about a second was still empty 3 s later in 9 rounds out of 10 without the
  check, and 10 out of 10 with it: its neighbours see it neither as new nor as
  returning. The hourly republication refills it.

## Measurement mode

`update`, `churn`, `outage` and `sync` label what a node holds by the
versions of the round's DID: `current` is the newest key the owner signed,
also when its rotation was not taken (the owner keeps it pending), `older`
an earlier one, `other` a key the owner never signed, `none` nothing. Each
round records the outcome of its rotations, and the summary counts the
rounds with one not taken: there, replicas holding the version before count
as older. A version is told by its signing key: two records the owner
signed at one position with one key would count as one, and the testbed's
owner never signs a position twice.

`measure.py publish` measures how long a publication takes and when other
nodes can read the record. Each round the owner creates a new DID without
publishing it (`ctl <node> new`), three other nodes start reading it in a loop
(`ctl <node> watch <did> <ms>`), the owner publishes it, and then every other
node reads it once.

```
testbed/testbed.py up --nodes 30 --k 5 --profile wan-eu --loss 0.5
testbed/measure.py publish --rounds 40
```

It prints the publication time, the time until the first watcher reads the
record (counted from the start of the publication on the shared host clock),
and the success rate and latency of the subsequent reads. The JSON in
`.generated/publish-*.json` includes each GET's outcome, duration, and whether
its node already held a local copy. An empty GET and a failed control command
have distinct outcomes.

```
testbed/measure.py publish --rounds 100 --watchers 0 --verify-copies
testbed/measure.py gateway testbed/.generated/publish-lan-TIMESTAMP.json --node node-2 --parallel 16
```

`publish` leaves out the nodes whose containers are not running, killed or
stopped, and names them; the owner must be running.
`--verify-copies` samples the local storage of every running node, the
owner too, as soon as the driver receives the publish reply. It matches the
DID, position and signing key fingerprint and records the start and end of
each sample relative to that reply. The samples form a time window across
nodes. Keep the sample timings when comparing how quickly replicas hold the
published version. The replicas due, the `k` running nodes closest to the
DID (each id derived from the node's name, as `testbed/node.rs` does), that
had no copy are sampled again `--look-again-after` seconds (5) after the
reply. A copy then, where the first sample found none, was written late,
not lost; where the first sample failed, what the replica held then is
unknown, and the summary counts it apart. Each round keeps the
replicas due, both samples, and the publication's counts: `stored`,
`already_present` (replicas that already held the record) and their sum,
`acknowledged`. Which replicas the owner chose, and which answered, is not
in the publication's report.

```
testbed/measure.py publish --rounds 100 --watchers 0 --verify-copies --persistent-control
```

Docker spends about a second of the host's CPU on each command it starts in
a container. On 127 nodes the 252 commands after each publication took
24 s, against 0.2 s for the publication, and kept the 16 cores busy, which
also slowed the reads they measured.
`--persistent-control` opens one `docker exec -i` stream per running node
before the first round and reuses it until publication, local copy sampling
and reading are finished. Both images in a comparison need
`testbed_node ctl --stream`. Copy sampling requests only the published DID
from each node's local storage. The reads begin after those samples, and the
driver records both windows relative to the publish reply. A stream
that stops answering reports errors for later commands on that node. With
watchers enabled, each watch uses a separate command so it can run alongside
storage sampling. The campaign in
`experiments/2026-12-04-lookup-bounds/` uses `--watchers 0`.

`gateway` reads each distinct DID from the selected publication report once
through the same node. Run it on the network where the records were published.
It records each GET and reports remote latency by outcome, including p99 and
the sample count. It starts groups of up to `--parallel` GET commands inside
the gateway container. With `--counters`, the report includes the gateway's traffic delta
for the batch. The delta counts datagrams, including resends and background
traffic in the window. It measures aggregate traffic for the batch. The
number of requests pending at one time is measured by `lookups`.

```
testbed/measure.py lookups --discard
testbed/measure.py publish --rounds 100 --watchers 0 --verify-copies
testbed/measure.py lookups
```

`lookups` takes from every running node (`ctl <node> lookups`) the lookups
it ended since the last take and the most requests it had waiting for an
answer at one time, lookups or not, then starts both again: `--discard`
only starts them, before a step. It prints, by kind of lookup (`nodes`, a
read of a DID as `value`, the check of an empty replica and the repair as
`value_with_deadline`), how they ended, how many were cut short, the
requests each sent (the resends of a request count as that request) and
its duration, with median, 95th and 99th percentiles and maximum; and the
most requests waiting per node, with the busiest node. A node keeps at
most 16,384 lookups between two takes and counts the others (`dropped`).
The quorum read of the Status List is not recorded.

```
testbed/measure.py publish --rounds 20 --watchers 0 --counters
```

`--counters` reads every node's counters (`ctl <node> counters`) right before
the publication, 0.3 s after it (`--settle`), and after the reads that follow.
When watchers are enabled it samples again after they finish, before issuing
the final GETs. Copy sampling can extend the publication's counter window.
It prints, as medians per publication, the datagrams and bytes all nodes sent
by message type; over all rounds, the resends to peers whose round trip was
measured or not, and the STORE checks by outcome, lookup rounds and duration;
and the mean traffic per observed remote GET attempt. The mean includes empty
GETs and uses rounds where read locality was recorded for every node. Reading
the counters runs `docker exec` in every container, which
loads the host: time publications without `--counters`. Bytes are UDP payloads,
KADF header included, without IP, UDP and Ethernet headers. Watchers' reads are
counted too, so `--watchers 0` counts the publication alone. A node whose
counters could not be read is left out of a round's totals and named in
`unread`; a node whose counts went back restarted during the round and is
counted from zero, named in `restarted`. The summary counts the rounds with
either, whose totals are lower bounds, in every mode that reads counters.

```
testbed/measure.py update --rounds 20 --restart 1 [--liars N] [--counters]
```

`measure.py update` measures rotations: each round the owner publishes a new
DID, rotates `--rotations` times (1), and `--restart M` replicas holding the
current position crash and come back empty just before the last rotation. It
prints the rotation time, what the replicas, the restarted ones and every
other node hold or read (current, older, other, none), and with `--counters`
the traffic of the last rotation, the checks by outcome and the checks that
fetched claimed records, with their duration. `--liars N` makes the `N`
replicas closest to the key lie in `FindHash` (`ctl <node> lie on`) for the
round; with `--lie v0` they claim position 0 under a made-up hash instead
(`lie v0`). Neither claim can be shown, so neither refuses anything. The mode
reads the DHT key of self-certifying and of UUID DIDs, so it also measures
older images. Fewer replicas than `M` may hold the current position: each
round records the replicas asked for (`victims_requested`) and those
restarted (`victims`), and the summary counts the rounds with fewer.

```
testbed/measure.py churn --duration 600 --liars 1
```

`measure.py churn` counts the copies of one record over time while nodes
crash: the owner publishes a new DID and rotates once; every `--churn-every`
seconds (10) one of the `k` replicas (or any node, `--churn-among all`) other
than the owner and the liars crashes and comes back empty; every
`--republish-every` seconds (60) the owner sends its current record again;
every `--sample-every` seconds (5) it prints what the replicas hold, and at the
end how often fewer than the quorum of ADR 0005 (13 of 19 at `k` = 20) held
the current position, for comparison with older images.

```
testbed/measure.py outage --lost 4 8 12 --rounds 5 [--owner-returns]
```

`measure.py outage` measures how the replicas recover when several lose their
copy at once while the owner is offline. Each round the owner publishes a new
DID and rotates `--rotations` times (1), then is frozen (`docker pause`): it
keeps its record and does not answer. `M` replicas holding the current
position, for each `M` of `--lost`, crash and come back empty at once; each
replica that still holds the record then sends it to the `k` closest nodes
(`ctl <node> push`), as the hourly republication does. It prints what the
replicas hold before the loss, after it and after the holders' republication,
and the answers to their STOREs. With `--owner-returns` the owner then comes
back, sends its current record again (`republish`),
and the replicas are counted once more. Each round records the replicas
asked for (`victims_requested`) and those lost (`victims`), fewer when
fewer held the current position (with `k` = 20 the owner may be one of the
20 closest, leaving 19 replicas), and the summary counts the rounds with
fewer under each `M`.

A frozen owner's socket still receives: what the other nodes and an
attacker send it while it is paused waits in its receive buffer, and once
the buffer is full the kernel drops the rest, counted in the owner's
`RcvbufErrors`. These are the testbed's, not the node's: in L3 of
2026-12-13 (`--reads`, a persistent attacker sending to every node it has
seen) node-1 dropped 37 960 datagrams while every read was as on
2026-11-26 (`EXPERIMENTS.md`, section 20).

```
testbed/testbed.py up --nodes 130 --k 20 --alpha 3 --profile wan-eu
testbed/attack.py start --mode persist --period 500 --did-ttl 120
testbed/measure.py outage --lost 8 12 16 20 --rounds 5 --reads --joiners 3 [--owner-returns]
```

`--reads` adds what readers get at that moment: every node but the owner
reads the DID once while the owner is offline, after the holders'
republication, and once more after the owner's return. `--joiners N` keeps the
last `N` nodes of the network out of it (stopped, so they send `Leave`) and
has them join at that same moment, with an empty routing table: each reads
the DID once its bootstrap from the seeds is done, then leaves again. A read
is counted as the current version, an older one, another record (signed by a
key of no version of the DID: a forgery) or nothing. With the persistent
attacker running, forged records are sent to every node throughout.

### Startup synchronization (S1)

From the repository root, with the host settings for the 127-node testbed,
run the two-round pilot first. Use a new directory for the full S1 series.

```bash
python3 testbed/run_s1.py /tmp/s1-pilot
python3 testbed/run_s1.py /tmp/s1-full --full
```

Each invocation builds the current commit with the local `Cargo.lock`.
Uncommitted changes to the build inputs, drivers or runner stop it before
the clean checkout. It checks the revision label and asks the isolated
binary for its control schema, then passes the immutable image id and
only the `sync` section to the campaign runner. The pilot runs two rounds
per condition, the full series 20. Both use the existing seven conditions.
Check the pilot logs before starting the longer run.

For a single series on an already running testbed use
`testbed/measure.py sync --rounds 20 --counters`. Before publication the
driver checks every container's image, control schema and startup state.
It waits at most 100 s for earlier pulls to end. Docker control requests
have deadlines, including a limit of 10 s or the remaining observation
time, whichever is shorter, for each sample.

`measure.py sync` measures the synchronization of a node that starts. Each
round the owner publishes a new DID and rotates `--rotations` times (1);
then a replica holding the current position crashes and comes back empty,
with no rotation after it. It asks its neighbours once it has looked
itself up. With `--liars L` the `L` nodes
closest to it, never the owner, lie in `ListKeys` (`ctl <node> lie list`)
for the round. Rebuild the testbed image for the `sync DID` command.
The driver polls it at 100 ms intervals from when the replica answers,
records the first observation of the current position (`refilled_ms`) and
keeps the same conditions through the last pass and the counter snapshot.
A partial first pass can take 30 s, wait 30–35 s, then run another 30 s.
The default `--wait` is 100 s. A successful first pass ends the wait early.
Even an early refill can be followed by a retry for other records.

The JSON records the responsible nodes seen holding the current position
before the restart (`current_holders_before`), each pass's selected neighbours
and result (`sync.passes`), the final sample time (`observed_ms`) and the
record held then (`holds`). A selected neighbour need not have answered.
`sync.finished` means the task ended, even if the second pass was partial
or no healthy neighbour remained for the retry.

The node tracks up to 4096 installations by SHA-256 per listen. For the
exact bytes held, `origin.peer` gives the neighbour and `origin.pass`
gives 1 or 2 for a pull. A STORE has a null pass. A renewal leaves the
origin unchanged. A STORE alone does not identify why the sender sent
it. A STORE or an unknown origin for the target invalidates the S1 round.
An empty replica after a finished pull is a valid negative result.
With `--counters`, the replica's `ListKeys` count and the network totals
use the same snapshot. They cover the entire pull, so traffic can include
a retry that earlier measurements missed.
The summary counts refills first seen beyond the old 35 s window. For
each missing version it checks whether another responsible node outside
the liars was seen holding it before the restart and, if so, whether
either pass selected such a node. These counts describe the neighbours
selected. They cannot establish which records a neighbour returned.

An unfinished pull, a missing or zero `ListKeys` count or an inconsistent
trace stops the series after saving the sample. The driver attempts to
restore every test switch even on error and requires confirmation before
continuing. A skipped round (no eligible current holder) also makes the
series exit unsuccessfully. The driver refuses a testbed started with
`--data-dir`, whose replica holds its records again as soon as it starts
(a record read back from disk was counted as refilled in about a
millisecond), or with `--no-sync`, whose replica never asks.

**Recovery.** The driver prints the checkpoint path at the start. Each
round replaces the JSON atomically after flushing it, then flushes its
directory. The runner keeps these files in `OUT/checkpoints/`. A manual
run uses `testbed/.generated/`. After an interruption repeat the individual
`measure.py sync` command from the log with the same arguments and
`--resume PATH` pointing to that checkpoint. The driver checks the
configuration, image, container ids, arguments and all saved rounds,
marks the resumption in `resumed_after` and starts at the next round.
This resumes one series on the same live testbed. A completed series, an
invalid round or a recreated network requires a fresh series. Keep the
original data for diagnosis.

Measured on 2026-11-26 before `9faef5c`, 10 nodes, `k` = 3, LAN, an image
of the working tree: a replica restarted empty among honest neighbours
stayed without its record in 1 of 3 restarts (`attack.py restart`), since
with `k` = 3 it asked only its 3 closest nodes; with 2 liars in `ListKeys`
2 of 5 restarts stayed empty, the liars being the only other replicas, and
each restart sent about 2,430 `FindValue`, about 1,200 per liar, one for
each key it made up. `9faef5c` asks at least 10 nodes, and fetches nothing
more from a neighbour that has twice answered that it does not hold a key
it listed. The campaign of `experiments/2026-11-26-adr0007/` ran after it
(`EXPERIMENTS.md`, S1).


The results below come before two changes to the check: the DID binding is
checked before asking the network (`e383d17`), and a replica asks all the
nodes it knows at once instead of three at a time (`fc79016`). They have not
been measured again yet.

Results on 2026-11-03, 30 nodes, k=5, alpha=3:

| Network | No check | Hash check | Hash check with resends |
|---|---|---|---|
| LAN, publication median | 1.2 ms | 1.6 ms | 1.8 ms |
| WAN Europe, publication median (p95) | 43 ms (43) | 75 ms (86) | 72 ms (86) |
| WAN Trans-Atlantic, publication median (p95) | 215 ms (216) | 359 ms (430) | 359 ms (430) |
| WAN Europe, 0.5% loss: publications missing a replica | 7/40 | 26/80 | 0/80 |
| WAN Europe, 0.5% loss: publications over 1 s | 8/40 | 26/80 | 0/80 |
| WAN Europe, 0.5% loss: publication p95 | 2557 ms | 2544-2559 ms | 143-148 ms |

- Without loss every read right after a publication found the record (580/580
  per run) in every version.
- The check adds about two round trips: the replica's own lookup of the hash
  takes two rounds, sometimes three.
- Before the resends, a single lost datagram cost the whole 2.5 s RPC timeout,
  and in the check it also made the replica refuse. With them it costs a few
  round trips. Reads that start before the record exists benefit too: the
  watchers' 2 s stalls under loss are gone.
- With k=3 on 10 nodes the same comparison gave 5/60 publications missing a
  replica without the check and 14/60 with the hash check alone.

Results on 2026-11-04, 127 nodes, k=20, alpha=3. All three builds have the
futurelock fix; the last two are the current code with one part switched off.

| Network | No check | Check without resends | Check with resends (current) |
|---|---|---|---|
| LAN, publication median | 3.7 ms | 8.3 ms | 8.9 ms |
| WAN Europe, publication median | 46 ms | 103 ms | 102 ms |
| WAN Trans-Atlantic, publication median | 218 ms | 471 ms | 504 ms |
| WAN Europe, no loss: publications missing a replica | 0/20 | 2/20 | 0/20 |
| WAN Europe, 0.5% loss: publications missing a replica | 0/40 | 40/40 | 0/40 |
| WAN Europe, 0.5% loss: replicas stored | 798/800 | 581/799 | 800/800 |
| WAN Europe, 0.5% loss: publication median (p95) | 88 ms (148) | 2.5 s (5.0) | 179 ms (1.17 s) |

- Every read right after a publication found the record in every run
  (2520/2520, 5040/5040 with loss). Reads do not use the check.
- At k=20 an empty replica must hear from about twenty nodes, so without
  resends one lost datagram among hundreds is enough to refuse. With loss, the
  p95 of 1.17 s is not explained yet; peers never measured get a 500 ms wait
  before the first resend.
- Before the futurelock fix, one of the 127 nodes stopped answering two
  seconds after the first publication, also with the build before the check.

Traffic per operation, counted on the host side of each container's veth
(what the container sent, with IP, UDP and Ethernet headers), 20 first
publications and about 80 remote reads per run, medians:

| | Current, LAN | Current, WAN Europe | No check, LAN | No check, WAN Europe |
|---|---|---|---|---|
| First publication, sent by the owner | 126 KiB, 120 datagrams | 126 KiB, 123 | 126 KiB, 120 | 126 KiB, 120 |
| First publication, sent by all other nodes | 406 KiB, 916 | 404 KiB, 885 | 21 KiB, 60 | 21 KiB, 61 |
| First publication, total | 533 KiB, ~1040 | 535 KiB, ~1000 | 147 KiB, 180 | 147 KiB, 182 |
| Remote read | 18.8 KiB, 18 | 18.8 KiB, 20 | 18.8 KiB, 18 | 19.1 KiB, 24 |

- The owner sends the same in both: its lookup and twenty 6 KB STOREs. The
  check adds about 19 KiB and 42 datagrams per empty replica: at a first
  publication nobody holds the record, so the nodes asked answer with their
  closest contacts (about 850 bytes), not with a 32-byte hash.
- A remote read is one round of three requests (alpha), each holder answering
  with the whole record. A read with a local copy sends nothing. With the
  network idle, nodes sent nothing.

## Experiments and results

Every experiment run on this testbed, the case it checks and what it found.
`EXPERIMENTS.md` gives the setup, the full results and how to read them for
the current code; the raw data of every run, with the script that ran it, is
in `experiments/<date>-<topic>/`, whose README explains the files.

**ADR 0006** (a tree of rotation keys committed in the DID), 127 nodes,
`k` = 20, `alpha` = 3 unless stated, run on 2026-11-23. `EXPERIMENTS.md`
compares each result with ADR 0005 (chains of versions, 2026-11-11) and,
where it applies, with `main` before both; their raw data is in
`experiments/2026-11-11-adr0005/` and `experiments/2026-11-11-owner-outage/`.

| Experiment | Case it checks | Testbed modes | Result | Details | Raw data (`experiments/2026-11-23-adr0006/`) |
|---|---|---|---|---|---|
| E1. Publication and read latency | How long a first publication takes, and whether every node can read the record right after | `measure.py publish` | Median 9 ms in LAN, 91 ms in WAN Europe, 436 ms across the Atlantic, as with ADR 0005; 12,600 of 12,600 reads found the record | `EXPERIMENTS.md`, E1 | `adr0006-*-e1` |
| E2. Traffic | What a publication and a read cost the network | `measure.py publish --counters` | About 640 KiB and 1000 datagrams per publication, 1.5% more than ADR 0005: the record is one fragment longer; reads 4 to 9% more | E2 | `adr0006-*-e2` |
| E3. The empty-replica check | How checks end, how many lookup rounds they take, and whether the check of a later position fits within its 2 s deadline | counters of E2 and E4 | One round, sometimes two; a later position checked within about 3 round trips across the Atlantic, with no fetch | E3 | `adr0006-*-e2`, `adr0006-*-update-counters` |
| E4. Rotation and a restarted replica | Whether a replica that restarted empty just before a rotation gets the new position | `measure.py update --restart 1` | 120 of 120 rounds; 172 KiB per rotation, 30% less than `main` | E4 | `adr0006-*-update`, `adr0006-*-update-counters` |
| A1. Race and burst attacks | An attacker that reads all traffic and races the owner to a restarted replica with forged records, one at a time or in bursts | `attack.py start --mode race` or `burst`, `attack.py race` | No forged record stored at 10 and 127 nodes; up to 18,240 forged STOREs in a run, all `InvalidRecord`, refused by their form | A1 | `k3-*-race`, `*-burst` |
| A2. Persistent attacker | An attacker that keeps sending forged records to every node while replicas restart | `attack.py start --mode persist`, `attack.py restart` | No node held a forged record after any round (0 of 2,520 node checks at 127 nodes); every forged STORE but 146 answered | A2 | `*-persist`, `*-restart-control` |
| A3. Forged successor of a new DID | A forged position 1 sent to each replica right after the owner's position 0 | `attack.py start --mode successor`, `attack.py restart --no-crash` | 353 forged positions 1 at 127 nodes, all refused; none stored or read | A3 | `*-successor` |
| A4. Liars in the check | Whether nodes lying about holding a higher position can block the check of an empty replica | `measure.py update --liars N` | Up to 18 liars of 19 other replicas: every publication complete, the restarted replica filled 20 of 20, reads unaffected; each liar costs a fetch of about 7 KiB | A4 | `k20-wan-eu-liars*` |
| A5. Spoofed answers | An attacker that answers for the nodes asked, with or without reading the message ids | `attack.py start --mode spoof --spoof-ids guessed` or `observed` | 20 of 20 repairs under either; under the ids read on the wire its answers count as unshown claims, which refuse nothing | A5 | `k20-wan-eu-spoof-*` |
| L1. Churn and liars | How many copies of a record remain over time while replicas crash, with 0, 1 or 13 liars | `measure.py churn` | 18 copies in the median (15 to 20) with any number of liars, never below 13 | L1 | `k20-wan-eu-churn-liars*` |
| L2. Owner offline, replicas lost | How the record recovers when several replicas lose their copy at once while the owner is offline | `measure.py outage`, `ctl NODE push` | The holders refill every empty replica down to 4 holders left (25 of 25 rounds); the owner's return restores the rest | L2 | `outage-wan-eu-outage` |
| L3. Readers in the worst case | What a reader gets, the owner's record, a forgery or nothing, with the owner offline, replicas lost and a persistent attacker; a node in the network all along and a node that joins at that moment | `measure.py outage --reads --joiners 3`, `attack.py start --mode persist` | No forged record stored or read; every first publication complete; while a holder remains readers get the owner's record, with none left nothing until the owner returns | L3 | `reads-wan-eu-*` |
| D1. Crashes with records on disk | A2, E4, L1 and L2 with every node keeping its records on disk | `up --data-dir`, the modes above | A restarted replica holds its record 20 of 20 times, also under attack; no copy lost in churn or with all 20 replicas crashed at once. The first run found restarted replicas giving the position before to nodes outside the `k` closest (461 of 2520 reads); with the fix 2520 of 2520 | D1 | `data-dir/` |

**ADR 0007** (a node asks its neighbours for its records when it starts):
the same experiments on `9faef5c`, and S1, run on 2026-11-26; raw data in
`experiments/2026-11-26-adr0007/`, whose step names begin `adr0007-` where
the table above has `adr0006-`. What changed:

| Experiment | Result on ADR 0007 | Details | Raw data (`experiments/2026-11-26-adr0007/`) |
|---|---|---|---|
| E1, E2 | As on ADR 0006; 100 of 100 publications `complete` | E1, E2 | `adr0007-*-e1`, `adr0007-*-e2` |
| E3, E4 | The restarted replica had taken the position before when the rotation came: no check at it; rotation 46 ms in WAN Europe, 219 ms across the Atlantic, half of ADR 0006; 166 KiB | E3, E4 | `adr0007-*-update*` |
| A1, A4, A5 | No forged record, liars and spoofed answers blocked nothing; the restarted replica was no longer empty (0/20), so the check of a later position did not run: its results under attack are those of ADR 0006 | A1, A4, A5 | `k3-*`, `k20-wan-eu-*` |
| A2 | The restarted replica holds the owner's record 20 of 20 times (0 of 20 on ADR 0006) | A2 | `*-restart-control`, `*-persist` |
| L1 | 20 copies in the median (19 to 20) with 0, 1 or 13 liars | L1 | `k20-wan-eu-churn-liars*` |
| L2, L3 | The lost replicas refill themselves before any republication; readers get exactly what they got on ADR 0006 | L2, L3 | `outage-wan-eu-*`, `reads-wan-eu-*` |
| D1 | As on ADR 0006 with the fix | D1 | `data-wan-eu-*` |
| S1. Synchronization at start (new, `measure.py sync --liars N`) | A replica restarted empty holds its records again in 65 ms in WAN Europe, for 47 KiB; no wrong record in 140 rounds with neighbours lying in `ListKeys`; a liar adds about 0.9 s; neighbours all lying keep it empty (13 of 20 with 19 liars), and with `k` = 3 a node that knows few nodes after its join missed an honest replica in 2 of 20 | S1 | `sync-*` |

**Earlier builds**, 2026-11-03 and 2026-11-04, while the check of empty
replicas, the resends of lost requests and the futurelock fix were developed:
the tables of [Attack mode](#attack-mode) and
[Measurement mode](#measurement-mode) above. Raw data, indexed by build, in
`experiments/2026-11-03-store-check/`.

## Limits

- All containers share the host CPU, and ML-DSA verification competes
  between them. `--cpus` gets closer to an ARM board but stays an
  approximation.
- A desktop with 16 cores and 15 GB ran 127 nodes (about 5 GB used), once
  the neighbour table limit was raised (see Requirements).
- Emulation acts on each container's egress only.
