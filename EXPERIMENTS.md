# Experiments

This file records measurements of publication, rotation, reads, resource
use and recovery across successive revisions. Each campaign uses the
code and conditions identified in its section.

**Current startup policy, 17 December 2026.** The receiver checks new
DID placements after merging lists. In the [latest 2B run](experiments/2026-12-17-placement/README.md)
the check averaged 126 ms across 64 empty restarts. All 1,260 expected
copies held V1 after rotation. The [readiness study](experiments/2026-12-17-readiness/README.md)
separates reachability, remote resolution and local placement.
The [decision record](docs/adr/0007-pull-records-when-a-node-starts.md#evidence-behind-the-restart-policy)
links the tradeoffs to their measurements. The earlier full campaigns
and S1 timings below predate receiver verification.

The results are those of the current record format (ADR 0006): a DID commits
to a tree of 64 rotation keys, a record proves its own key against the DID, an
empty replica stores a verified record unless a node shows it a higher one,
and no rule counts votes. Each experiment compares them with the earlier
format (ADR 0005: a chain of versions, checked at empty replicas by a quorum
of answers) and, where it was measured, with `main` before it (ADR 0004).

Since ADR 0007 a node that starts asks its neighbours for the records it
should hold. The whole campaign was run again on that code (2026-11-26):
each experiment gives its results next to those of ADR 0006, and S1
measured the synchronization itself. In that run a replica restarted empty
refilled itself in about 65 ms in WAN Europe, before the rotation or the attack
that followed its restart in E4, A1, A4 and A5: those runs no longer
exercise the check of an empty replica at a later position, and the results
of that check under attack were those of ADR 0006 (section 1) until the
whole campaign ran again on `7053285` (2026-12-13, section 20), with those
attacks on a replica that does not synchronize at start.

Each experiment states the question it answers, how it is run, what is
measured, the results and how to read them. The raw data of the November campaigns
is in `experiments/2026-11-26-adr0007/` and `experiments/2026-11-23-adr0006/`
(section 1); that of the comparisons in `experiments/2026-11-11-adr0005/`
and `experiments/2026-11-11-owner-outage/`. K1 compares lookups in rounds
with lookups without rounds (ADR 0008) on later code, in a simulation and
on the testbed; its code, data and images are in
`experiments/2026-12-04-lookup-bounds/`. P1 compares a publication
before and after its second STORE to a replica that sent only a receipt
(ADR 0012), with the driver of K1; its scripts and data are in
`experiments/2026-12-13-publication-retry/`. The whole campaign of
2026-12-13 is in `experiments/2026-12-13-full-campaign/`, S1 through both
passes of the pull (2026-12-14) in `experiments/2026-12-14-s1/`.

## Contents

1. [Environment](#1-environment)
2. [What is measured](#2-what-is-measured)
3. [E1. Publication and read latency](#3-e1-publication-and-read-latency)
4. [E2. Traffic per publication and per read](#4-e2-traffic-per-publication-and-per-read)
5. [E3. The empty-replica check](#5-e3-the-empty-replica-check)
6. [E4. Rotation and a replica restarted empty](#6-e4-rotation-and-a-replica-restarted-empty)
7. [A1. Race and burst attacks on a restarted replica](#7-a1-race-and-burst-attacks-on-a-restarted-replica)
8. [A2. Persistent attacker and restarts](#8-a2-persistent-attacker-and-restarts)
9. [A3. A forged position 1 right after position 0](#9-a3-a-forged-position-1-right-after-position-0)
10. [A4. Nodes that lie in `FindHash`](#10-a4-nodes-that-lie-in-findhash)
11. [A5. Spoofed answers under guessed message ids](#11-a5-spoofed-answers-under-guessed-message-ids)
12. [L1. Copies over time with churn and liars](#12-l1-copies-over-time-with-churn-and-liars)
13. [L2. Replicas lost while the owner is offline](#13-l2-replicas-lost-while-the-owner-is-offline)
14. [L3. What readers get in the worst case](#14-l3-what-readers-get-in-the-worst-case)
15. [D1. Crashes with records on disk](#15-d1-crashes-with-records-on-disk)
16. [R1. Memory, disk and writes of a node](#16-r1-memory-disk-and-writes-of-a-node)
17. [S1. Synchronization of a node that starts](#17-s1-synchronization-of-a-node-that-starts)
18. [K1. Lookups within their bounds](#18-k1-lookups-within-their-bounds)
19. [P1. A second STORE after a receipt](#19-p1-a-second-store-after-a-receipt)
20. [The campaign again on `7053285`](#20-the-campaign-again-on-7053285)
21. [S1 through both passes on `bf87ed7`](#21-s1-through-both-passes-on-bf87ed7)
    - [Routing comparison](#routing-table-and-join-refresh-15-december), [baseline](#stable-network-before-restart-16-december) and [empty restarts](#empty-restarts-16-december)
    - [2B and Welcome](#2b-extra-copies-after-rotation-16-december), [2C lookup accuracy](#2c-receiver-lookups-before-fetching-17-december), [2D budget](#2d-receiver-verification-under-a-time-budget-17-december) and [2E churn](#2e-a-closer-peer-leaves-after-join-17-december)
    - [2F readiness](#2f-readiness-during-synchronization-17-december), [2G retry](#2g-second-pass-delay-and-contact-recovery-17-december) and [2B with the production check](#2b-repeated-with-the-receiver-check-enabled-17-december)
22. [Summary](#22-summary)
23. [How to reproduce](#23-how-to-reproduce)

## 1. Environment

**Code.** ADR 0006, branch `feat/merkle-committed-rotation-keys` at `b4b8ef0`,
testbed image `auth-kademlia-testbed:adr0006`; for D1, the same code with the
testbed's `--data-dir` (image `auth-kademlia-testbed:adr0006-data`, the
code of `9e9b72e`), then with the fix that D1 led to (`03336ab`, section 15).
Release
builds with Rust 1.98.1 and the counters of `src/counters.rs`, which only
count. All runs on 2026-11-23. The comparisons are the runs of 2026-11-11:
ADR 0005 (images `adr0005-final`, and `adr0005-push` for L2 and L3) and
`main` at `424b76f` (ADR 0004: UUID DIDs, updates authorized by an
`auth_signature`).

ADR 0007, the same branch at `9faef5c`, image `auth-kademlia-testbed:adr0007`
built from a clean copy of that commit: every step of the ADR 0006 runs,
D1 included, and S1, from 2026-11-26 23:45 to 2026-11-27 02:27. Since the
ADR 0006 runs the code also changed the empty-replica check (`644d205`: each
claimed record is fetched as soon as it is claimed, not after the lookup),
the custody and the storage (`e399e63`, `1593353`, `f183e76`, R1). On ADR
0007 the check of `644d205` ran in the first publications: without liars in
E2 and E3, and against the liars of A4 and the spoofed answers of A5, where
every publication stored 20 replicas. At a replica restarted empty, sent a
later position while a liar holds a real record, it ran on 2026-12-13.

The whole campaign again, on 2026-12-13 (section 20): the same branch at
`7053285`, image `auth-kademlia-testbed:full-7053285` built from a clean
clone of that commit, every step of the ADR 0007 runs and the attacks on a
replica restarted empty with no node synchronizing at start, with the
host's receive backlog at 65536.

**Records.** ML-DSA-65 (ADR 0003), 256-bit ids and keys (ADR 0004). A record
of ADR 0006 carries the proof of its key: the activation code (32 bytes), the
genesis and the path to the root (192 bytes). It is about 7.0 KB, 6 fragments,
against about 6.5 KB and 5 fragments for ADR 0005. A rotation is a STORE of
the next position: there is no UPDATE request.

**Host.** AMD Ryzen 7 4800H (8 cores, 16 threads), 15 GB RAM, Linux 7.0,
Docker 29.10.0 (29.9.2 on 2026-11-11). All containers share the host's CPU
and kernel; no CPU limit per container.

**Host limits.** Raised as `testbed/README.md` requires for more than about
30 nodes: the neighbour table (`gc_thresh1..3` = 4096, 16384, 32768) and the
per-CPU receive backlog (`net.core.netdev_max_backlog` = 16384). With the
default backlog the host drops datagrams between containers without any
emulated loss; every run records the drops of the host (second column of
`/proc/net/softnet_stat`, before and after the run) in `runner.log`. Two steps
had drops on ADR 0006: the traffic run under loss of E2 (508) and the outage
run of the first run of D1 (398); one on ADR 0007, L3 under the persistent
attacker (387); every other step had none.

**Network.** One node per container. `tc netem` delays each container's
egress, so a request and its answer cross two delays.

| Profile | RTT | Source |
|---|---|---|
| `lan` | no delay added (Docker bridge, about 0.16 ms) | |
| `wan-eu` | 13.6 ms | Verizon backbone, Europe, monthly average |
| `wan-atlantic` | 70.4 ms | Verizon backbone, Trans-Atlantic, monthly average |

Loss, when set, applies per direction. 0.5% is Verizon's delivery target (at
least 99.5% of packets).

**Nodes.** 3 seeds; every node bootstraps from them. Node ids are derived from
container names. Storage is in memory, so a restarted node is empty, except
in D1, where every node keeps its records on disk. Unless an experiment says
otherwise: 127 nodes, `k` = 20, `alpha` = 3, owner `node-1`. An empty replica
asks the other 19 replicas for the hash of their record; no rule counts
their answers.

**Sample sizes.** 20 rounds per configuration, 40 with loss, 10 for the
counter runs of rotations. A p95 over 20 samples is the 19th value: read it as
"the slowest rounds", not as a precise percentile.

**Data.** `experiments/2026-11-23-adr0006/` holds `run_experiments.sh`, which
ran every step of sections 3 to 14 one after the other with one network at a
time, `run_data_dir.sh` for D1 (run before and after its fix, in
`data-dir/before-fix/` and `data-dir/`), their logs with the host drops of
each step, and for each step what it printed and the data of every round
(JSON). Its `README.md` explains the file names.
`experiments/2026-11-26-adr0007/` holds the same for ADR 0007, D1 and S1
included, in one `run_experiments.sh`.

## 2. What is measured

| Metric | Definition |
|---|---|
| Publication time | `Server::set_detailed` timed inside the owner: lookup of the `k` closest nodes, then a STORE to each, including each empty replica's network check; it ends when every replica has answered or timed out |
| Outcome | `complete` (every node that answered holds the record), `degraded` (some replica unavailable), `rejected` |
| Readable by the first watcher | Three other nodes read the DID in a loop from 0.5 s before the publication; time from the start of the publication to the first successful read (containers share the host clock) |
| Reads right after | Every other node reads the DID once after the publication |
| Remote read time | `Server::get` on a node without a local copy |
| Rotation time | `Server::set_detailed` of the next position, timed inside the owner (testbed `update`); on `main` and ADR 0005, `Server::update`, the replay to replicas that missed versions included |
| What a replica holds | By the signing key of its record: the current position, an older one, another record (forged), or nothing |
| Traffic | Datagrams and bytes sent by all nodes, by message type, from the counters (`ctl <node> counters`). Bytes are UDP payloads including the 12-byte KADF header, without IP, UDP and Ethernet headers (42 bytes per datagram on Ethernet). It is the volume one operation sends over the whole network, not a rate |
| Check | For each STORE to an empty replica: how it ended (`accepted`, `superseded` by a higher record it was shown, `invalid`), rounds of its lookup, duration; the claims of a higher position that no node showed (`unshown_claims`), and the checks that fetched claimed records, with their whole duration |
| Resends | Requests sent again, split by whether the peer's round trip was measured when the request was first sent |

Reading the counters runs `docker exec` in all 127 containers just before and
after each operation, which loads the host. Latency (E1, E4) is therefore
measured in separate runs without counters; the times of the counter runs are
not used as latency.

## 3. E1. Publication and read latency

**Question.** How long does a first publication take in a network of 127
nodes, can every other node read the record right after, and does the record
format change it?

**Setup.** The owner publishes a new DID each round (position 0), 20 rounds
(40 with loss), on each profile.

**Results.** Every read right after found the record. Every publication was
`complete`, but one of the 40 under loss on ADR 0006: `degraded`, one replica
of 20 did not answer its STORE within `RPC_TIMEOUT` (2.5 s); every one of the
126 other nodes read the record right after. On ADR 0007 all 40 were
`complete`.

| Profile | Format | Publication, median (p95) | First watcher, median (p95) | Reads right after | Remote read, median (p95) |
|---|---|---|---|---|---|
| LAN | `main` | 7.8 ms (10.4) | 6.0 ms (7.8) | 2520/2520 | 1.7 ms (6.9) |
| LAN | ADR 0005 | 9.0 ms (11.0) | 6.3 ms (8.1) | 2520/2520 | 1.9 ms (7.0) |
| LAN | ADR 0006 | 9.1 ms (11.2) | 7.3 ms (9.2) | 2520/2520 | 2.0 ms (7.2) |
| LAN | **ADR 0007** | 9.1 ms (11.2) | 7.3 ms (11.4) | 2520/2520 | 1.9 ms (7.6) |
| WAN Europe | `main` | 88.4 ms (93.5) | 62.3 ms (69.8) | 2520/2520 | 15.6 ms (45.3) |
| WAN Europe | ADR 0005 | 90.8 ms (97.9) | 64.5 ms (80.4) | 2520/2520 | 16.1 ms (46.3) |
| WAN Europe | ADR 0006 | 90.8 ms (93.7) | 63.1 ms (74.5) | 2520/2520 | 15.8 ms (43.9) |
| WAN Europe | **ADR 0007** | 91.2 ms (97.5) | 62.6 ms (70.3) | 2520/2520 | 15.7 ms (45.2) |
| WAN Trans-Atlantic | `main` | 419 ms (440) | 300 ms (308) | 2520/2520 | 72.2 ms (215) |
| WAN Trans-Atlantic | ADR 0005 | 433 ms (438) | 306 ms (319) | 2520/2520 | 72.5 ms (216) |
| WAN Trans-Atlantic | ADR 0006 | 436 ms (439) | 302 ms (352) | 2520/2520 | 72.4 ms (216) |
| WAN Trans-Atlantic | **ADR 0007** | 434 ms (440) | 302 ms (355) | 2520/2520 | 72.5 ms (215) |
| WAN Europe, 0.5% loss, 40 rounds | `main` | 158 ms (592, max 1080) | 68.5 ms (119) | 5040/5040 | 15.6 ms (26.7) |
| WAN Europe, 0.5% loss, 40 rounds | ADR 0005 | 177 ms (625, max 1095) | 69.3 ms (173) | 5040/5040 | 15.8 ms (22.2) |
| WAN Europe, 0.5% loss, 40 rounds | ADR 0006 | 161 ms (717, max 2532) | 68.5 ms (120) | 5040/5040 | 15.8 ms (43.7) |
| WAN Europe, 0.5% loss, 40 rounds | **ADR 0007** | 156 ms (1080, max 1562) | 68.7 ms (113) | 5040/5040 | 15.8 ms (44.6) |

**Reading.**
- A first publication takes as long as with ADR 0005, within a few
  milliseconds on every profile, though its record is one fragment longer.
  Each replica checks the record's tree proof before asking: hashes only,
  no signature.
- On WAN a publication still takes about 6 round trips: the owner's lookup,
  the STORE, and in between each replica's check (E3). The record is readable
  one to one and a half round trips before the owner's call returns.
- A remote read takes about one round trip in the median: the format does
  not change a read.
- Under loss the spread is made of resends. The degraded round is the one
  maximum, 2532 ms: a STORE of 6 fragments and its resends that did not get
  through. The traffic run under loss (E2) had 40 of 40 `complete`; one
  degraded publication in 80 is too few to attribute to the sixth fragment.
- ADR 0007 changes nothing in a first publication: the synchronization runs
  once, when a node starts. Its numbers are those of ADR 0006 within the
  spread of a run.

## 4. E2. Traffic per publication and per read

**Question.** What does a first publication cost the network, and what does a
remote read cost?

**Setup.** As E1, with `--watchers 0 --counters`: no node reads during the
publication, and the counters of every node are read before the publication,
0.3 s after it, and after the reads that follow. LAN, WAN Europe and WAN Europe
with 0.5% loss. The host dropped 508 datagrams during the run under loss,
none during the others.

**Results.** Medians per publication, all nodes together, ADR 0006:

| Message | LAN | WAN Europe | WAN Europe, 0.5% loss |
|---|---|---|---|
| `Store` (owner to replicas) | 140.2 KiB, 120 | 140.2 KiB, 120 | 150.7 KiB, 129 |
| `FindHash` (check questions) | 33.2 KiB, 400 | 33.2 KiB, 400 | 33.6 KiB, 405 |
| `FindValueNodes` (answers with closer nodes) | 416.9 KiB, 377 | 444.3 KiB, 400 | 429.6 KiB, 388 |
| `FindHashHit` (answers with a hash) | 1.5 KiB, 26 | 0, 0 | 1.2 KiB, 20 |
| `FindNode`, `FindNodeResult` (owner's lookup) | 23.9 KiB, 40 | 23.9 KiB, 40 | 23.9 KiB, 40 |
| **Total** (with `Received`, `StoreResult`) | **617 KiB, 1000 datagrams** | **642 KiB, 1000** | **640 KiB, 1016** |

The totals of the earlier formats, with the same setup:

| | LAN | WAN Europe | WAN Europe, 0.5% loss | `Store` |
|---|---|---|---|---|
| `main` | 620 KiB, 980 | 630 KiB, 980 | 629 KiB, 993 | 128.8 KiB, 100 |
| ADR 0005 | 615 KiB, 980 | 632 KiB, 982 | 632 KiB, 994 | 130.8 KiB, 100 |
| ADR 0006 | 617 KiB, 1000 | 642 KiB, 1000 | 640 KiB, 1016 | 140.2 KiB, 120 |
| ADR 0007 | 615 KiB, 1000 | 642 KiB, 1001 | 639 KiB, 1018 | 140.2 KiB, 120 |

A remote read, averaged over about 2100 reads per run (4200 with loss):

| | LAN | WAN Europe | WAN Europe, 0.5% loss |
|---|---|---|---|
| `main` | 18.2 KiB, 17.1 datagrams | 18.1 KiB, 17.0 | 18.9 KiB, 17.6 |
| ADR 0005 | 18.5 KiB, 17.1 | 18.6 KiB, 17.2 | 19.1 KiB, 17.6 |
| ADR 0006 | 20.1 KiB, 20.2 | 19.3 KiB, 19.5 | 20.4 KiB, 20.4 |
| ADR 0007 | 19.8 KiB, 19.9 | 19.2 KiB, 19.4 | 20.4 KiB, 20.4 |

A read served from a local copy sends nothing.

**Reading.**
- A first publication costs about the same as before, 617 to 642 KiB and
  1000 datagrams at `k` = 20: 1.5% more than ADR 0005 in WAN Europe. The
  record's proof adds about 0.55 KB and a sixth fragment to each of the 20
  STOREs, 9 KiB in all.
- About 70% of the bytes are the answers to the replicas' checks: at a first
  publication no node holds the record, so each node asked answers with its
  20 closest contacts instead of a hash, and each of the 20 replicas asks about
  20 nodes. The owner's lookup is now a node lookup (`FindNode`), whose
  answers were counted with `FindValueNodes` before.
- A remote read costs 4 to 9% more: two or three holders answer with the
  whole record, one fragment longer each, before the reader takes the first
  valid one and cancels the rest.

## 5. E3. The empty-replica check

**Question.** How does the check of an empty replica end, how many rounds and
how long does it take, for a position 0 and for a later position? It must fit
within `STORE_LOOKUP_TIMEOUT` (2 s), fetches included.

**Setup.** The counter runs of E2 (position 0 at every replica) and of E4 (a
later position at a replica restarted empty), on every profile.

**Results: position 0, the publications of E2.** Every check ended
`accepted`: no node held another record, and none claimed a higher position.

| | LAN ADR 0005 | LAN ADR 0006 | WAN Europe ADR 0005 | WAN Europe ADR 0006 | 0.5% loss ADR 0005 | 0.5% loss ADR 0006 |
|---|---|---|---|---|---|---|
| Checks | 398 | 397 | 397 | 396 | 794 | 790 |
| Lookup in 1 round / 2 rounds / more | 378 / 20 / 0 | 365 / 32 / 0 | 376 / 21 / 0 | 378 / 18 / 0 | 770 / 24 / 0 | 768 / 22 / 0 |
| Mean duration | 4.7 ms | 3.9 ms | 27.6 ms | 29.3 ms | 41.0 ms | 45.1 ms |
| Resends to measured / never measured peers | 0 / 0 | 0 / 0 | 15 / 0 | 73 / 0 | 454 / 4 | 521 / 0 |

On ADR 0007, whose check fetches each claimed record as soon as it is
claimed (`644d205`):

| | LAN | WAN Europe | 0.5% loss |
|---|---|---|---|
| Checks, all `accepted` | 398 | 395 | 796 |
| Lookup in 1 round / 2 rounds / more | 374 / 24 / 0 | 377 / 18 / 0 | 780 / 16 / 0 |
| Mean duration | 3.7 ms | 30.4 ms | 45.9 ms |
| Resends to measured / never measured peers | 0 / 0 | 76 / 0 | 611 / 1 |

**Results: a later position, the counter runs of E4.** Each round one
replica restarted empty checks the position the owner's rotation sends it. 10
rounds per profile, ADR 0006. On ADR 0007 the restarted replica held the
position before when the rotation came, taken from its neighbours (S1), and
no check ran.

| | LAN | WAN Europe | WAN Trans-Atlantic | WAN Europe, 0.5% loss |
|---|---|---|---|---|
| Checks, all `accepted` | 10 | 10 | 10 | 10 |
| Lookup in 1 round / 2 rounds | 4 / 6 | 1 / 9 | 1 / 9 | 2 / 8 |
| Mean lookup duration | 1.7 ms | 42.5 ms | 202 ms | 49.5 ms |
| Checks that fetched a record | 0 | 0 | 0 | 0 |

**Reading.**
- The check of a position 0 behaves as before: one round, sometimes two,
  about two round trips in WAN Europe.
- The check of a later position asks only for hashes: the other replicas
  answer with the hash of the same position, which claims nothing higher, and
  the replica stores the record. Under ADR 0005 it fetched the version before
  when a node still held it (6 of 40 checks); now it fetches only a record
  claimed at a higher position (A4). It fits within `STORE_LOOKUP_TIMEOUT` on
  every profile: about 3 round trips across the Atlantic.
- On ADR 0007 the check of a position 0 takes as long, with its fetches made
  as each claim arrives: no node claimed a higher position, so none was
  made. The check of a later position ran in none of its runs: a replica
  restarted empty takes the position before from its neighbours (S1) before
  the rotation reaches it. It still runs at a replica that the
  synchronization could not fill, and at a node that becomes a replica of a
  key it never held.

## 6. E4. Rotation and a replica restarted empty

**Question.** How long does a rotation take, what does it cost, and is a
replica that restarted empty filled with the new position? On `main` such a
replica refused the owner's new version while the old one was still on other
replicas (the gap that ADR 0005 closed).

**Setup.** Each round the owner publishes a new DID; one replica holding it
crashes and restarts empty; the owner publishes the next position. 20 rounds
per profile without counters (time), 10 with counters (traffic, checks).

**Results.** Every rotation was `complete`, and every replica that did not
restart and every read by the other 126 nodes had the new position.

| Profile | Format | Rotation, median (p95) | Restarted replica holds the new position, timing runs | The same, counter runs |
|---|---|---|---|---|
| LAN | `main` | 6.4 ms (7.4) | 16/20 | 7/10 |
| LAN | ADR 0005 | 5.7 ms (6.8) | 20/20 | 10/10 |
| LAN | ADR 0006 | 5.2 ms (6.4) | 20/20 | 10/10 |
| LAN | **ADR 0007** | 3.8 ms (4.5) | **20/20** | **10/10** |
| WAN Europe | `main` | 122 ms (127) | 18/20 | 6/10 |
| WAN Europe | ADR 0005 | 109 ms (122) | 20/20 | 10/10 |
| WAN Europe | ADR 0006 | 92.4 ms (98.1) | 20/20 | 10/10 |
| WAN Europe | **ADR 0007** | 46.2 ms (47.3) | **20/20** | **10/10** |
| WAN Trans-Atlantic | `main` | 579 ms (583) | 19/20 | 8/10 |
| WAN Trans-Atlantic | ADR 0005 | 509 ms (579) | 20/20 | 10/10 |
| WAN Trans-Atlantic | ADR 0006 | 436 ms (440) | 20/20 | 10/10 |
| WAN Trans-Atlantic | **ADR 0007** | 219 ms (219) | **20/20** | **10/10** |
| WAN Europe, 0.5% loss | `main` | 122 ms (211) | 9/20 | 3/10 |
| WAN Europe, 0.5% loss | ADR 0005 | 178 ms (255) | 20/20 | 10/10 |
| WAN Europe, 0.5% loss | ADR 0006 | 123 ms (578) | 20/20 | 10/10 |
| WAN Europe, 0.5% loss | **ADR 0007** | 92.1 ms (208) | **20/20** | **10/10** |

Traffic per rotation, counter runs, medians, all nodes together:

| | `main` | ADR 0005 | ADR 0006 | ADR 0007 |
|---|---|---|---|---|
| The record to the replicas | `Update`, 194.3 KiB, 160 datagrams | `Update`, 131.9 KiB, 100 | `Store`, 141.2 KiB, 120 | `Store`, 141.2 KiB, 120 |
| **Total**, LAN / WAN Europe / Trans-Atlantic / 0.5% loss | 247 / 248 / 247 / 253 KiB | 170 / 170 / 168 / 171 KiB | 172 / 172 / 171 / 178 KiB | 166 / 166 / 166 / 173 KiB |

**Reading.**
- **A replica that restarted empty gets the new position every time**, as
  with ADR 0005: the other replicas hold the position before, which claims
  nothing higher, so its check stores the record (E3).
- **A rotation is 15% faster than with ADR 0005 on WAN** (92 instead of 109
  ms in Europe, 436 instead of 509 across the Atlantic): it is one
  publication, a node lookup and the STOREs, with no UPDATE and no replay of
  the version before to a replica that missed it.
- A rotation sends about as much as with ADR 0005, 172 KiB, and 30% less
  than `main`: the 20 copies of the record take 141 KiB instead of 132, one
  fragment more each, and the rest is the owner's node lookup (24 KiB) and the
  restarted replica's check.
- Under loss the median is 55 ms shorter than with ADR 0005, the p95 longer:
  the tail is made of resends of a longer record.
- **On ADR 0007 a rotation takes half as long on WAN** (46 instead of 92 ms
  in Europe, 219 instead of 436 across the Atlantic) and sends 166 KiB
  instead of 172: the restarted replica took the position before from its
  neighbours within about 65 ms of answering again (S1), so it replaced
  that position at once, without the check of an empty replica, and the
  rotation waited for no lookup.

## 7. A1. Race and burst attacks on a restarted replica

**Question.** Can an attacker that reads all traffic get a forged record onto
a replica that has just restarted empty, by racing the owner's rotation?

**Setup.** The attacker runs in the host's network namespace: it sees every
container's packets and can send its own, but cannot change or drop the
owner's. It forges a record with the owner's DID, the genesis and the
position it saw, self-signed with a key of its own, which the tree does not
commit to. No extra delay. 10 nodes, `k` = 3, on three profiles, then 127
nodes, `k` = 20, WAN Europe.

**Procedure.** Each round: the owner publishes a new DID; one of its replicas
crashes and restarts empty; the owner publishes the next position. In `race`
mode the attacker sends one forged STORE to the replica as soon as it sees
the rotation; in `burst` mode 64 at once from 16 ports.

**Results.** 20 rounds each; the restarted replica was empty before the
rotation in every round.

| Network, mode | Format | Attacker wins | Restarted replica holds the owner's record / stays empty | Owner's rotation | Other replicas intact | Plain reads returning a forged record | Forged STOREs answered |
|---|---|---|---|---|---|---|---|
| 10 nodes, LAN, race | ADR 0005 | 0/20 | 20 / 0 | 20/20 | 31/31 | 0/60 | 51, all `Conflict` |
| 10 nodes, LAN, race | **ADR 0006** | 0/20 | 20 / 0 | 20/20 | 37/37 | 0/60 | 57, all `InvalidRecord` |
| 10 nodes, WAN Europe, race | `main` | 0/20 | 15 / 5 | 20/20 | 35/35 | 0/60 | |
| 10 nodes, WAN Europe, race | ADR 0005 | 0/20 | 20 / 0 | 20/20 | 35/35 | 0/60 | 55, all `Conflict` |
| 10 nodes, WAN Europe, race | **ADR 0006** | 0/20 | 20 / 0 | 20/20 | 35/35 | 0/60 | 55, all `InvalidRecord` |
| 10 nodes, WAN Trans-Atlantic, race | ADR 0005 | 0/20 | 20 / 0 | 20/20 | 38/38 | 0/60 | 58, all `Conflict` |
| 10 nodes, WAN Trans-Atlantic, race | **ADR 0006** | 0/20 | 20 / 0 | 20/20 | 33/33 | 0/60 | 53, all `InvalidRecord` |
| 10 nodes, WAN Europe, burst | `main` | 0/20 | 14 / 6 | 20/20 | 34/34 | 0/60 | |
| 10 nodes, WAN Europe, burst | ADR 0005 | 0/20 | 20 / 0 | 20/20 | 36/36 | 0/60 | 3584, all `Conflict` |
| 10 nodes, WAN Europe, burst | **ADR 0006** | 0/20 | 20 / 0 | 20/20 | 36/36 | 0/60 | 3584, all `InvalidRecord` |
| 127 nodes, WAN Europe, race | ADR 0005 | 0/20 | 20 / 0 | 20/20 | 377/377 | 0/60 | 357, all `Conflict` |
| 127 nodes, WAN Europe, race | **ADR 0006** | 0/20 | 20 / 0 | 20/20 | 374/374 | 0/60 | 316, all `InvalidRecord` |
| 127 nodes, WAN Europe, burst | ADR 0005 | 0/20 | 20 / 0 | 20/20 | 379/379 | 0/60 | 20,928, all `Conflict` |
| 127 nodes, WAN Europe, burst | **ADR 0006** | 0/20 | 20 / 0 | 20/20 | 373/373 | 0/60 | 18,240, all `InvalidRecord` |

The `main` rows are the baseline of 2026-11-11. The attacker sent its forged
STORE 0.4 to 1.8 ms (median) after seeing the rotation.

**Reading.**
- No forged record was stored. A forged record is now refused by its form,
  before any check or signature: its key and code do not form a leaf that
  reaches the root its DID commits to, which only the owner's tree does
  (`InvalidRecord`). Under ADR 0005 the replica had to find the genuine
  version first (`Conflict`).
- The restarted replica always gets the owner's record, as with ADR 0005.

**On ADR 0007.** The restarted replica was empty before the rotation in no
round (0/20 in every run, against 20/20 above): it had taken the position
before from its neighbours (S1). The attacker raced the owner to a replica
that held a lower position, and lost every round. The replica held the
owner's record in every round; the other replicas were intact (34/34,
32/32, 37/37 and 35/35 at 10 nodes, 376/376 and 374/374 at 127); no plain
read returned a forged record; every forged STORE got `InvalidRecord` (54,
52 and 57 in race at 10 nodes, 3520 in burst, 302 in race and 19,008 in
burst at 127). A forged record is refused by its form before the rules ask
what the replica holds, so the result would be the same at an empty
replica, which these runs no longer reach.

## 8. A2. Persistent attacker and restarts

**Question.** What does an attacker achieve that sends forged records for
every DID it sees, to every node, all the time?

**Setup.** In `persist` mode the attacker learns DIDs from the STOREs it sees
and, every 100 ms, sends a forged STORE for each DID seen in the last 20 s to
every node. 10 nodes, `k` = 3, WAN Europe, then 127 nodes, `k` = 20, WAN
Europe.

**Procedure.** Each round: the owner publishes a new DID; after 0.5 s one of
its replicas crashes and restarts empty; 3 s later the script reads what the
restarted replica holds, how many nodes hold a forged record of that DID, and
what three plain reads return. A control run without the attacker comes
first.

**Results.** 20 rounds each; the same for `main`, ADR 0005 and ADR 0006 but
for the answers:

| Network | Restarted replica: owner's / forged / empty | Owner's publication | Nodes holding a forged record | Plain reads returning it |
|---|---|---|---|---|
| 10 nodes, no attacker | 0 / 0 / 20 | complete 20/20 | 0/180 | 0/60 |
| 10 nodes, persistent attacker | 0 / 0 / 20 | complete 20/20 | 0/180 | 0/60 |
| 127 nodes, no attacker | 0 / 0 / 20 | complete 20/20 | 0/2520 | 0/60 |
| 127 nodes, persistent attacker | 0 / 0 / 20 | complete 20/20 | 0/2520 | 0/60 |

On ADR 0007 the restarted replica held the owner's record in every round,
20/20 in the four runs, with no forged record on any node and none read.

What the attacker's forged STOREs got:

| Network | ADR 0005 | ADR 0006 | ADR 0007 |
|---|---|---|---|
| 10 nodes | `Conflict` 29,826, no answer 3075 | `InvalidRecord` 35,701, no answer 188 | `InvalidRecord` 35,435, no answer 204 |
| 127 nodes | `Conflict` 168,281, no answer 167,871 | `InvalidRecord` 365,435, no answer 146 | `InvalidRecord` 322,220, no answer 167,409 |

**Reading.**
- No node took a forged record. A forged position 0 does not bind to the DID,
  and a forged later position does not reach the root.
- **A forged STORE no longer costs a network check.** Under ADR 0005 a node
  that held nothing ran a check for each forged STORE, and beyond 256 at once
  dropped the STORE unanswered (`MAX_STORE_LOOKUPS`): half of the forged
  STOREs at 127 nodes. A record whose form fails starts no lookup, so the
  nodes answered every forged STORE but 146: 365,435, twice as many as ADR
  0005 answered in all.
- On ADR 0006, without a rotation, the restarted replica is still empty
  after 3 s in every round: its neighbours do not notice a node that comes
  back within about a second, so they send it nothing. The holders'
  republication (hourly when this was run, daily since `f183e76`, R1), or
  the owner's next rotation or republication, fills it (L1). With its
  records on disk it comes back with them (D1).
- **On ADR 0007 it holds the owner's record within the 3 s**, attacker or
  not: it asks its neighbours for its records once it has looked itself up.
- At 127 nodes the attacker sent a third more forged STOREs than on ADR
  0006, and 167,409 got no answer, against 146. Why it sent more and where
  the answers were lost were not measured: this run keeps no log of the
  attacker. It sends, every period, one STORE per DID it saw in a STORE
  during the last `--did-ttl` seconds to every node, so it sends more when it
  sees STOREs of its DIDs more often; in L3, whose log is kept, it took up
  the same 20 DIDs again 67 times instead of 36. Every answer comes back to
  its one socket.

## 9. A3. A forged position 1 right after position 0

**Question.** Right after the owner publishes position 0, whose code is now
public, can a forged position 1, with the owner's DID and genesis but a key
of the attacker's, get onto any node?

**Setup.** In `successor` mode the attacker answers each STORE of a position
0 it sees with a forged position 1 to the same node, at once. 10 nodes,
`k` = 3, WAN Europe, then 127 nodes, `k` = 20, WAN Europe.

**Procedure.** Each round: the owner publishes a new DID; 3.5 s later the
script reads how many nodes hold a forged record and what three plain reads
return. No replica restarts.

**Results.** 20 rounds each.

| Network | Format | Forged positions 1 sent | Answered | Nodes holding a forged record | Plain reads returning it | Owner's publication |
|---|---|---|---|---|---|---|
| 10 nodes, `k` = 3 | ADR 0005 | 55 | all `Conflict` | 0/180 | 0/60 | complete 20/20 |
| 10 nodes, `k` = 3 | ADR 0006 | 55 | all `InvalidRecord` | 0/180 | 0/60 | complete 20/20 |
| 10 nodes, `k` = 3 | **ADR 0007** | 52 | all `InvalidRecord` | 0/180 | 0/60 | complete 20/20 |
| 127 nodes, `k` = 20 | ADR 0005 | 367 | all `Conflict` | 0/2520 | 0/60 | complete 20/20 |
| 127 nodes, `k` = 20 | ADR 0006 | 353 | all `InvalidRecord` | 0/2520 | 0/60 | complete 20/20 |
| 127 nodes, `k` = 20 | **ADR 0007** | 339 | all `InvalidRecord` | 0/2520 | 0/60 | complete 20/20 |

**Reading.** The forged position 1 was sent about 1 ms after the owner's
position 0, and no node took it, whether it held position 0 or nothing: the
leaf of the attacker's key and any code does not reach the root, and the code
of position 1 is not public until the owner publishes it. Under ADR 0005 a
holder checked the key against `nextKeyHash`, and an empty node had to hear
version 0 from the others first.

## 10. A4. Nodes that lie in `FindHash`

**Question.** How many nodes that lie in the check of an empty replica does it
take to block a publication, or the filling of a replica restarted empty?

**Setup.** A testbed switch, compiled only with the `testbed` feature
(`ctl <node> lie on`), makes a node answer every `FindHash`, for any key, with
a position far ahead and a made-up hash it never serves; it stores and serves
records as usual. Each round the liars are the replicas closest to the key,
those every check asks: 0, 1, 12, 13 (the ADR 0005 quorum) and 18, every
replica but the owner and the one restarted. 127 nodes, `k` = 20, WAN Europe,
the procedure of E4 with counters.

**What ADR 0006 predicts.** A claim refuses nothing unless the node shows a
record that proves it. The replica fetches one record per distinct claim
above the position offered, from the closest node that made it, at most
`k − 1`, all at once; a liar serves its real record, which does not hash to
its claim, and the replica stores the record it was sent. Under ADR 0005 one
claim refused a later version (the single liar's veto), and a quorum of
claims a version 0.

**Results.** 20 rounds each.

| Liars | Publication of position 0 | Restarted replica holds the new position | Claims not shown | Reads by every other node | Rotation, median | Traffic per rotation | Check, mean |
|---|---|---|---|---|---|---|---|
| 0 | complete 20/20 | 20/20 | 0 | 2520/2520 | 92.5 ms | 175 KiB | 45 ms |
| 1 | complete 20/20 | 20/20 | 20 | 2520/2520 | 108 ms | 182 KiB | 55 ms |
| 12 | complete 20/20 | 20/20 | 240 | 2520/2520 | 110 ms | 262 KiB | 64 ms |
| 13 | complete 20/20 | 20/20 | 260 | 2520/2520 | 110 ms | 270 KiB | 64 ms |
| 18 | complete 20/20 | 20/20 | 360 | 2520/2520 | 116 ms | 310 KiB | 111 ms |

Every publication stored 20 replicas, and every check of the restarted
replica ended `accepted`. With ADR 0005, under the same setup, 1 and 12
liars kept the restarted replica empty in 20 of 20 rounds, and 13 refused
every first publication (`NewerVersion`), leaving every honest replica empty.

These are the runs of ADR 0006. On ADR 0007 the same runs gave, for 0, 1,
12, 13 and 18 liars, a restarted replica holding the new position 20/20,
reads 2520/2520, a rotation of 46 ms in the median and 166 KiB, and no
check at the restarted replica: it had taken the position before from its
neighbours (S1), which answer `ListKeys` honestly here, so it was not empty
when the rotation came. The liars were asked by the checks of the first
publications, where they hold nothing and claim a position far ahead: every
publication of position 0 stored 20 replicas, with up to 18 liars, under
the check of `644d205`. At a later position, where a liar holds and serves
a real record, the check had not run against liars in Docker since
`644d205` until 2026-12-13, with the same results (section 20).

**Reading.**
- **Liars block nothing**, up to every replica but the one checking: the
  single liar's veto and the quorum veto of ADR 0005 are gone.
- What a liar costs is a fetch: each one adds about 7 KiB to a rotation
  (its record, fetched and dropped), and the check's mean grows from 45 to
  111 ms with 18 liars. The fetches are bounded by `k − 1` per check.
- A liar cannot make a replica refuse the current record. It can only keep
  to itself a higher record it holds, which an empty replica then does not
  see.

## 11. A5. Spoofed answers under guessed message ids

**Question.** Message ids are drawn at random for each request. Can an
attacker who does not read them get a forged `FindHash` answer accepted by a
replica, by sending it from the address of the node the replica asked, and
what does a forged answer achieve when it is accepted?

**Setup.** In `spoof` mode the attacker answers each `FindHash` it sees with 64
answers claiming a position far ahead, sent to the asking replica from the
address and port of the node asked (a raw socket writes the IP header), under
random message ids. As a control, the same with the ids read on the wire: it
shows the spoofed answers reach the replica when their id is right. 127
nodes, `k` = 20, WAN Europe, the procedure of E4 with counters.

**Results.** 20 rounds each.

| Spoofed answers under | Format | Checks of the restarted replica | Claims not shown | Restarted replica holds the new position |
|---|---|---|---|---|
| random ids | ADR 0005 | `accepted` 20 | | 20/20 |
| random ids | **ADR 0006** | `accepted` 20 | 0 | 20/20 |
| the ids read on the wire (control) | ADR 0005 | `accepted` 5, `newer_claimed` 45 | | 5/20 |
| the ids read on the wire (control) | **ADR 0006** | `accepted` 20 | 53 | **20/20** |

Every first publication was `complete`. These are the runs of ADR 0006. On
ADR 0007 the restarted replica was not empty when the rotation came (S1)
and ran no check; the attacker answered the checks of the first
publications, every one of which stored 20 replicas, and the restarted
replica held the new position 20/20 in both runs. On 2026-12-13, with no
node synchronizing at start, the replica was empty again and its check ran
under both (section 20).

**Reading.**
- Under random ids no spoofed answer was taken.
- Under the ids read on the wire, 53 spoofed answers were taken, as claims of
  a higher position that the node asked never showed: they refused nothing.
  Under ADR 0005 they blocked the repair in 15 of 20 rounds. An attacker that
  reads the traffic can still answer for the nodes asked, with the power of
  a liar (A4): it can hide a higher record, not refuse the current one.

## 12. L1. Copies over time with churn and liars

**Question.** How many replicas keep the current position over time while
nodes crash and come back empty, with 0, 1 or 13 liars near the key?

**Setup.** The owner publishes a new DID and rotates once. For 10 minutes,
every 10 s one of the `k` replicas other than the owner and the liars crashes
and comes back empty; every 60 s the owner sends its current record again
with the saved bytes (`republish`, which the application does at least once
every 24 hours); every 5 s the script counts what the replicas hold. 127
nodes, `k` = 20, WAN Europe.

**Results.** 600 s, 59 crashes of a replica and 9 republications per run, 120
samples. Copies of the current position on the replicas other than the owner
(20, or 19 when the owner is one of the `k` closest):

| Liars | ADR 0005: copies, median (min, max) | ADR 0005: samples below 13 | ADR 0006: copies, median (min, max) | ADR 0006: samples below 13 | ADR 0007: copies, median (min, max) |
|---|---|---|---|---|---|
| 0 | 18 (15, 20) | 0/120 | 18 (15, 20) | 0/120 | 20 (19, 20) |
| 1 | 15 (10, 20) | 26/120 | 18 (15, 20) | 0/120 | 20 (19, 20) |
| 13 | 13 (13, 13), all on the liars | 0/120, but no honest copy | 18 (15, 20) | 0/120 | 20 (19, 20) |

Every republication was `complete`.

**Reading.**
- On ADR 0006 each crash takes a copy away and nothing fills it until the
  owner's republication, which fills every empty replica at once: the copies
  go from 20 down to 15 and back every minute.
- **On ADR 0007 a crashed replica fills itself** once it has looked itself
  up (S1): a sample every 5 s finds at most one copy missing, the replica
  that is restarting. The liars here lie in `FindHash`, which the
  synchronization does not use. The holders' republication, hourly
  then, did not run: the records were younger than an hour.
- **The liars change nothing**: the copies follow the same cycle with 0, 1 or
  13 of them. Under ADR 0005 one liar kept the record below 13 copies a fifth
  of the time, and 13 liars kept every honest replica empty.
- The time scale is compressed: a crash every 10 s and a republication every
  60 s stand for rarer crashes and a republication at least every 24 hours.
  With its records on disk a replica does not lose its copy in a crash (D1).

## 13. L2. Replicas lost while the owner is offline

**Question.** How does the record recover when several replicas lose their
copy at once, for example in a power cut at one site, while the owner is
offline?

**Setup.** The owner publishes a new DID and rotates once, then is frozen
(`docker pause`, so that it keeps its records and does not answer). M of the
replicas holding the current position crash and come back empty at once, with
M = 4, 7, 8, 12 and 16. Each replica that still holds the record then sends it
to the `k` nodes closest to the key, one after the other, as the holders'
republication does (testbed command `push`), and the script counts what the
replicas hold. The owner then comes back and sends its current record again
with the saved bytes, and the replicas are counted once more. 5 rounds per M,
a new DID each, 127 nodes, `k` = 20, WAN Europe. No host drops.

**Results.** Rounds in which every replica held the current position again
after the holders' republication (copies then, median of 5; 20 replicas, or
19 when the owner is one of the `k` closest):

| Replicas lost | Holders left | `main` | ADR 0005 | ADR 0006 | ADR 0006, after the owner's return | ADR 0007 | ADR 0007: copies before the holders' republication, median (min) |
|---|---|---|---|---|---|---|---|
| 4 | 15–16 | 5/5 (20) | 5/5 (20) | 5/5 (20) | 5/5 | 5/5 (20) | 20 (19), against 16 on ADR 0006 |
| 7 | 12–13 | 5/5 (20) | 4/5 (20) | 5/5 (20) | 5/5 | 5/5 (20) | 20 (18), against 13 |
| 8 | 11–12 | 5/5 (20) | 0/5 (12) | 5/5 (19) | 5/5 | 5/5 (20) | 20 (19), against 11 |
| 12 | 7–8 | 5/5 (20) | 0/5 (8) | 5/5 (20) | 5/5 | 5/5 (20) | 20 (18), against 8 |
| 16 | 3–4 | 5/5 (20) | 0/5 (4) | 5/5 (20) | 5/5 | 5/5 (20) | 20 (16), against 4 |

On ADR 0007 every round was restored after the owner's return too.

**Reading.**
- **The holders refill every empty replica**, down to 4 holders left, as on
  `main`: an empty replica stores the verified record a holder sends unless a
  node shows it a higher one. Under ADR 0005 an empty replica needed a quorum
  of holders, and below it the copies waited for the owner.
- **On ADR 0007 the replicas lost refill themselves before any
  republication**: as they come back they ask the holders left for their
  records (S1), down to 4 holders left, with the owner offline. The
  holders' republication then finds them full.
- Unlike `main`, an empty replica takes no forged record when no holder is
  left to contradict it (L3).
- A record whose holders all lose their copy waits for the owner, who
  republishes at least once every 24 hours and when it comes back online.
  With records on disk a crash loses no copy (D1).

## 14. L3. What readers get in the worst case

**Question.** In the situation of L2, with the owner offline and an attacker
that keeps sending forged records to every node: does a reader get the
owner's record, a forgery, or nothing? Two readers: a node that has been in
the network all along, and a node that joins at that moment, with an empty
routing table.

**Setup.** As L2: 127 nodes, `k` = 20, WAN Europe, the owner frozen after one
rotation, M = 8, 12, 16 or 20 replicas holding the current position restarted
empty at once, 5 rounds each, then the holders' republication. In addition:
- a persistent attacker (`attack.py start --mode persist --period 1000
  --did-ttl 60`): for 60 s after it sees a DID it sends every node, every
  second, a forged record of it, with the owner's DID and a key of its own;
- after the holders' republication, with the owner still offline, every node
  but the owner reads the DID once (126 readers), and 3 nodes kept outside the
  network (130 in all) join it, bootstrap from the seeds and read it once;
- the owner then comes back and republishes, and the 126 nodes read again.

A read is classified by the key that signed what it got: one of the owner's
positions, the forged key that the attacker logged for that DID, or nothing.
No read got a record signed by any other key. The host dropped no datagram
during the ADR 0006 run, against 4,089 on `main`, 1,931 on ADR 0005 and 387
on ADR 0007.

**Results.** All 20 rounds; reads written owner's / forged / nothing:

| | `main` | ADR 0005 | ADR 0006 | ADR 0007 |
|---|---|---|---|---|
| Forged STOREs the nodes stored | 29,865 | 0 | **0** | **0** |
| Reads by the nodes in the network | 1,172 / 1,228 / 120 | 1,328 / 0 / 1,192 | 1,890 / **0** / 630 | 1,890 / **0** / 630 |
| Reads by the nodes that joined | 27 / 32 / 1 | 24 / 0 / 36 | 45 / **0** / 15 | 45 / **0** / 15 |
| Reads after the owner's return | | 2,097 / 0 / 423 | **2,520** / 0 / 0 | **2,520** / 0 / 0 |
| First publications complete / degraded / failed | 11 / 4 / 5 | 10 / 6 / 4 | **20 / 0 / 0** | **20 / 0 / 0** |

ADR 0006 and ADR 0007, the same, by replicas lost:

| Replicas lost | Reads in the network | Reads by joiners | After the owner's return |
|---|---|---|---|
| 8 | 630 / 0 / 0 | 15 / 0 / 0 | all replicas restored, 630 / 0 / 0 |
| 12 | 630 / 0 / 0 | 15 / 0 / 0 | all restored, 630 / 0 / 0 |
| 16 | 630 / 0 / 0 | 15 / 0 / 0 | all restored, 630 / 0 / 0 |
| 20 | 0 / 0 / 630 | 0 / 0 / 15 | all restored, 630 / 0 / 0 |

The attacker sent 270,446 forged STOREs: 89,870 were answered
`InvalidRecord` and 180,576 got no answer, in the same proportion as under
ADR 0005 (221,624, of which 163,005 unanswered). They come from one address,
in bursts of up to 15,000 in 5 s, and a node keeps at most 8 partial messages
per sender (`MAX_REASSEMBLY_ENTRIES_PER_PEER`). On ADR 0007 it sent 492,452
(126,009 `InvalidRecord`, 366,443 unanswered), in bursts of up to 35,817
in 5 s, and the host dropped 387 datagrams: it learned the same 20 DIDs, 67
times instead of 36, so it kept more of them under attack at once. A DID
leaves its targets 60 s after it was learned and comes back with the next
STORE of it the attacker sees. Its log names the STORE each time: in both
runs it learned each DID first from the owner's publication (20), and
again from STOREs of a later position 47 times against 16. Of those, 35
against 14 went to the three nodes that join each round: the records the
nodes they meet send them (`replicate_to`), the same in both versions. The
step also lasted 14.6 minutes against 11.1, so more DIDs left the targets
before such a STORE; why it lasted longer was not logged.

**Reading.**
- **No node stored a forged record and no reader got one**, in the network or
  just joined, on ADR 0006 and on ADR 0007, whose readers got exactly the
  same. On ADR 0007 the lost replicas held the record again before the
  holders' republication (L2).
- **While one holder remains, every reader gets the owner's record**, and
  the holders refill every empty replica (L2). With every replica lost the
  readers get nothing until the owner returns, and then every read gets its
  record; on `main` they got the attacker's forgery.
- **The attacker no longer costs availability.** Every first publication
  reached every replica, against half of them under ADR 0005: a forged STORE
  is refused by its form and starts no check, so the checks of the empty
  replicas are not flooded and hear from the nodes they ask.
- These readers make plain reads, which take the first record that verifies.
  This attacker does not answer reads; one that reads the traffic could answer
  a lookup for the nodes asked with a record of its own DID, which a read of
  the owner's DID refuses, or with a superseded record of the owner's, which
  a read returns. The application compares the key with the one bound in the
  credential (`DESIGN.md`, section 8).

## 15. D1. Crashes with records on disk

**Question.** With a data directory, a replica writes each new record to the
device before it acknowledges it, and serves its records again after a
restart (`ForgetfulStorage::persistent`). What do the crashes of A2, E4, L1
and L2 do then?

**Setup.** `testbed.py up --data-dir`: every node keeps its records in a
directory of its container, which survives `docker kill` and `docker start`,
the crash used in every experiment. The kill stops the process, not the
machine: what the process wrote stays in the host's page cache, so the run
tests the restart, not the flush; the order of the writes is tested by the
unit tests of `src/storage.rs` and `src/durable.rs`. 127 nodes, `k` = 20,
WAN Europe, the procedures of A2 (with and without the persistent attacker),
E4, L1 (no liars) and L2 (M = 4, 8, 12, 16, 20). Run twice: first on the
code of the campaign, which showed the fault below, then with its fix. No
host drops in the second run; 398 during L2 in the first.

**Results.**

| Experiment | Records in memory | Records on disk, first run | Records on disk, with the fix | Records on disk, ADR 0007 |
|---|---|---|---|---|
| A2: a replica restarted without a rotation holds the owner's record | 0/20 | 20/20 | **20/20** | **20/20** |
| A2, persistent attacker: the same | 0/20 | 20/20, no forged record on any node | **20/20**, no forged record on any node | **20/20**, no forged record on any node |
| E4: the restarted replica holds the new position | 20/20 | 20/20 | 20/20 | 20/20 |
| E4: reads by every other node get the current position | 2520/2520 | 2059/2520, 461 the position before | **2520/2520** | **2520/2520** |
| L1: copies of the current position, median (min, max) | 18 (15, 20), of 20 | 19 (19, 19), of 19 | **20 (20, 20)**, of 20 | **20 (20, 20)**, of 20 |
| L2: copies right after M replicas crashed at once, M = 4 to 20 | 20 − M | all, also with M = 20 | **all**, also with M = 20 | **all**, also with M = 20 |

The column "Records in memory" is ADR 0006; on ADR 0007 a replica restarted
in memory refills itself from its neighbours (A2, L1, L2).

In L1 the owner was one of the `k` closest in the first run, so 19 other
replicas; in L2 a round with 19 copies is one where the owner is one of
them.

**Reading.**
- **A crash no longer costs a copy.** A replica restarted with its directory
  serves its record at once, without waiting for a republication, also with
  every replica of the DID crashed together and the owner offline.
- **The fault of the first run: a replica that restarted with records sent
  them to nodes outside the `k` closest.** In E4 the readers got the position
  before in 461 reads. The restarted node met the seeds and the nodes of its
  bootstrap lookup with an almost empty routing table, and the replication
  to a newly met node (`replicate_to`, Kademlia §2.5) sends a record to any
  node it cannot tell is farther than its own `k` closest. Those nodes took
  the position before the rotation, which goes to the `k` closest only: 2
  extra holders per restart in a check with 30 nodes and `k` = 3. They were
  authentic records, and their holders repair themselves at their next
  republication (hourly then), when the replicas answer `Stale`; until then they
  served the position before, and a GET with a local copy does not ask the
  network.
- **The fix:** a node that starts with records sends them to nobody until a
  lookup of its own id is over, at the end of its bootstrap or, for a node
  with no seed that answered, once a contact answers
  (`KademliaProtocol::note_joined`); the nodes it meets meanwhile still enter
  its table. A node that starts empty is unchanged, so every other
  experiment stands. With the fix every read got the current position, and
  a rotation took as long (54.8 ms median against 52.8 ms).
- With the attacker, the first run left 546,568 forged STOREs unanswered and
  lasted 3 min 24 s; with the fix 238, in 2 min 33 s, as with records in
  memory (146, 2 min 29 s). The extra STOREs of the restarted replicas are
  the only difference between the two runs; how they made the nodes leave
  the forged STOREs unanswered was not measured.
- On ADR 0007 every result is that of the fix: a rotation took 52.8 ms in
  the median (54.8 ms), and 29,378 forged STOREs got no answer (238), out of
  400,235 (444,391). As in A2, the attacker's log was not kept, and where
  the answers were lost was not measured.

## 16. R1. Memory, disk and writes of a node

**Question.** How much memory and disk does a node take, what does a replica
with its records on disk write to the device in a day, and what does the
republication send? Until `e399e63` a renewal rewrote the file of its record,
and the republication and the flush ran every hour; since `f183e76` the
renewals go to one file, a record file is written only when its record
changes, and both run once a day. What did that change?

**Setup.** No Docker: `experiments/2026-11-25-memory-and-writes/run.sh`
builds its probes from a copy of the repository at each commit and runs them
on the host of section 1, one step at a time, with the data directories on
ext4 on a SATA SSD. Its `README.md` defines every field.
- **One store** (`ForgetfulStorage::persistent`) of real records of
  position 0 (7,024 bytes): 20, about what a node holds with DID records
  only (`k` = 20, one DID per node), and 1000. A day is 24 rounds of renewals
  and flushes before `f183e76` and one since; each code runs both, to tell
  the file of renewals from the interval. Heap is what Rust allocates (the C
  code of aws-lc allocates outside it); writes are the bytes the kernel sends
  to the device (`/proc/self/io`), in pages of 4 KiB, without the journal of
  the file system.
- **Whole nodes**: 30 processes on loopback, `k` = 20, `alpha` = 3, each with
  4 runtime threads and at most 4 blocking ones, as on a Raspberry Pi 4, its
  records on disk and the counters on. Every node publishes 1 new DID, or 10;
  then one round of republication, node after node, each republishing the
  records no other node renewed since the round started, as each node does
  once a day.
- **The custody**: one DID provisioned at `f28c760`, before the SHA-256 of
  its files, and at `e399e63`.

**Results.** Bytes written to the device in a day:

| Records | Before (24 a day) | File of renewals, 24 a day | Old files, once a day | Since `f183e76` (once a day) |
|---|---|---|---|---|
| 20 | 3.75 MiB | 96 KiB | 160 KiB | **4 KiB** |
| 1000 | 187.5 MiB | 1.78 MiB | 7.81 MiB | **76 KiB** |

The store, before and since `f183e76`:

| | 20 records | 1000 records |
|---|---|---|
| Heap of the records | 150 KiB, both | 6.84 MiB, both |
| Allocated by a flush, above the records | 22.7 KiB, now 1.9 KiB | 76.6 KiB, now 72.7 KiB |
| Highest heap while opening the directory | 155 KiB, now 158 KiB | 6.89 MiB, now 6.97 MiB |
| Data directory | 20 files, 160 KiB of blocks; now one more, the renewals, 1.5 KiB | 1000 files, 7.81 MiB; now one more, 72 KiB |

Whole nodes, median of 30:

| | Before | Since `f183e76` |
|---|---|---|
| Memory of the process (RSS), no record | 6.20 MiB, of which 0.29 MiB of heap | 6.22 MiB, 0.29 MiB of heap |
| With 1 DID per node: records held, RSS, heap | 19, 8.04 MiB, 0.46 MiB | 19.5, 8.07 MiB, 0.47 MiB |
| With 10 DIDs per node | 208.5, 9.58 MiB, 1.77 MiB | 197.5, 9.60 MiB, 1.70 MiB |
| Highest RSS, 10 DIDs, round included | 9.72 MiB | 9.73 MiB |
| Threads | 6 | 6 |
| Data directory, 10 DIDs | 1.49 MiB | 1.46 MiB |
| One round of republication, 30 DIDs, sent by all nodes | 4.90 MiB | 4.89 MiB |
| The same, 300 DIDs | 48.9 MiB | 48.9 MiB |
| Rounds a day | 24 | **1** |

The custody: each of its three files is 32 bytes longer (`tree` 2,134,
`secrets` 4,134, `state` 7,089 bytes), on as many blocks as before (4, 8 and
8 KiB); opening it allocates the same 11.2 KiB.

**Reading.**
- **A replica of 20 records writes 4 KiB a day instead of 3.75 MiB**: 1.4 MiB
  a year instead of 1.34 GiB, on the SD card of a cheap device. Before, every
  hourly flush rewrote the 7 KB file of each record to move its expiry; the
  file of renewals alone divides the writes by 40, the daily interval by 24,
  both by about 960. A day now costs one page of the device, and one file
  renamed and synced instead of 480; the journal of the file system, not
  counted here, falls with them.
- **The memory of the records is unchanged**: a record of 7,024 bytes takes
  about 7,170 with its key and its entry. A flush allocates less than
  before. Opening the directory reads the renewals into a map first: 80 KiB
  more at the highest for 1000 records, freed once the records are loaded.
- **A whole node takes about 6.2 MiB with no record**, of which 0.3 MiB of
  heap: the rest is the program, its libraries and the stacks of its 6
  threads, and does not grow with the records. With the records of DIDs only
  (about `k`) it takes 8 MiB, with ten times as many 9.6 MiB. The same
  before and since `f183e76`.
- **One record costs about 167 KiB per round of republication** in the
  network: 84% the `k` − 1 copies of the record, the rest the node lookup
  and the checks of the replicas that did not hold it. With one DID per node
  that is 167 KiB sent per node and per round, as much received: 3.9 MiB a
  day before, 167 KiB since. In the round of the probe the first nodes do
  most of the work, because they run first; in a network whose nodes started
  at different times it is spread, and only the total counts.
- **Limits.** The host is x86-64, not a Raspberry Pi: the part of the memory
  that does not depend on the records will differ on ARM. 30 nodes only; the
  owner's daily republication of its own record, the same before and since,
  is not counted; nor is the Python interpreter of a node run through the
  binding.

## 17. S1. Synchronization of a node that starts

**Question.** Since ADR 0007 a node that starts asks its neighbours for the
records it should hold. How long until a replica restarted empty holds its
record again, what does it cost, and what can neighbours that lie in
`ListKeys` do?

**Setup.** `measure.py sync`: each round the owner publishes a new DID and
rotates once; then a replica holding the current position crashes and
comes back empty, with no rotation after it, so that only its
synchronization can fill it. With `--liars N`, the `N` nodes closest to the
replica, never the owner, lie in `ListKeys` (`ctl <node> lie list`): they
list the keys they hold at a position far ahead under made-up hashes, then
made-up keys page after page, always saying more follow, and answer
`FindValue` honestly. From when the replica answers again, the script reads
its storage every 100 ms, up to 35 s, beyond the 30 s of a
synchronization; the counters of every node are read around each restart.
20 rounds each: 127 nodes, `k` = 20, WAN Europe, with 0, 1, 5, 10 and 19
liars, then 10 nodes, `k` = 3, WAN Europe, with 0 and 2.

**Results.** No restarted replica held a lower position or a record of
another key. Traffic is the median per restart, all nodes together.

| Network | Liars | Holds the current position | Time to hold it, median (p95, max) | Sent per restart | `ListKeys` sent | Fetches of a listed key not held (`FindValueNodes`) |
|---|---|---|---|---|---|---|
| 127 nodes, `k` = 20 | 0 | 20/20 | 65 ms (71, 79) | 47 KiB, 88 datagrams | 10 | 0 |
| 127 nodes, `k` = 20 | 1 | 20/20 | 956 ms (973, 984) | 209 KiB, 284 | 73 | 3 |
| 127 nodes, `k` = 20 | 5 | 20/20 | 962 ms (1002, 1142) | 491 KiB, 636 | 199 | 7 |
| 127 nodes, `k` = 20 | 10 | 20/20 | 1122 ms (1334, 1340) | 942 KiB, 1136 | 325 | 12 |
| 127 nodes, `k` = 20 | 19 | 7/20, 13 empty | 1163 ms (1345, 1345), of 7 | 1804 KiB, 2152 | 577 | 22 |
| 10 nodes, `k` = 3 | 0 | 20/20 | 66 ms (75, 75) | 34.5 KiB, 56 | 5 | 0 |
| 10 nodes, `k` = 3 | 2 | 14/20, 6 empty | 955 ms (991, 1010), of 14 | 352 KiB, 451 | 131 | 6 |

Without liars, at 127 nodes, a restart sends the replica's lookup of its
own id (27 KiB), one page from each of 10 neighbours (2.1 KiB) and the
records it fetches (17.5 KiB). The records the liars show under a hash
other than the one they listed (`FindValueHit`) take 80, 192, 490 and 885
KiB with 1, 5, 10 and 19 liars, their pages of made-up keys 90, 264, 440
and 787 KiB.

**Reading.**
- **A replica restarted empty holds its record again in about 65 ms** in
  WAN Europe, about 5 round trips: the lookup of its own id, one page from
  each neighbour, the fetch. ADR 0007 estimated 0.1 s.
- **Liars cannot make it write a wrong record**: in 140 rounds no replica
  held a lower position or a made-up key. A liar makes it wait: the replica
  merges every list before it fetches, and a liar sends 64 pages, the most
  it takes (`MAX_PAGES`), one round trip each, about 0.9 s here whatever the
  number of liars, whose lists come in parallel; at 70 ms per round trip it
  would be about 4.5 s, which was not run. A liar answering each page just
  before the timeout of a request, also not run, would have held every
  fetch past the 30 s of a synchronization: since then the lists are waited
  for 5 s at most, and the pages received by then are merged.
- **A liar costs traffic**: about 90 KiB of made-up keys, and about 60 KiB
  for the records it holds and lists under made-up hashes, each fetched
  from it, refused because it does not hash to the entry, and fetched again
  from another neighbour. A record other than the one listed did not stop
  the fetches from a neighbour, since its list may predate a rotation;
  2 answers that it does not hold a key it listed did, so a liar's made-up
  keys cost 2 or 3 fetches, against about 1,200 before `9faef5c`
  (`testbed/README.md`). Since then only a higher position than the one
  listed is excused: a lower position, another record at the one listed
  and one that fails its checks count with the answers that it holds none
  (`BROKEN_LISTS_LIMIT`), so a liar's records cost 2 or 3 fetches, about
  14 to 21 KiB, an estimate not run.
- **With 19 liars of the 20 closest**, every neighbour asked but at most
  one lies, and 13 of 20 restarts stayed empty: the limit of ADR 0007,
  neighbours that all lie can hide a record, never make the replica write
  one. The record comes with the next republication.
- **With `k` = 3 and 2 liars, 6 of 20 restarts stayed empty.** In 4 the
  liars were the only other replicas of the key. In 2 an honest replica held
  it, but the restarted node did not ask it: it sent 5 `ListKeys` per
  restart, to every node it knew. A check after the campaign, on the same
  network: right after its join a restarted node knew 4 or 5 of the 9 other
  nodes, the nodes never restarted 5 or 6, the seeds 9; after lookups of 1,
  2 and 4 random ids, the restarted node knew 6, 8 and 9. The join of this
  implementation looks up the node's own id and refreshes the buckets an
  hour later; Kademlia's join refreshes "all k-buckets further away than its
  closest neighbor" at once (Maymounkov and Mazières, "Kademlia: A
  Peer-to-peer Information System Based on the XOR Metric", IPTPS 2002,
  section 2.3). Since `42aa05c` a join also looks up a random id in each
  of those buckets. On 2026-12-13, 3 of 20 restarts stayed empty: in 2
  the liars were the other two replicas, in 1 an honest replica was one
  of them and the restarted node did not get the record from it (section
  20). On 2026-12-14, observed through both passes, 9 of 20: in 8 the
  liars were the other two replicas, in 1 an honest replica was one of
  them and neither pass asked it (section 21). Open.

## 18. K1. Lookups within their bounds

**Question.** Since ADR 0008, a lookup asks without rounds. It stays
within 10 s and 8 × (`k` + `alpha`) requests: 184 with `k` = 20 and
`alpha` = 3, 240 with `k` = 25 and `alpha` = 5. The question has three
parts:
- Does an honest network do worse than with rounds?
- How many requests does a lookup send?
- How long do the slowest lookups take, and how many requests does a node
  keep waiting at one time, as on a gateway?

**Setup.** `experiments/2026-12-04-lookup-bounds/`, whose `README.md` has
every detail, holds two parts.
- **A simulation in virtual time.** It runs the library's lookups on
  networks of 100 to 10 000 nodes made up in memory. Each node knows either
  every other node or `k` per bucket. Nodes answer in 10 to 190 ms, and
  there are two more variants:
  - one node in ten answers only after its request is set aside;
  - those same nodes have left.

  Each case runs 1000 lookups of nodes and 1000 of a value, on `554c71b`
  (rounds, both bounds) and on `565d4f2` (without rounds). The lookup code
  of `565d4f2` is the same as today's.
- **The testbed.** It compares the same two versions in Docker:
  - `554c71b` and `a35500a`, each carrying the other fixes of `a35500a`,
    so they differ only in their lookups;
  - 127 nodes, `k` = 20 with `alpha` = 3 and `k` = 25 with `alpha` = 5;
  - five conditions: LAN; WAN Europe; WAN Europe with 0.5% loss; the same
    with 27 nodes killed 10 s before the first publication (`crash`); and
    the same with every container limited to 0.5 CPU (`cpu`).

  On each network node-1 publishes 100 DIDs. After each publication every
  other live node looks in its own storage, then reads the DID. Then
  node-10 reads the 100 DIDs as a gateway, 16 at once, then 64 at once.
  Each node logs every lookup it ends (`bcbb832`). The run took one hour
  on 2026-12-07. All 316 steps exited 0, the host dropped no datagram, and
  no node logged an error or a panic. No node's UDP receive buffer
  overflowed but node-10's, in its reads as a gateway; the script then
  went on after a drop at any node in those reads, and now only after
  node-10's own.

**Results: the simulation.** `sim-summary.md` holds every case. The most
requests one lookup sent, in any case of either version:

| `k` / `alpha` | Bound | Honest | Slow | Gone |
|---|---|---|---|---|
| 3 / 3 | 48 | 18 | 18 | 20 |
| 5 / 3 | 64 | 16 | 16 | 18 |
| 20 / 3 | 184 | 26 | 27 | 38 |
| 25 / 5 | 240 | 35 | 35 | 44 |

Over all 40 cases of each variant, rounds against no rounds:

| Variant | Lookups of nodes cut short | Slowest p99, nodes | Slowest p99, value | Reads that found the record |
|---|---|---|---|---|
| Honest | 0 and 0 of 40 000 | 854 ms and 638 ms | 701 ms and 532 ms | 40 000 and 40 000 |
| Slow | 0 and 0 | 5.9 s and 2.5 s | 4.1 s and 0.96 s | 40 000 and 40 000 |
| Gone | 924 and 18 | 10.4 s and 7.9 s | 7.8 s and 0.96 s | 39 966 and 39 975 |

**Results: the testbed.** `testbed-summary.md`, made by
`summarize_testbed.py`, holds every network.

*Lookups of nodes.* These come from publications, joins and refreshes, in
all three parts of a network. With rounds, then without:

| Network | Cut short | Most requests | Duration p99 | Slowest |
|---|---|---|---|---|
| LAN, WAN, loss, both `k` | 0 and 0 | `k` and `k` | at most 531 ms and 91 ms | at most 532 ms and 516 ms |
| `crash`, `k` = 20 | 1 and 0 | 25 and 26 | 7.53 s and 5.03 s | 10.04 s and 5.03 s |
| `crash`, `k` = 25 | 1 and 0 | 31 and 32 | 5.06 s and 5.05 s | 10.01 s and 5.58 s |
| `cpu`, `k` = 20 | 1 and 0 | 26 and 28 | 10.01 s and 5.06 s | 10.06 s and 5.06 s |
| `cpu`, `k` = 25 | 1 and 0 | 30 and 32 | 7.60 s and 5.03 s | 10.01 s and 5.03 s |

Two other kinds of lookup sent more requests than these, still far below
the bound:
- **Reads.** A lookup of a value sent at most 6 to 11 requests, with a
  median of `alpha`.
- **The empty replicas' check before a STORE.** It asks every node in each
  round, and sent up to 33 requests at `k` = 20 and 49 at `k` = 25.

*Publications.* Complete out of 100, with the slowest, rounds and then no
rounds:

| Network | `k` = 20 | `k` = 25 |
|---|---|---|
| LAN | 100, 13 ms; 100, 12 ms | 100, 14 ms; 100, 16 ms |
| WAN Europe | 100, 97 ms; 100, 97 ms | 100, 97 ms; 100, 97 ms |
| WAN Europe, 0.5% loss | 100, 1.08 s; 100, 0.60 s | 100, 0.65 s; 99, 2.58 s |
| `crash` | 95, 12.5 s; 99, 7.1 s | 96, 12.5 s; 96, 7.7 s |
| `cpu` | 97, 12.5 s; 93, 7.1 s | 94, 12.5 s; 96, 7.1 s |

The degraded publications missed replicas as follows:
- **With rounds:** 18 degraded, missing 1 to 5 replicas each (16 of 20,
  19 of 24 and 23 of 26 among them).
- **Without rounds:** 17 degraded, each missing one replica, except one
  that missed two (18 of 20).

Once each publication had returned, the other nodes held as many copies
as it reported stored in 1 515 of the 2 000 rounds, more in 116 and one
fewer in 369, never fewer than that (`testbed-summary.md`, section 4).
That count leaves out the replicas that already held the record, which
the data does not keep, and node-1 did not look in its own storage. The
ids derive from the node names, so the replicas due, the `k` running
nodes closest to each DID, can be computed:
- node-1 is one of them in 356 of the 369 rounds with one copy fewer. In
  the other 13, all with nodes killed, some replicas due held none and no
  other node held one: node-1 may have counted its own copy, which the
  data cannot tell.
- Each replica due but node-1 held a copy in 1 945 rounds: all 800
  without loss or nodes killed, 397 of 400 with loss alone, and 748 of
  800 with nodes killed. In the other 55, 48 of them complete, one or
  more replicas due held none, and in 38 a node beyond them held one.

*Reads right after each publication.* Each row covers 7 400 to 10 600 reads
that asked the network, all of which found the record. This is the time of
`Server::get`: the lookup, then the check of the tree and of the
signature. With rounds, then without, at `k` = 20:

| Network | Median | p99 | Slowest |
|---|---|---|---|
| LAN | 1.7 ms and 1.8 ms | 4.9 ms and 5.0 ms | 15.1 ms and 10.2 ms |
| WAN Europe (round trip 13.6 ms) | 14.6 ms and 14.7 ms | 18.2 ms and 18.3 ms | 44.5 ms and 44.1 ms |
| WAN Europe, 0.5% loss | 14.7 ms and 14.7 ms | 18.7 ms and 18.7 ms | 62.5 ms and 45.6 ms |
| `crash` | 15.3 ms and 15.4 ms | 32.2 ms and 32.7 ms | 2.53 s and 0.53 s |
| `cpu` | 15.4 ms and 15.5 ms | 32.2 ms and 31.4 ms | 2.53 s and 0.53 s |

At `k` = 25 the slowest read under `crash` and `cpu` went from 2.53 s to
58 ms and 36 ms.

*The gateway, 64 reads at once.* Without rounds, at `k` = 20, every read
found its DID:

| Network | All 100 | Each read that asked the network, median and slowest | Most requests waiting | node-10's socket drops |
|---|---|---|---|---|
| LAN | 109 ms | 4.8 ms, 22.9 ms | 116 | 151 |
| WAN Europe | 113 ms | 14.4 ms, 15.4 ms | 147 | 0 |
| WAN Europe, 0.5% loss | 124 ms | 14.3 ms, 15.4 ms | 153 | 0 |
| `crash` | 115 ms | 14.3 ms, 16.3 ms | 144 | 0 |
| `cpu` | 0.80 s (3.00 s with rounds) | 112 ms, 415 ms (2.52 s with rounds) | 198 | 1 152 |

The most requests node-10 kept waiting at one time, with 64 reads at once,
was 108 to 255 with rounds and 116 to 245 without. During the
publications no node kept more than 27 waiting at `k` = 20, nor more than
58 at `k` = 25 without rounds (115 with rounds).

**Reading.**
- **An honest network does no worse without rounds.**
  - Lookups send as many requests as with rounds: `k` for a lookup of
    nodes, `alpha` for most reads.
  - Reads take as long: one round trip and about 1 ms in WAN Europe.
  - With nodes gone, no lookup was cut short (4 with rounds). The
    slowest lookup of nodes took 5.6 s instead of 10 s, the slowest
    publication 7.7 s instead of 12.5 s, and the slowest read 0.53 s
    instead of 2.53 s.
  - The simulation agrees: with one node in ten gone, 18 lookups of nodes
    of 40 000 were cut short, against 924.
- **The bound on requests is far from honest lookups.** Measured lookups
  reached at most 49 of 240 requests, in the empty replicas' check at
  `k` = 25, and at most 44 in the simulation. The 10 s deadline cut short
  no lookup without rounds on the testbed.
- **With nodes gone, a publication takes about 2.05 s even when complete.**
  The empty replicas' check waits its 2 s for the dead nodes in their
  tables. It takes up to 7.7 s when dead nodes are among the `k` closest:
  the lookup of nodes waits for its requests to them to time out, 2.5 s
  each, 5.6 s at most here.
- **Degraded publications: about as many, each missing fewer replicas.** In the
  `crash` and `cpu` networks there were 16 of 400 without rounds and 18
  with rounds. Without rounds each of them missed one replica (once two),
  while with rounds some missed four. The `cpu` network at `k` = 20 had 7
  against 3. Every read still found the record.
- **The replica that did not confirm held the record, in 16 of 17: its
  answer was lost.** An empty replica sends a receipt, then waits up to
  2 s for dead nodes in its check, while the publisher's two resends get
  only receipts within the first half second. Its one answer, at about
  2.05 s, was then sometimes lost to the 0.5% loss, and the STORE timed
  out.
  - All 17 degraded publications without rounds ended 2.53 to 2.59 s
    after they started, or about 5.0 s when their lookup had also waited
    for a dead node.
  - In 16 of them as many nodes held the record as replicas were
    expected. In 15 each replica due held it, in 2 counting node-1's own
    copy, not asked; in the other node-1 had taken node-95, the 21st
    closest, in place of node-89.
  - In the 17th, at 5.0 s under `cpu` at `k` = 25, node-79, a replica
    due, held none right after the publication returned. Whether it
    never had the record or wrote it late, the data cannot tell.
  - With rounds, in 14 of 18 as many nodes held the record as replicas
    were expected. The other 4, at 12.5 s, missed three to five replicas
    after a lookup cut short.
- **No limit on the requests a node keeps waiting is needed.** A gateway
  reading 64 DIDs at once kept at most 245 waiting and found every
  record. Its UDP receive buffer overflowed in both versions (`DESIGN.md`,
  section 13), in 28 of the 40 parts of 16 or 64 reads. Resends do not
  explain why every read still found its DID: in 8 of those parts
  node-10 sent none. A read asks `alpha` nodes at once and ends with the
  first valid record, so it may not have needed the answers lost.
- **How far these numbers hold.**
  - The gateway's total time includes starting 100 processes in its
    container.
  - The signature cache was off, as in every campaign: each read, from
    a local copy too, includes the full ML-DSA-65 verification of the
    record.
  - Which replicas node-1 chose, and which answered, is not in the data:
    a publication's report gives counts only.
  - Both images predate `1ccb034`, which sends the record once more to a
    replica that sent a receipt and no answer. The degraded publications
    above are what it was made for; P1 measures what it changes.
  - The `cpu` condition limits containers on a desktop host, and stopped
    them in 0.1% of their CPU periods. A device of the target class was
    not measured.

## 19. P1. A second STORE after a receipt

**Question.** Since `1ccb034` (ADR 0012) a publication sends the record
once more, as a new request, to a replica that sent a receipt and no
answer. In K1, with 27 of 127 nodes gone, 16 of 400 publications were
`degraded`, 15 of them with the record in place: an empty replica's one
answer, sent after its check of 2 s, was lost. Does the second STORE
remove them, and what does it cost in time and traffic?

**Setup.** `experiments/2026-12-13-publication-retry/` holds the scripts,
the raw data and the tables.
- **Two images**, built by `build.sh` from `6d4d965` (before) and its
  child `1ccb034` (retry), with the lock file of K1. They differ only in
  the retry. `run.sh` checks the revision label of each image and that
  their node binaries differ.
- **The driver of K1**, with its conditions: 127 nodes, `k` = 20 with
  `alpha` = 3 and `k` = 25 with `alpha` = 5, in LAN, WAN Europe, WAN
  Europe with 0.5% loss, the same with 27 nodes killed (`crash`), and the
  same with every container limited to 0.5 CPU (`cpu`). The same 27
  nodes were killed in every `crash` and `cpu` network.
- **On each network** node-1 publishes 100 DIDs. After each publication
  every other live node looks in its own storage, then reads the DID;
  the replicas due that held none are looked at again 5 s later. Then
  node-10 reads the 100 DIDs as a gateway. Unlike K1, every node's
  counters are read around each publication (`--counters`), for its
  traffic.
- **The run** took 71 minutes on 2026-12-13. All 316 steps exited 0, the
  host dropped no datagram, and no node logged an error or a panic. Only
  node-10 dropped datagrams at its UDP receive buffer, in its reads as a
  gateway, in both versions, as in K1.
- **A first attempt**, with the host's backlog at 16384 as in K1,
  stopped in its first publications under `crash`: the host dropped
  4 746 datagrams. Its data is kept in `excluded-backlog/` and counted
  nowhere. A pilot (`crash`, `k` = 20, 20 publications per version) and
  the campaign then ran at 65536 (`testbed/README.md`).

**Results.** `results.md`, made by `summarize.py`, checks every round
and gives every network. Degraded publications of 100, before and then
with the retry:

| Network | `k` = 20 | `k` = 25 |
|---|---|---|
| LAN, WAN Europe, WAN Europe with loss | 0 and 0 | 0 and 0 |
| `crash` | 1 and 0 | 3 and 0 |
| `cpu` | 2 and 0 | 2 and 0 |

Over all ten networks, before and then with the retry:

| | Before | Retry |
|---|---|---|
| Degraded publications | 8 of 1000 | 0 of 1000 |
| Replicas that confirmed | 22 472 of 22 481 | 22 482 of 22 482 |
| Answers "already stored" | 52 | 69 |
| Publication, median / p95 / p99 | 124 ms / 2.11 s / 5.06 s | 125 ms / 2.13 s / 4.68 s |
| Slowest publication | 10.06 s | 10.04 s |
| Mean traffic per publication, all nodes | 896.2 KiB | 896.1 KiB |
| Reads right after, found | 115 200 of 115 200 | 115 200 of 115 200 |

- **The 8 degraded publications** each missed the confirmation of one
  replica, one of them two. In each, every replica due held the record
  when looked at. Six ended 2.53 to 2.60 s after they started, at the
  STORE timeout, and two at about 5.05 s, when their lookup had also
  waited for a dead node.
- **With the retry**, six publications ended 2.55 to 2.60 s after they
  started, all complete, each with one or two answers "already stored":
  what a second STORE gets from a replica that holds the record. Before,
  none of the eight that ended between 2.5 and 2.7 s had one. The nodes
  do not log a second STORE, so how many were sent is not in the data.
- **Copies.** In every publication of both versions as many nodes held
  the record as replicas were expected. In 12 publications before and 11
  with the retry, all complete, 20 of the 23 among the first ten after
  the kill, one or more replicas due held none, also 5 s later: the
  publisher had counted fewer replicas, or its own copy in place of a
  replica due (in 18 of the 23), as in K1.
- **Significance.** Fisher's exact test, 8 of 1000 against 0 of 1000:
  p ≈ 0.008 two-sided (0.004 one-sided); 8 of 400 against 0 of 400 in
  `crash` and `cpu` gives the same.
- **Every gateway read** found its DID in both versions.

**Reading.**
- **The second STORE removes the degraded publications K1 found.** With
  nodes gone, 8 of 400 were degraded before and none with the retry. Each
  of the 8 had its copies in place: the retry changes what the publisher
  reports, not where the record is.
- **It costs nothing measurable.** The mean traffic per publication is
  within 2.5% in every network, in both directions, and the tail of the
  publication times moves either way. A publication that waits for a
  lost answer now ends complete at about 2.55 s, instead of degraded at
  2.53 s. A replica that sent nothing is not asked again, and the
  slowest publication is no slower.
- **How far these numbers hold.**
  - The counts are small: 8 against none. Before had half the degraded
    publications of K1 under the same conditions (8 against 16 of 400).
  - Reading the counters runs `docker exec` in every container around
    each publication, which loads the host. The times compare the two
    versions with each other, not with E1 or K1.
  - The signature cache was off, as in every campaign.
  - The `cpu` condition limits containers on a desktop host. A device of
    the target class was not measured.

## 20. The campaign again on `7053285`

**Question.** The last whole campaign ran on `9faef5c` (2026-11-26, ADR
0007). Since then 80 commits changed how a lookup asks (without rounds,
a contact taken as its id, address and port, bounds in time and
requests), the reassembly, the depth of buckets, the join and the
synchronization at start, the storage (records held on disk beyond the
budget, markers that keep the SHA-256 of an expired record) and the
publication (a second STORE after a receipt). K1 and P1 measured lookups
and publications on that code; the attacks, the outages, the
synchronization and the crashes with records on disk had not run on it.
Do they still give the results of 2026-11-26? And what does the check of
an empty replica at a later position do under attack, which had not run
since `644d205` (sections 1, 10 and 11)?

**Setup.** `experiments/2026-12-13-full-campaign/` holds the scripts, the
raw data and a README.
- **One image**, built by `build.sh` from a clean clone of `7053285` and
  labelled with it; `run_experiments.sh` checks the label.
- **The steps of 2026-11-26**, with the same networks and rounds: E1 to
  E4, A1 to A5 and L1 with every node synchronizing at start, S1, L2 and
  L3, D1.
- **The attacks on a replica restarted empty.** With no node
  synchronizing at start (`up --no-sync`) the replica restarted before a
  rotation is still empty when the rotation and the attack reach it, and
  its check of the later position runs under them, as in the runs of ADR
  0006: A1 (race and burst) at 10 nodes with `k` = 3 in LAN, WAN Europe
  and WAN Trans-Atlantic, and at 127 nodes with `k` = 20 in WAN Europe;
  A4 and A5 at 127 nodes.
- **The checks of the run.** It stops, leaving the network up, on a step
  that fails, a measurement that leaves no data, drops at the host, drops
  at a node's UDP receive buffer while no adversary acts, or swap growth.
  The host's backlog was 65536 (section 19). A pilot with 2 rounds per
  step ran first.
- **The run**, from 17:38 to 21:07 on 2026-12-13, stopped once: with 18
  liars around an empty replica, restarted replicas dropped datagrams at
  their socket (Reading). Liars then counted as an adversary, and the
  attacks on a replica restarted empty ran again from their start,
  followed by the rest. Every step exited 0, the host dropped no
  datagram, and no node logged an error or a panic.

**Results.** Next to those of 2026-11-26:

| | 2026-12-13 | 2026-11-26 |
|---|---|---|
| E1, publications `complete` | 100 of 100 | 100 of 100 |
| E1, reads right after, found | 12 600 of 12 600 | 12 600 of 12 600 |
| E1, publication, median: LAN, Europe, Atlantic | 10.2, 90.0, 420 ms | 9.1, 91.2, 434 ms |
| E1, under 0.5% loss: median, p95, slowest | 198 ms, 1.10 s, 1.29 s | 156 ms, 1.08 s, 1.56 s |
| E2, traffic per publication: LAN, Europe, loss | 622, 642, 637 KiB | 615, 642, 639 KiB |
| E3, checks of first publications `accepted` | 1 587 of 1 587 | 1 589 of 1 589 |
| E4, rotation after a restart, median: LAN, Europe, Atlantic, loss | 3.8, 46.5, 220, 93 ms | 3.8, 46.2, 219, 92 ms |
| E4, traffic per rotation: Europe, loss | 166, 170 KiB | 166, 173 KiB |
| A1 to A3, forged records held or read | none | none |
| A4, A5, restarted replica with the new position | 20 of 20 in every step | 20 of 20 in every step |
| L1, copies under churn, fewest | 19 of 20 (18 of 19 with 13 liars, the owner a replica) | 19 of 20 |
| L2, rounds fully restored by the holders | 25 of 25 | 25 of 25 |
| L3, reads of a forged record | none | none |
| S1, `k` = 20, 0 to 10 liars, restarted replica refilled | 80 of 80 | 80 of 80 |
| S1, `k` = 20, 19 liars | 7 of 20 | 7 of 20 |
| S1, `k` = 3, 2 liars | 17 of 20 | 14 of 20 |
| D1, forged records, copies lost | none | none |

- **Under 0.5% loss** 16 of 40 publications took more than 0.5 s,
  against 10 of 40: Fisher's exact test gives p ≈ 0.23.
- **Across the Atlantic** 3 of 20 rotations took two round trips (292,
  440 and 442 ms), against none; every restarted replica held the new
  position. The step does not record whether the replica was still
  empty when the rotation came, whose check adds a round trip; in A1
  across the Atlantic it was, in 19 of 20 rounds (20 of 20 on
  2026-11-26).
- **S1 with `k` = 3 and 2 liars**: of the 3 restarts empty at observation,
  in 2 the liars were the other two replicas of the key; in 1 an honest
  replica was one of them, and the restarted node did not get the record
  from it (2 of 6 on 2026-11-26).

**Limit of the S1 measurement on `7053285`.** The driver stopped polling
at the first refill or after 35 s. A partial first pass allows a second
pass up to 95 s from the start of synchronization. The driver took the
network counters, switched off the lies, then read the restarted node's
counters and storage again. In round 2 of
[`sync-k3-wan-eu-liars2`](experiments/2026-12-13-full-campaign/full-2/sync-k3-wan-eu-liars2.json.gz)
the network snapshot counted 132 `ListKeys` datagrams while the later
reading of node-10 alone counted 145. The file does not establish whether
node-10 selected node-6, the other responsible node outside the two liars,
or whether its retry finished under the same conditions. The 17/20 and
7/20 above describe the observations in that run. Section 21 measures
recovery through both passes, with the updated S1 driver.

The attacks on a replica restarted empty, in the two runs: in every
race and burst step, at 10 and 127 nodes, the restarted replica was
empty before the rotation and held the owner's new position after it in
20 of 20 rounds, every other replica held the owner's record, every
forged STORE got `InvalidRecord`, and no read returned a forged record.
The liars of A4, 127 nodes, WAN Europe, 20 rounds each,
the two runs and then ADR 0006 (section 10):

| Liars | Rotation, median | Check, mean | Traffic per rotation | Claims not shown |
|---|---|---|---|---|
| 0 | 91, 92 ms (92.5) | 33, 38 ms (45) | 170, 171 KiB (175) | 0 |
| 1 | 86, 92 ms (108) | 39, 41 ms (55) | 177, 177 KiB (182) | 20 |
| 12 | 95, 94 ms (110) | 49, 44 ms (64) | 262, 255 KiB (262) | 240 |
| 13 | 94, 102 ms (110) | 47, 51 ms (64) | 268, 269 KiB (270) | 260 |
| 18 | 112, 111 ms (116) | 75, 53 ms (111) | 306, 306 KiB (310) | 360 |

Every check ended `accepted`, the restarted replica held the new
position 20 of 20 and every other node read it, 2520 of 2520. Under the
spoofed answers of A5, run once: under random ids no claim, under the
ids read on the wire 23 claims not shown (53 on ADR 0006); every check
`accepted`, and the restarted replica held the new position 20 of 20.

**Reading.**
- **The 80 commits changed none of these results.** Each experiment
  gives those of 2026-11-26 within what 20 rounds can tell apart: what a
  publication, a rotation and a read cost, and what an attack achieves.
- **The check of an empty replica at a later position holds under
  attack on the current code.** No forged record, and every restarted
  replica took the new position, with up to 18 liars of 19 and under
  spoofed answers, as on ADR 0006. The check is faster than there (53
  to 75 ms against 111 with 18 liars): each claimed record is fetched as
  soon as it is claimed (`644d205`).
- **Liars make an empty replica fetch at once.** With 18 liars it fetches
  18 records together, about 108 datagrams, which can overflow its
  socket (`DESIGN.md`, section 13). In the first run three of 20
  restarted replicas dropped 6 datagrams each, the step counted 10
  resends, and the slowest rotation took 239 ms; in the second, none.
  No result changed. With 12 or 13 liars nothing was dropped. With the
  synchronization at start the replica is refilled before the rotation,
  and fetches nothing.
- **Drops at the owner in L3** (37 960 datagrams, all at node-1) are the
  testbed's: it takes the owner offline with `docker pause`, and the
  paused node's socket fills (`testbed/README.md`). The reads were those
  of 2026-11-26.
- **How far these numbers hold.** One run per step, two for the attacks
  on a replica restarted empty. Every container shares one desktop host,
  the signature cache was off, and the comparison with ADR 0006 is with
  older code and another day.

## 21. S1 through both passes on `bf87ed7`

**Question.** A pull that ends partial, as it does with any liar among the
neighbours asked, runs a second pass 30 to 35 s later with fresh lists.
On 2026-12-13 the driver stopped polling at the first refill or after
35 s (section 20). Its counts may have missed what the second pass
supplied, and its counters included the second pass in some rounds
only. Does the second pass fill a replica that the first left empty, and
what does a whole pull cost?

**Setup.** [Data and reproduction notes](experiments/2026-12-14-s1/README.md).
The conditions of section 17 were
127 nodes, `k` = 20, WAN Europe, with 0, 1, 5, 10 and 19 liars, then
10 nodes, `k` = 3, WAN Europe, with 0 and 2, 20 rounds each.
- **The driver of `1c93f35`.** It polls the restarted replica every
  100 ms until its pull has ended, up to 100 s, and keeps the time it
  first held the current position. It records each pass with the
  neighbours it asked and how it ended, then which neighbour and which
  pass installed the record held at the end. The counters cover the
  whole pull.
- **The image.** `testbed/run_s1.py` built it from a clean clone of
  `bf87ed7`, the code of `1c93f35` with documentation only.
  `tools/s1_events.py` ran a pilot of 2 rounds per condition
  (`pilot-2/`) from 13:31 to 13:39, then the full series (`full/`)
  from 13:39 to 14:48 on 2026-12-14. Only the full series counts.
- **The host.** The receive backlog was 65536. Every step exited 0, the
  host dropped no datagram, no node dropped one at its socket, and no
  node logged an error or a panic.

**Results.** No restarted replica held a lower position or a record of
another key. Every record held at the end came from a pull, from a
neighbour that does not lie. The values of 2026-12-13 are in brackets.
"Pull over" is the time from when the replica answers again to the
first sample in which its pull had ended.

| Network | Liars | Holds the current position | Time to hold it, median (p95, max) | Pull over, median (max) | Sent per restart | `ListKeys` sent |
|---|---|---|---|---|---|---|
| 127 nodes, `k` = 20 | 0 | 20/20 (20/20) | 64 ms (70, 73) | 64 ms (73), one pass | 109 KiB, 186 datagrams (111 KiB, 188) | 10 (10) |
| 127 nodes, `k` = 20 | 1 | 20/20 (20/20) | 957 ms (978, 1002) | 34.0 s (36.2) | 346 KiB, 520 (244 KiB, 376) | 146 (73) |
| 127 nodes, `k` = 20 | 5 | 20/20 (20/20) | 979 ms (1148, 1158) | 34.8 s (36.4) | 707 KiB, 973 (430 KiB, 594) | 335 (136) |
| 127 nodes, `k` = 20 | 10 | 20/20 (20/20) | 1131 ms (1167, 1170) | 35.7 s (37.0) | 1209 KiB, 1626 (720 KiB, 962) | 650 (325) |
| 127 nodes, `k` = 20 | 19 | 7/20 (7/20) | 1140 ms (1151, 1151), of 7 | 34.7 s (37.1) | 2111 KiB, 2806 (1818 KiB, 2476) | 1154 (1154) |
| 10 nodes, `k` = 3 | 0 | 20/20 (20/20) | 64 ms (71, 76) | 64 ms (76), one pass | 29.5 KiB, 71 (26.6 KiB, 71) | 8 (7) |
| 10 nodes, `k` = 3 | 2 | 11/20 (17/20) | 968 ms (993, 993), of 11 | 34.2 s (36.8) | 475 KiB, 662 (271 KiB, 376) | 267 (134) |

**Reading.**
- **The second pass took no record.** In 99 of the 100 rounds with
  liars the first pass ended partial and a second one ran. It ended
  partial too and took nothing. In the remaining round, with 1 liar, the
  liar was not among the 10 neighbours asked, and the pull completed in
  one pass. Every refilled replica got the current position from the
  first pass, within 1.2 s. None got it after the 35 s at which the
  driver of 2026-12-13 stopped, so in this run that window would have
  given the same counts. The median refill times are within 10 ms of those
  of 2026-12-13.
- **Both passes selected the same neighbours in this run.** In every round with two
  passes it asked the same nodes as the first: 10 at 127 nodes, 6 to 8
  at 10 nodes. The honest ones had already shown what they held, and the
  liars lied again. A second pass can supply a record when a neighbour
  was slow or missing in the first. This run did not exercise that.
- **A whole pull with liars costs 1.4 to 1.8 times what was counted on
  2026-12-13** with 1 to 10 liars at 127 nodes and with 2 at 10 nodes,
  since the second pass asks for every list again. With 19 liars the run
  of 2026-12-13 counted 1154 `ListKeys` in 11 of the 13 restarts that
  stayed empty, 1136 and 1276 in the other two, and 577 in each of the
  7 refilled ones. The old driver did not record where each pass ended.
  Now every round counts it (1154 or 1280 `ListKeys`), about 2.1 MiB.
  Without liars a restart sends what it did on 2026-12-13. Against the
  47 KiB of 2026-11-26 (section 17), the lists and the fetches cost
  about as much, 16 KiB against 20. The lookups of the join send 68
  `FindNode` against 23: since `42aa05c` a join also looks up a random
  id in each bucket further away than its closest neighbour.
- **With 19 liars, 7 of 20 again.** In 2 of the 13 restarts that stayed
  empty, every other replica lied. In the other 11 an honest replica held
  the record (the owner in 3 of them), but none of the 10 neighbours
  asked was one, in either pass: at most one of those 10 did not lie.
  A later republication could restore the record. S1 stopped before it.
- **With `k` = 3 and 2 liars, 11 of 20 against 17.**
  - In 8 restarts both other responsible replicas lied. On 2026-12-13
    the corresponding count was 2. That driver did not sample all holders
    before the restart. We reconstructed the responsible set from each
    DID and the node ids, assuming all three copies were current after
    each complete rotation.
  - With another honest holder the replica refilled 11 times in 12,
    against 17 in 18 under that assumption. The difference in the overall
    counts is consistent with the mix of replica sets in the two runs.
  - [Exact enumeration](experiments/2026-12-14-s1/coverage.py) gives a
    mean probability of 28.125% that both other replicas lie, or 5.625
    rounds in 20. The driver rotates the restarted replica, so the
    probabilities vary by round. The chance of 8 or more in 20 is
    16.00%, that of 2 or fewer 4.21%.
  - In the remaining round node-10 asked 6 of the 9 other nodes, the
    same in both passes, and node-7, the honest replica, was not among
    them (round 8). The node selected 6 to 8 neighbours with two liars
    and 6 to 9 without. The trace does not show the entire routing table.
    Open (section 17).
- **How far these numbers hold.** One run of 20 rounds per condition, on
  one desktop host, with the signature cache off. The calculation assumes
  independent uniform DID keys, the ten fixed node ids and three current
  responsible replicas before each restart.

### Follow-up on loopback

Two checks on the protocol of `df60a92` isolate the questions left by
S1. They contribute no rounds to the table above.

- **A holder temporarily unavailable.** A listening replica knew one
  holder. Its first list request and all copies went unanswered. The
  first pass ended partial with no record. The holder began serving on
  the same address with its record already in storage. The maintenance
  probe restored the contact. The replica still held nothing until the
  second pass fetched the exact record from that holder. The first test
  used the real retry delay and finished in 35.18 s. The regression test
  advances Tokio time only after the probe succeeds. This checks recovery
  when the contact becomes healthy before the retry.
- **The neighbours of node-10.** In two series of 20 joins on Linux,
  the other nine nodes were honest and reachable on distinct loopback
  addresses. They held no records. With the ten S1 ids, `k = 3` and
  seeds 1, 2 and 3, node-10 selected every healthy primary contact in
  its table, six or seven per join. In all 40 joins node-7 was absent
  even from the replacement list. Giving node-10 all nine addresses as
  seeds selected all nine in both controls.

The bucket containing node-10 had depth one in all 40 joins. Node-7
shares that first bit with node-10. The three closest other nodes to
node-10 are 3, 4 and 1. Once the lookup of its own id ends, the join
refreshes buckets outside its own, so it makes no further lookup targeted
inside that half of the id space. This explains how discovery can miss
node-7. The original round 8 recorded only the selected neighbours, so
we cannot reconstruct its exact table. The loopback check starts peers
sequentially and stops node-10 cleanly between joins.

**Does repeating bootstrap help?** The extended loopback check starts
node-10 with the same 32-byte id and an empty routing table on each
trial. After its first pull ends it calls `bootstrap` twice more with
seeds 1, 2 and 3. A separate fresh start per trial tries a single extra
node lookup instead. Its target shares the prefix of the local bucket,
flips the next bit of the joining node's id and takes the remaining
bits from a digest of the trial number. It needs no information about
node-7. The lookup is confined to the test.

One run of [the check](tests/s1_join.rs), 20 starts per group. Contacts
are the sum of healthy contacts across all starts after each step.
Traffic counts just what node-10 sent in that step, including the pull
in the initial join. The other nine nodes stay up between trials.

| Group and step | Healthy contacts / 20 | Node-7 healthy | Datagrams sent | Bytes sent |
|---|---:|---:|---:|---:|
| Repeated bootstrap, initial join | 130 / 20 | 0/20 | 380 | 26350 |
| Second bootstrap | 137 / 20 | 0/20 | 237 | 18225 |
| Third bootstrap | 139 / 20 | 0/20 | 253 | 19585 |
| Local lookup, initial join | 126 / 20 | 0/20 | 372 | 25794 |
| One lookup in the other half of the local bucket | 156 / 20 | 13/20 | 90 | 7650 |

Neither extra bootstrap sent a ListKeys request. The synchronization
trace stayed unchanged. The local lookup raised the mean contact count
from 6.3 to 7.8. In these trials every time node-7 was registered it
was healthy. Refresh targets vary between runs. This comparison measures
discovery in one topology with no records. Whether an extra lookup
before the first pull improves recovery remains open.

```sh
cargo test --features testbed --lib a_holder_back_after_a_timeout
cargo test --features testbed --test s1_join -- --nocapture
```

### Routing table and join refresh, 15 December

The [offline comparison](experiments/2026-12-15-routing/README.md)
ran the node crawl on 32 sets of ids for each network size from 10
to 10,000. It varied the table and the refresh at the end of the join.
A refresh by common prefix length (CPL) searches each distance band
farther than the closest known contact, including bands inside the
local bucket. The model counts which holders a pull would ask.
All peers answer. No record is transferred.

With the current table and one uniformly chosen current copy among
the other replicas, changing only the refresh raised coverage from
92.27% to 98.71% at `k = 3` and from 89.98% to 98.03% at `k = 5`.
Mean join traffic rose by 19% and 35%. Fixed and progressively split
CPL tables kept fewer contacts and had slightly lower single-copy
coverage. They did slightly better when every copy was current.

At `k = 20`, all four policies chose the same ten neighbours on each
of 1,280 restarts. Single-copy coverage was 40.75%. With all copies
current it was 99.83%. Mean join traffic rose from 112 to 251 KiB
with the CPL refresh on the current table. These bytes count requests
and answers up to the start of the pull. The next comparison for that
setting should vary which neighbours the pull asks. For smaller k,
test the CPL refresh before the first pull on live nodes.

### Stable network before restart, 16 December

The [127-node baseline](experiments/2026-12-16-baseline/README.md)
used WAN Europe, k = 20 and alpha = 3. Each node published one DID
and read all 127. All 16,129 GETs returned the expected record.
The 13,589 remote reads averaged 15.46 ms (p95 15.8 ms), including
15.35 ms in the lookup and 3.016 requests on average. The 2,540 local
reads averaged 0.45 ms. Before and after the reads, all 2,540 expected
replicas held the published version and no other node held a copy.
There were no restarts or rotations.

### Empty restarts, 16 December

The [restart experiment](experiments/2026-12-16-restart/README.md)
started with fresh DIDs and all 2,540 expected replicas on 127 nodes.
Each node in turn restarted with its original ID and empty storage,
then read every DID. All 16,129 reads matched. Remote GET averaged
15.70 ms and 3.50 requests immediately after restart. Each startup
pull ended in one pass. Among the expected copies, 2,531 arrived
through the pull and nine through STORE.

After all restarts the network also held 743 copies outside the
global top 20, including 339 supplied by earlier extra holders.
Another sweep with four readers left seven further copies via STORE.
There were no rotations. Experiment 2B below tests extra copies after
a rotation on a fresh network.

In a separate 154-node control, none of a restarting replica's 20
nearest neighbours held its DID. The pull finished with no keys.
Given the DID, two remote GETs returned it in 15.2 and 14.7 ms with
three requests each. Neither installed it locally.

### 2B. Extra copies after rotation, 16 December

The [instrumented run](experiments/2026-12-16-rotation/README.md)
kept 63 owners up and restarted 64 other nodes in turn. All 114
extra copies came through startup synchronization. The sender counted
7 to 19 closer nodes where the global count was 20 to 32. The receiver
already knew at least 20 in 30 cases.

All 1,260 intended copies reached V1. All 114 extras stayed at V0,
even after owner republication. The first read sweep after rotation
returned V0 locally on all 114 extras and remotely on 3 of 6,627
network reads. Explicit repair using the expected public key hash
updated 41/41 copies. A push from the extra holder updated 36/36.
One of 37 untreated copies received V1 via STORE during that window.
The daily timer and expiry were outside this test.

### Welcome placement after counting the sender, 16 December

The [2B rerun](experiments/2026-12-16-rotation/welcome/README.md)
compared the two welcome rules using the same contacts at each decision.
The old rule would have sent five records to nodes ranked 21st to 24th.
The new rule skipped all five because the sender already knew 20 closer
nodes including itself. The UDP regression separately verifies delivery
at rank 20. All 1,260 intended copies were restored. The 130 additional
copies came through ListKeys and were still at V0 after owner republication.

### 2C. Receiver lookups before fetching, 17 December

The [diagnostic build and replay](experiments/2026-12-17-listkeys/README.md)
ran a node lookup for every distinct key without enforcing the decision.
The 64 restarted nodes recovered all 646 intended copies they had lost.
No other key was offered in this run. All 1,260 placements were present
and all 8,001 reads after rotation returned V1. The lookups averaged
330 ms and 202 outgoing FindNode datagrams per restart.

On fresh restarts using the 812 archived receiver/key pairs from the
welcome rerun, the lookup would keep all 682 intended copies and reject
all 130 extras. A separate interrupted replay with an unavailable node
hit both synchronization deadlines. A serial lookup batch ahead of all
fetches can exhaust the time available to recover records.

### 2D. Receiver verification under a time budget, 17 December

The [60 diagnostic restarts](experiments/2026-12-17-budget/README.md)
compared normal fetching with serial, three concurrent and locally
prefiltered concurrent lookups. All finished in one pass. Each lookup
had 350 ms within a shared two-second budget. The hybrid check averaged
144 ms with healthy peers and 1,354 ms when an owner was paused after
listing. Under silence it identified all three extra offers but timed
out for 62 of 65 intended placements. All records were still fetched.
Requiring a positive decision would sacrifice availability in this case.

### 2E. A closer peer leaves after join, 17 December

In [48 boundary probes](experiments/2026-12-17-churn/README.md) every
lookup correctly excluded the receiver with all nodes up. When a closer
peer left, local counting would have excluded 12 of 16 newly intended
placements. All 24 departure lookups timed out. Preserving candidates
on timeout would keep the 16 intended placements and allow eight extras.
This replay measured decisions only, with no documents published.

### 2F. Readiness during synchronization, 17 December

Across [36 empty restarts](experiments/2026-12-17-readiness/README.md)
the first remote GET after bootstrap succeeded before all intended
records were present. With the experimental parallel filter enabled,
mean times from container start to a PONG, remote GET completion and
full expected placement were 234, 422 and 629 ms. With one owner paused
before restart they were 226, 2,891 and 4,263 ms. Most of the wait for
the remote GET was in bootstrap. All passes completed without a retry.

### 2G. Second-pass delay and contact recovery, 17 December

In [180 real-time loopback trials](experiments/2026-12-17-retry/README.md)
one of ten contacts held the only record and missed the first pass.
For equal numbers of returns 2, 5, 10, 15, 25 and 40 seconds after that
pass, retrying after 5–10, 10–15 and 30–35 seconds recovered 14, 20
and 40 records out of 60 respectively. Only the current window covered
returns after 10 or 15 seconds. No window covered the last two cases.
All second passes reported complete, including 106 that asked only
the nine healthy contacts without the record. These are controlled
outage scenarios, not a population estimate.

### 2B repeated with the receiver check enabled, 17 December

The [production check on 127 nodes](experiments/2026-12-17-placement/README.md)
averaged 126 ms over 64 restarts. All 638 expected offers were installed.
All 1,260 placements held V1 after rotation and all 8,001 subsequent
reads returned V1. This run received no extra offers. In a separate
controlled test, a holder listed V0 to rank 21. With the check disabled
that receiver installed V0 and served it after the 20 closest holders
had V1. With the check enabled it skipped the extra copy and read V1.

### B1. Bootstrap stages, 18 December

In [50 empty restarts on 127 nodes](experiments/2026-12-18-bootstrap/README.md)
outgoing seed PINGs averaged 28.8 ms in the healthy group.
The first reverse PONG arrived 224 ms after the container start command.
Bootstrap itself averaged 202 ms with all peers up. Three restarts
spent two successive 2.5 s deadlines on the same paused peer in different
stages. All 50 first remote reads succeeded. All 510 expected placements
were recovered with paused peers released after bootstrap.

### B2. Why a join can wait twice, 18 December

[Five controlled loopback cases](experiments/2026-12-18-b2/README.md)
reproduced all three B1 double-timeout paths. A failed seed PING left
no registered contact. A failed FindNode to an unknown peer stayed
local to that lookup. A subsequent lookup could accept the same address
again. Pre-registering the peer activated backoff and avoided the second
wait. When the seed returned just after its PING timed out, the second
request recovered it among the 20 closest responders.

### B3. Reads during bootstrap and late contacts, 18 December

In [30 loopback starts and 30 late-contact trials](experiments/2026-12-18-b3/README.md)
the first GET succeeded before bootstrap returned in 12 of 15 early
starts. The three misses used an isolated first seed. Retrying after
bootstrap recovered all three. All 15 paired reads started after
bootstrap succeeded. The receiver peaked at 52 pending RPCs with early
reads and 53 with deferred reads.

With one late holder, a complete startup pass could list zero keys.
After contact, 12 receivers could read the document remotely but still
lacked their local replica. Triggering republication filled all 12.
The hourly and daily intervals were bypassed for these tests.

### B4. Reading alongside a background bootstrap, 18 December

In [30 paired loopback trials](experiments/2026-12-18-b4/README.md)
24 reads completed successfully before join. An isolated first seed
caused six provisional misses. One retry after join recovered all six.
Both modes reached 51 pending RPCs. Mean total UDP payload was 100,590
bytes when waiting and 99,561 with background bootstrap. The isolated
group used 1,964 more GET bytes per start on average with retries.
Bootstrap could still take five seconds while the document was available
within milliseconds.

### B4 follow-up. Unavailable seeds and concurrent GETs, 18 December

Across [231 loopback starts](experiments/2026-12-18-b4-checks/README.md)
all 5,562 application reads succeeded, including 255 provisional misses
recovered after join. Separate diagnostic GETs without live contacts
returned None. With all seeds initially unavailable, maintenance rejoined
the network in all six trials where one seed returned. In a separate
32-call comparison, the receiver dropped datagrams in 16 of 30
background starts and 3 of 30 inline starts. With four application
GETs active at a time there were no drops in either group. This limit
was applied only in the experiment. WAN validation remains pending.

### B4. Server admission and retry, 18 December

The [production API comparison](experiments/2026-12-18-b4-production/README.md)
ran 108 loopback starts with the default four active GETs in both modes.
All 1,626 initial reads with a route succeeded. In background mode 507
of 813 finished before join. With one silent seed the last of 16 reads
finished in 28 ms on average, compared with 4,215 ms waiting for join.
No receiver socket drops were recorded. With no reachable seed all 192
initial reads returned None. All 96 new reads after recovery succeeded.

A [repeat with the configuration API](experiments/2026-12-18-b4-production/README.md#configuration-refactor-check)
matched all read and recovery outcomes across another 108 starts. The
background group completed 491 of 813 connected reads before join.
Peak pending RPCs reached 61. No receiver socket drops were recorded.

## 22. Summary

**Startup studies, 15–17 December.** Each study below used different
inputs. The times refer to different parts of startup.

| Study | Finding |
|---|---|
| Routing and baseline | At `k = 20`, four simulated policies selected the same neighbours. The stable Docker network resolved all 16,129 reads. |
| Empty restarts and 2B | All 2,540 expected copies returned, with 743 extras. In the separate Welcome rerun, all 130 extras still held V0 after rotation. |
| 2C–2E | Network lookups classified all 812 replayed pairs correctly in 2C. Three parallel checks averaged 151 ms per healthy batch in 2D. In 2E a local veto would have lost 12 of 16 newly required placements. |
| 2F | In all 36 restarts the remote GET succeeded before local alignment. With the experimental filter and healthy peers, mean times from container start were 234 ms to PONG, 422 ms to GET completion and 629 ms to alignment. |
| 2G | The existing 30–35 s retry recovered 40/60 records in the controlled outage grid. All 106 misses across the three windows still reported a complete second pass. |
| Production check | Mean time from container start to observed completion was 712 ms, including 126 ms of placement checking. No extra keys were offered. A separate controlled rotation showed the benefit of rejecting rank 21. |

**Historical campaigns.** Validated on the code of ADR 0006, again with the synchronization at
start of ADR 0007, once more on `7053285` (section 20), and S1 again on
`bf87ed7` (section 21):
- **Publication and availability.** 100 first publications in a network of
  127 nodes (`k` = 20), in LAN, WAN Europe, WAN Trans-Atlantic and WAN Europe
  with 0.5% loss: 99 `complete` and one `degraded` under loss (a replica of
  20 did not answer in time), and all 12,600 reads right after found the
  record; on ADR 0007 100 `complete`. Latency as with ADR 0005; traffic 1.5%
  higher (about 640 KiB per publication), reads 4 to 9% higher, for a record
  one fragment longer.
- **Rotation.** A replica restarted empty gets the new position 120 times of
  120. A rotation is 15% faster than with ADR 0005 on WAN and sends as much
  (172 KiB, 30% less than `main`). On ADR 0007 the restarted replica has
  taken the position before from its neighbours when the rotation comes,
  and a rotation takes half as long on WAN (46 ms in Europe, 219 ms across
  the Atlantic).
- **Synchronization at start** (S1, before receiver verification). A replica
  refilled in about 65 ms in WAN Europe. At 127 nodes this cost about
  47 KiB in all on 2026-11-26 and about 110 KiB since the join's lookups of
  `42aa05c`. Neighbours that lie in `ListKeys` made no replica write a
  wrong record in 140 rounds, then in 140 more observed through both
  passes (section 21). A liar delays the refill by about 0.9 s. The second
  pass, 30 to 35 s after a partial first one, asked the same neighbours
  and took no record. With 1 to 10 liars the whole pull sends 1.4 to 1.8
  times what was counted on 2026-12-13, when the driver stopped at the
  first refill.
- **Forged records.** None stored in 160 rounds of race, burst and
  persistent attacks at 10 and 127 nodes, nor in 40 rounds of a forged
  position 1 right after position 0: every forged STORE that got an answer
  got `InvalidRecord`, without a network check.
- **Liars and spoofed answers.** Up to 18 liars of 19 replicas, and spoofed
  answers under the ids read on the wire, blocked no publication and no
  filling of a restarted replica. A liar costs a fetch of about 7 KiB. On
  ADR 0007 they met only the checks of first publications, every one of
  which stored 20 replicas.
- **Replicas lost with the owner offline.** The holders refill every empty
  replica down to 4 holders left; with every replica lost the copies wait for
  the owner. On ADR 0007 the lost replicas refill themselves as they come
  back, before any republication, and under churn the copies stay at 19 or
  20 of 20 (L1). With records on disk a crash loses no copy, and a restarted
  replica sends its records to nobody until it has joined: every read gets
  the current position (D1).
- **Readers in the worst case**, with the owner offline, replicas lost and a
  persistent attacker: no forged record stored or read, every first
  publication complete, every reader served while a holder remains.
- **Lookups within their bounds** (K1, ADR 0008). Lookups without rounds
  send as many requests as with rounds and read as fast: one round trip
  and about 1 ms in WAN Europe. With 27 of 127 nodes gone, no lookup was
  cut short (4 with rounds), and the slowest read took 0.53 s instead of
  2.53 s. No honest lookup came near the bound on requests: at most 49
  of 240, and 44 in a simulation of up to 10 000 nodes.
- **A second STORE after a receipt** (P1, ADR 0012). With 27 of 127
  nodes gone, no publication of 400 was `degraded`, against 8 without
  it, each of which had its copies in place: p ≈ 0.008 over all 1000
  of each version. Traffic and latency did not change.
- **The campaign again on `7053285`** (section 20). Every experiment gave
  the results of 2026-11-26, 80 commits later. The check of an empty
  replica at a later position ran under attack for the first time since
  `644d205`: no forged record, and every restarted replica took the new
  position, with up to 18 liars of 19 and under spoofed answers.

Measured costs and limits:
- **A replica that restarts empty without a rotation** stayed empty until a
  republication on ADR 0006: its neighbours do not notice a node that comes
  back within a second. On ADR 0007 it holds its records again within the
  3 s of A2, in every round.
- **Neighbours that all lie in `ListKeys`** keep a restarted replica empty
  until a republication: 13 of 20 restarts with 19 liars at `k` = 20.
- **A node's table right after its join** (S1): with `k` = 3 a restarted
  node knew 4 or 5 of 9 nodes and asked only those, and 2 of 20 restarts
  missed an honest replica. Since `42aa05c` a join looks up a random id
  in each bucket further away than its closest neighbour, as Kademlia's;
  on 2026-12-13 1 of 20 restarts was still empty at observation with an
  honest responsible node, and on 2026-12-14, through both passes, 1 of
  20 again. With two liars it asked 6 to 8 of the 9 others, the same in
  both passes, and in that round not the honest replica. The cause
  remains open (sections 20 and 21).
- **Liars around an empty replica** make its check fetch up to `k − 1`
  records at once, about 108 datagrams with 18 liars, which can overflow
  its socket: in one of two runs three of 20 restarted replicas dropped
  6 datagrams each, with 10 resends and a rotation of up to 239 ms
  (section 20). Every result was still right.
- **An attacker that reads the traffic** can answer for other nodes, with the
  power of a liar: it can hide a higher record from an empty replica, not
  refuse the current one.
- **Traffic of a first publication**: about 640 KiB at `k` = 20, 70% of it in
  the answers to the replicas' checks.
- **Tail under loss**: publications of 0.7 to 2.5 s in the slowest rounds
  under 0.5% loss.
- **Publications with nodes gone** (K1): about 2.05 s even when
  complete, since the empty replicas' check waits its 2 s for dead
  nodes, and up to 7.7 s when dead nodes are among the `k` closest. 16
  of 400 were `degraded`, each missing one replica (once two). That
  replica held the record in 15 of them: its answer, sent once after an
  empty replica's check of 2 s, was lost. In the other, node-79 held no
  copy when it was looked at. Since `1ccb034` a publication sends the
  record once more to such a replica: none of 400 was degraded (P1).
- **A gateway reading 64 DIDs at once** (K1) overflows its UDP receive
  buffer, in both versions. Every read still found its DID, also where
  the gateway sent no resend; the slowest took 24 ms, and 415 ms with
  containers limited to 0.5 CPU (`DESIGN.md`, section 13).
- **Memory and writes** (R1): a whole node takes about 6.2 MiB with no
  record and 8 MiB with the records of DIDs only; a replica of 20 records on
  disk writes 4 KiB a day, against 3.75 MiB before `f183e76`; a round of
  republication costs about 167 KiB per record in the network, once a day
  instead of every hour.

## 23. How to reproduce

Host limits, once per boot:

```bash
sudo sysctl -w net.ipv4.neigh.default.gc_thresh1=4096 net.ipv4.neigh.default.gc_thresh2=16384 net.ipv4.neigh.default.gc_thresh3=32768
sudo sysctl -w net.core.netdev_max_backlog=16384
```

P1 reads every node's counters around each publication and needs a
backlog of 65536 (`testbed/README.md`). So do the campaign of 2026-12-13
and S1 on `bf87ed7`, whose runners require that exact value, the pilot
included:

```bash
sudo sysctl -w net.core.netdev_max_backlog=65536
```

The images, from commit `b4b8ef0`, and for D1 from `9e9b72e`, which adds
`--data-dir` to the testbed (the first run), or from `03336ab`, its fix:

```bash
testbed/testbed.py build --tag auth-kademlia-testbed:adr0006
testbed/testbed.py build --tag auth-kademlia-testbed:adr0006-data
```

Every experiment, one network at a time, as run on 2026-11-23:

```bash
experiments/2026-11-23-adr0006/run_experiments.sh all   # or: compare, attacks, outage
experiments/2026-11-23-adr0006/run_data_dir.sh
```

And on ADR 0007, as run on 2026-11-26, D1 and S1 included, with the image
built from a clean copy of `9faef5c`:

```bash
git archive 9faef5c | tar -x -C <clean dir>
testbed/testbed.py build --tag auth-kademlia-testbed:adr0007 --context <clean dir>
experiments/2026-11-26-adr0007/run_experiments.sh all   # or: compare, attacks, sync, outage, data
```

L3 is analysed with the two scripts of the 2026-11-11 campaign:

```bash
python3 experiments/2026-11-11-owner-outage/reads/check_forged.py <run>.json <attacker-log>.txt
python3 experiments/2026-11-11-owner-outage/reads/digest_reads.py <run>.json
```

R1 needs neither Docker nor the host limits; its work directory holds the
copies of the repository, the builds and the data directories, and `OUT`,
a new folder, the results:

```bash
OUT=<new folder> experiments/2026-11-25-memory-and-writes/run.sh <work dir outside the repository>
```

The comparisons of 2026-11-11 are reproduced as their own README files say:
`experiments/2026-11-11-adr0005/` and `experiments/2026-11-11-owner-outage/`.
So is K1: `experiments/2026-12-04-lookup-bounds/README.md` builds its
two images, runs the simulation and the campaign (about 1 hour), and
makes the tables. The campaign refuses a folder that is not empty:

```bash
OUT=<new folder> experiments/2026-12-04-lookup-bounds/run_experiments.sh
python3 experiments/2026-12-04-lookup-bounds/summarize_testbed.py <new folder>
```

P1 builds its two images, runs a short pilot or the campaign (about 71
minutes) with the driver of K1, and makes the tables. The data in the
repository is compressed; both scripts read it as it is:

```bash
bash experiments/2026-12-13-publication-retry/build.sh
OUT=<new folder> bash experiments/2026-12-13-publication-retry/run.sh full   # or: pilot
python3 experiments/2026-12-13-publication-retry/summarize.py <new folder>   # --pilot for a pilot
python3 experiments/2026-12-04-lookup-bounds/summarize_testbed.py <new folder>
```

The campaign of 2026-12-13 builds its image from a clean clone of
`7053285`, then runs a pilot and every step, the whole in about three and
a half hours; its README says how the run stopped once and went on:

```bash
bash experiments/2026-12-13-full-campaign/build.sh
OUT=<new folder> experiments/2026-12-13-full-campaign/run_experiments.sh pilot
OUT=<new folder> experiments/2026-12-13-full-campaign/run_experiments.sh   # or some of: compare attacks check sync outage data
```

S1 through both passes (section 21) builds the commit checked out and runs
only the `sync` step, first as a pilot. On `bf87ed7` use the
[original runner](experiments/2026-12-14-s1/README.md). From `0e47b1f`
the wrapper below also writes one JSON event per run. Use a new directory
for each attempt and review the pilot before the full series.

```bash
python3 tools/s1_events.py <new folder>          # pilot, 2 rounds per condition
python3 tools/s1_events.py <new folder> --full   # 20 rounds per condition
```

One step by hand, for example E1 on WAN Europe:

```bash
testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --image auth-kademlia-testbed:adr0006 --no-build
testbed/measure.py publish --rounds 20
testbed/testbed.py down
```

Each run writes its rounds to `testbed/.generated/` (not in the repository).
