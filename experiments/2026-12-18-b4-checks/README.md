# B4 follow-up · Unavailable seeds and concurrent reads

The [checks](checks.gz) and [concurrency comparison](contrast.gz)
extend [B4](../2026-12-18-b4/README.md) at commit `6b3e7b0`. The
[summary](summary.json) groups results by condition, wait or background
bootstrap, repeated or distinct DID and number of reads. The
[manifest](manifest.txt) records source revision, Rust compiler, platform,
default socket receive buffer and input hashes. These are local Linux
tests. The Docker WAN campaign remains outstanding.

## Findings

All 5,562 application calls in 231 starts returned the expected signed
bytes, including 255 early misses recovered by a single retry. Those
misses occurred only when the first seed was isolated. The total excludes
the 15 direct diagnostic calls while isolated, which all returned None.
No receiver installed a local copy. No RPC remained pending after stop.

With all seeds down, the initial bootstrap returned zero peers after
about 2.5 seconds and synchronization had not started. Maintenance had
three pings pending at bootstrap return. In the six return trials the
node rejoined without another application bootstrap. The driver started
new GETs after synchronization at 10.03–15.02 seconds from launch.
All 96 reads succeeded. While two seeds stayed silent, the third started
serving about four seconds after launch. These timings include the wait
for synchronization and do not locate the earliest usable contact.

With one silent seed, mean time to the last of 16 distinct reads was
18.15 ms in background mode and 3,364.08 ms after waiting for bootstrap.
The main matrix recorded 78 dropped datagrams in the slow-seed group.
The separate healthy comparison below showed that packet loss could
also occur with all peers up, even after waiting for bootstrap.

## Method

The B3 parent serves 126 peer sockets on distinct loopback IPs. Each
fresh reader process hosts one server with an empty store, k = 20,
alpha = 3 and the ordinary 2,500 ms RPC timeout. It runs on a
single-thread Tokio runtime. Each of 32 signed test DIDs starts at the
20 closest peers. Neither seed 1 nor any of the three receivers
(node-13, node-105 and node-67) is among the intended holders.
All runs use the same set of records. The repeated-DID cases issue
independent reads for the same key without sharing results.

The inline control waits for the bootstrap result. The experimental
host runs bootstrap in a separate task, wakes once a live contact
appears and shares one completion notification across all callers.
Each early miss waits for a successful bootstrap and retries once.
The server's read path and its routing, maintenance, recovery and sync
policies remain unchanged. No kernel settings were changed.

### Main matrix, 108 starts

Each receiver runs both activation policies in alternating order.

* Healthy, one seed delayed by 300 ms, and one isolated first seed
  with two connected seeds delayed by 300 ms each use 1, 4, 16 or 32
  distinct DIDs, plus 32 calls to one DID.
* One silent seed uses 16 different DIDs.
* With all three seeds silent, the fixture records the result of one
  direct GET after bootstrap returns. It checks the absence of contacts,
  pending calls and synchronization state, then observes another 1.5 s.
  There is no burst of remote GETs when no peer is known.
* The return case starts identically. Seed 1 begins serving four seconds
  after the first datagram and discards queued packets. The other seeds
  remain silent. The fixture lets ordinary maintenance reconnect and
  waits for sync to finish before issuing 16 new GETs. It does not
  automatically replay the original isolated read. The first result
  time includes this deliberate wait.

### Concurrency comparison, 123 starts

In a healthy network, each receiver repeats the four combinations of
inline/background bootstrap and unrestricted/four concurrent GETs
five times per DID pattern. Order alternates. All 32 calls are
submitted together. An application semaphore has 32 or four permits
and releases each permit when the GET returns. These limits apply to
the application and leave the DHT lookup parameter alpha unchanged.
Elapsed times include queueing. Three extra shutdown controls stop
the node about 100 ms after a failed bootstrap while maintenance pings
are pending.

| Mode, 32 calls | Runs with socket drops | Datagrams dropped | Max pending RPCs | Median last result (ms) | Max last result (ms) |
|---|---:|---:|---:|---:|---:|
| Wait, unrestricted | 3/30 | 271 | 106 | 34.56 | 45.82 |
| Wait, four active | 0/30 | 0 | 52 | 31.21 | 39.13 |
| Background, unrestricted | 16/30 | 402 | 104 | 25.41 | 508.47 |
| Background, four active | 0/30 | 0 | 62 | 23.89 | 42.03 |

The observer reads the receiving UDP socket's Linux drop counter from
/proc/self/net/udp. The counter alone does not identify which messages
were lost. No inference about loss on the WAN or firmware follows from
these measurements. Four is a candidate for further tests. This is
neither a search for the optimal limit nor a guarantee against loss.
In background mode mean payload per 32-call burst fell from 811.85 to
701.10 KiB with four permits. Maximum process RSS was 11,376 versus
10,892 KiB. These values include the Linux runtime and harness.

The raw probes timestamp each call in microseconds from just before
bootstrap. Times in the summary are milliseconds. Sender counters add
the payloads of datagrams across all peers including responses and
resends. The receiver's process RSS and high-water mark are in KiB.
The peak RPC count includes non-GET traffic. A 100 ms drain follows
the workload. Shutdown is timed separately. All peers use real UDP.
The isolation controls inspect raw GET, which returns no value in an
empty disconnected node. No public API exposes a new result type.

## Reproduction and regression checks

Run from the root with the B3 and B4 fixtures present. A fresh directory
receives the archived source, build, logs, manifest and measurements.
Each fixture must finish before the next build replaces its child binary.
The first attempt at the main matrix stopped when a concurrent rebuild
replaced the executable. Its incomplete traces were discarded. The
archived main matrix comes from a clean rerun. The comparison completed
separately. The runner now serializes the builds.

```sh
d=experiments/2026-12-18-b4-checks
python3 "$d/evaluate.py" "$d" | diff - "$d/summary.json"
bash "$d/run.sh" /tmp/b4-base 6b3e7b0
```

For another compatible revision use a different output directory and
pass its commit as the second argument. Check Cargo.lock compatibility
and compare the manifests. For each workload compare wait with
background at the same concurrency, then open with four at the same
activation policy. For revision comparisons hold both choices fixed.
Keep trial, receiver and DID pattern paired. Check missing or wrong
results, retries, incomplete sync, pending RPCs after stop, socket drops,
time to last result and traffic. The evaluator checks the matrix and
invariants and reports observed outcomes. Timing noise and random
refresh targets make exact timing equality unsuitable across runs.
