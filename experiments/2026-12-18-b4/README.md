# B4 · First remote read while bootstrap runs in the background

18 December 2026. [Raw traces](trace.jsonl) and [summary](summary.json).
This experiment reuses the [B3](../2026-12-18-b3/README.md) availability
fixture on `6b3e7b0`. It changes only the disposable test build.
The production API, bootstrap phases, 2,500 ms RPC deadline, GET rules
and synchronization are unchanged.

## Results

Mean milliseconds from launch of bootstrap to the first valid document,
including any retry. Each row represents six pairs.

| Condition | Wait | Background | Valid before join | Successful retries |
|---|---:|---:|---:|---:|
| Healthy | 13.58 | 2.98 | 6/6 | 0 needed |
| Seed delayed by 300 ms | 314.75 | 2.54 | 6/6 | 0 needed |
| Silent seed | 3345.43 | 2.46 | 6/6 | 0 needed |
| Silent near peer | 2512.54 | 3.52 | 6/6 | 0 needed |
| First seed isolated | 314.67 | 314.80 | 0/6 | 6/6 |

All 60 reads eventually returned the expected document. Waiting had
zero initial misses. In background mode the first attempt missed only
in the six isolated cases. Median time to the first valid document
across this mix fell from 317.17 to 3.19 ms. Bootstrap itself averaged
1298 ms inline and 1381 ms in the background. In one pair with a silent
near peer, node-30 took 2514 ms inline and 5008 ms in the background.
The traces do not establish why. Each bootstrap returned 20 contacts.

| Across 30 starts per mode | Wait | Background |
|---|---:|---:|
| Mean UDP payload per start, bytes | 100590 | 99561 |
| Mean GET traffic, bytes | 23394 | 23229 |
| Mean FindValue request datagrams | 4.57 | 4.70 |
| Mean datagrams, all senders | 178.8 | 177.7 |
| Mean / maximum pending RPC peak | 30.0 / 51 | 28.1 / 51 |
| Mean / maximum process peak RSS, KiB | 9864 / 10108 | 9867 / 10152 |
| Maximum growth after listen, KiB | 2884 | 2808 |

In the isolated group the retries coincided with 1,963.5 more GET bytes
per start on average (24,790.5 versus 22,827), and 1,566 more total
bytes. The overall 1% difference in total traffic is too small to infer
a general saving from these runs.

## Paired design

Six receivers each run five scenarios twice. The order of the two modes
alternates across receivers. Every run creates fresh peers and an empty
receiver in a separate process. The 127 IDs use distinct Linux loopback
IPs, k = 20 and alpha = 3. The same signed test document starts on its
20 closest peers. Each receiver is outside that set. There is one
application read per startup. No application request is queued after a
successful read.

* Wait calls Server::bootstrap inline, then starts GET.
* Background runs the same bootstrap in one independent Tokio task.
  A test-only notification after routing insertion wakes the reader.
  When the router has a live contact, the reader calls GET, authenticates
  through the production read path and compares the returned bytes with
  the original digest. Only a miss from a read started during bootstrap
  is eligible for one retry, after bootstrap returns responding peers.
  The fixture awaits the bootstrap task even after a successful read to
  account for all its work.

In the healthy scenario every peer responds immediately. Slow starts
serving seed 2 after 300 ms. Seed leaves seed 2 silent. Near leaves
the closest non-seed without a copy silent. Isolated gives the first
responding seed neither the record nor any initial neighbours. The
other two seeds start serving after 300 ms. In all scenarios at least
one seed eventually connects to the rest of the network.

Elapsed times in the raw data are microseconds from the start of the
experiment after listen. The first valid result includes any wait and
retry. The summary distinguishes the first result from the first valid
one. The document is known to exist, so a first miss counts as a false
negative even if it is later recovered. The isolated scenario is a
deliberate control. Its frequency in this sample is not a field estimate.

## Measurement boundaries

The receiver records its counters after GET, join, startup synchronization
and a 50 ms drain interval. The parent then collects sender counters
from the other 126 nodes. Total traffic sums payloads of successfully
sent UDP datagrams once at each sender, including protocol framing,
fragmentation, responses, resends and sends to silent peers. IP and UDP
headers are excluded. The GET subtotal covers FindValue, FindValueNodes
and FindValueHit. The signed probe was never local. The startup pass in
each run selected ten different neighbours and listed zero keys.
Refresh targets and interleaving vary between runs, so total traffic
differences include more than the direct cost of an extra GET.

Memory samples are [VmRSS, VmHWM] in KiB from /proc/self/status in the
receiver process. Growth means final process high-water mark minus
resident memory after listen. It includes runtime, test harness and
cryptography. The receiver uses a single-thread Tokio runtime with one
blocking thread allowed. Server::listen saw 16 available CPUs. Peak RPC
counts concurrent requests awaiting responses across the whole receiver.
The application has only one GET in flight. These are Linux observations,
not firmware memory budgets or worst-case bounds. There is no WAN delay
or packet loss emulation. This run does not cover complete isolation,
bursts of application reads, persistent storage or recovery of replicas.

## Reproduce from the repository root

Use the repository Cargo.lock and keep the B3 fixture alongside B4.

```sh
set -e
d=experiments/2026-12-18-b4
out=$(mktemp -d)
git archive 6b3e7b0 src testbed Cargo.toml examples scripts tests | tar -x -C "$out"
cp Cargo.lock "$out/"
python3 "$d/prepare.py" "$out"
(cd "$out" && cargo test --locked --release --features testbed --lib protocol::b4::availability -- --nocapture > log)
sed -n 's/^B4 //p' "$out/log" > "$out/trace.jsonl"
python3 "$d/evaluate.py" "$out/trace.jsonl"
```

Offline verification uses `python3 "$d/evaluate.py" "$d/trace.jsonl" | diff - "$d/summary.json"`.
