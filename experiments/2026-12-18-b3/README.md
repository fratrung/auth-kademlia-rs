# B3 · Reading during join and recovering a missing replica

18 December 2026. [Raw traces](trace.jsonl) and [summary](summary.json).
This experiment exercises the implementation at `6b3e7b0` with k = 20,
alpha = 3 and the 2,500 ms RPC deadline. It uses real UDP on distinct
Linux loopback IPs, ephemeral ports and signed test DIDs. All probes
use the Rust Server API. No change to production code or host settings
is required. The fixture injects test-only helpers into a source archive.

## Results

Mean milliseconds from bootstrap invocation to the GET result, three
paired receivers per scenario. The last row's early result was a miss
in every trial. All three explicit retries succeeded after bootstrap.

| Condition | Early | After join | Early successes before join |
|---|---:|---:|---:|
| Healthy | 2.13 | 12.13 | 3/3 |
| Seed delayed by 300 ms | 2.04 | 315.26 | 3/3 |
| Silent seed | 2.69 | 3346.52 | 3/3 |
| Silent near peer | 2.89 | 3343.77 | 3/3 |
| First seed isolated, others delayed | 0.85 | 314.83 | 0/3 |

All 15 calls started after join succeeded. The receiver never stored
the probe. Peak outstanding RPCs reached 52 with early reads and 53
with reads after join. Peak RSS reached 10,148 and 10,188 KiB respectively.
The maximum difference between peak RSS and RSS after listen was
2,412 and 2,496 KiB respectively. These small samples do not establish
resource bounds or equivalence between modes.

In the 30 return cases the one startup pass always reported complete
with zero keys listed. Ten distinct peers answered. The following
table counts verified local copies observed before the GET.

| How A contacted B | B's view of A | Copies |
|---|---|---:|
| PING immediately after bootstrap | New / already healthy | 3/3 / 0/3 |
| PING after sync | New / already healthy | 3/3 / 0/3 |
| PING after sync | Returning from recorded failure | 3/3 |
| PING after sync, B ranks third | New | 0/3 |
| Bucket refresh | New / already healthy | 3/3 / 0/3 |
| Automatic maintenance probe | New | 3/3 |
| Unregistered seed after seven seconds | New | 0/3 before explicit PING, 3/3 afterwards |

Maintenance reached the registered peer in about six seconds including
transfer. The unregistered seed was absent from A's primary table at
seven seconds in all three trials. In the 12 cases still missing a
copy after the contact window, GET returned the right bytes remotely
and left local storage empty. Forced republication installed 12/12.
All 30 installations came from B by STORE. None came from ListKeys.

## B3.1 · When to start the first remote GET

Three receivers each run five scenarios twice in separate processes.
The order alternates by receiver. Timing starts immediately before
bootstrap, after listen. The early caller runs concurrently with the
bootstrap future and starts one GET as soon as the router has a live
contact. The paired caller waits for bootstrap to return. A miss in
the early call triggers one explicit retry after bootstrap.

The 127 IDs match B1. Of these, the 20 closest to the DID hold the
record. The receiver is outside those 20. The other nodes use
126 sockets served by the protocol test helper in a
separate parent process. Each peer starts with the other peers inserted
in index order. In the isolated case one seed without a copy has no
prior contacts and is omitted from the other peers' initial tables.
The other two seeds start serving 300 ms after the first datagram.
The slow case delays only seed 2 by 300 ms. The two outage cases keep
seed 2 or the nearest non-seed without a copy silent for the entire run.

The reader checks the returned bytes against the original digest. It
also records the number of closest contacts returned, the sync trace
and whether the record is held locally. The initial storage is empty.
The early read can change routing and subsequent bootstrap work.

### Resources

Each memory sample gives current and peak resident memory in KiB from
Linux /proc/self/status. The child contains the test harness, Rust
runtime and one node. The parent holds the other peers and generates
the record. The child uses a single-thread Tokio runtime with one
blocking thread allowed. Server::listen saw 16 available CPUs. The
RPC counter records the maximum simultaneous pending requests across
the whole receiver up to the observation after synchronization.
Alpha controls the lookup algorithm and does not bound this global peak.
These samples do not predict firmware memory, stack usage, maximum
record costs, sustained application traffic or WAN latency.

## B3.2–B3.4 · When the only holder returns

Each of ten cases runs three times with 22 IDs ordered by the XOR
distance to a second DID. The first byte differs from the key by
10 times the rank. A, the restarting node, ranks second. Only B has
the record. B ranks first except in other_closer, where it ranks
third and the closest peer has no copy. This deliberately incomplete
placement isolates a missing record. It does not estimate its frequency.

The 20 other peers start connected to one another without B. B knows
those peers. A bootstraps from three contacts. The initial ListKeys
selection omits B. The join cases enable B at bootstrap return before
the sync task completes. Other cases wait until synchronization reports
completion. The new and known cases differ in whether B already holds
A's exact address in its primary table. The returned case gives that
entry a failure three seconds in the past.

* Direct contact sends a real PING from A to B.
* Refresh introduces B to the other peers, ages A's bucket timestamps
  by 3,601 seconds and invokes the ordinary refresh target selection
  and lookup code once. A discovers B via FindNode.
* Maintenance starts A with a registered failed contact for B. The
  ordinary one-second maintenance loop runs without intervention.
* In silent_seed, B is one of the three seed addresses and misses its
  PING. No other peer knows B. The driver discards queued datagrams,
  enables B, observes seven seconds without intervention, then pings B.

The driver observes storage for up to 1.2 s after contact or refresh,
or nine seconds for maintenance, sampling at 2 ms plus scheduling delay.
It checks the bytes, calls GET, checks storage again and, if still empty,
invokes B's republish_due(0) so the record qualifies immediately.
It checks the sender and whether the installation was a STORE or a pull.
There is no other publication in flight. Observation times for a miss
describe the window only. The refresh and republication tests exercise
the operations directly. They do not measure an hour or a day of waiting
or guarantee a particular repair deadline.

## Reproduce

Run from the repository root with the project's Cargo.lock available.
The ignored reader test runs in a child process launched by availability.

```sh
set -e
d=experiments/2026-12-18-b3
out=$(mktemp -d)
git archive 6b3e7b0 src testbed Cargo.toml examples scripts tests | tar -x -C "$out"
cp Cargo.lock "$out/"
python3 "$d/prepare.py" "$out"
(cd "$out" && cargo test --locked --release --features testbed --lib protocol::b3:: -- --nocapture --test-threads=1 > run.log)
sed -n 's/^.*B3 {/{/p' "$out/run.log" > "$out/trace.jsonl"
python3 "$d/evaluate.py" "$out/trace.jsonl"
```

Offline verification uses `python3 "$d/evaluate.py" "$d/trace.jsonl" | diff - "$d/summary.json"`.
