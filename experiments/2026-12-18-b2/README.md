# B2 · Repeated waits during bootstrap

The three double timeouts in [B1](../2026-12-18-bootstrap/README.md)
have distinct phase pairs. These controlled reproductions show how the
same address can be queried again. B1 did not capture internal state or
random refresh targets, so the exact historical execution cannot be replayed.

| B1 trial | Joining node | Silent peer | Initial condition | Timeouts | Bootstrap ms |
|---|---:|---:|---|---|---:|
| 02 | 13 | 2 | Empty | Seed PING, own-ID lookup | 5066 |
| 31 | 84 | 2 | Empty | Seed PING, refresh | 5063 |
| 36 | 105 | 82 | Empty | Own-ID lookup, refresh | 5032 |
| 36 | 105 | 82 | Peer in primary table | Own-ID lookup | 2582 |
| 02 | 13 | 2 | Seed resumes after PING timeout | Seed PING | 2565 |

## What survives between phases

* A seed PING uses an address. On failure [bootstrap_node](../../src/network/mod.rs)
  returns without a Node or a failure record. In trials 02 and 31,
  a later lookup accepted the same endpoint from another peer.
* In trial 36 [call_find_node](../../src/protocol/client.rs) reported
  the failure. [record_failure_at](../../src/routing.rs) only starts
  backoff for a matching primary contact. A matching replacement is
  removed. The joining node had neither entry for the silent peer after
  the call. The [lookup](../../src/crawling/reported.rs) remembered the
  failure locally. A new refresh lookup accepted the peer as new.
* With the peer registered, the same failure activated backoff. The
  refresh skipped the reports. With the seed returning after its PING
  timeout, the next FindNode succeeded and the seed was one of the
  20 contacts returned. All five lookups returned 20 contacts.

Simply suppressing the second request would remove a recovery opportunity.
A follow-up can test whether a second attempt can finish in the background,
measuring the returned neighbours separately from later routing coverage.

## Method and scope

Each case uses a fresh Tokio runtime with real UDP on ephemeral loopback
ports, the 127 B1 IDs, k = 20, alpha = 3, seeds 1–3 and the ordinary
2,500 ms RPC deadline. The driver preloads the other nodes' routing
tables by inserting the other non-joining contacts in index order.
The silent peer's socket is bound but initially unserved. In the return
control its receive loop starts when the joining node observes the failed
PING. The joining node runs Server::bootstrap with startup sync disabled.
Instead of random refresh targets the fixture selects in-range IDs with
the silent peer's first byte or that byte XOR 0x20, then falls back to
the bucket lower bound. This exercises the overlap between lookups.
Timings describe these fixtures only. There are no storage or WAN results.

The [trace](trace.jsonl) records elapsed microseconds, phase and event
for one endpoint per case. Lowercase find starts an RPC. Ping and
FindNode mark transport timeouts. The evaluator checks the phase pairs
against the B1 traces, event order, number of attempts and final state.

## Reproduce

Run from the repository root with the project's Cargo.lock available.
Only the selected test should run in the disposable instrumented tree.

```sh
set -e
d=experiments/2026-12-18-b2
python3 "$d/evaluate.py" "$d/trace.jsonl"
out=$(mktemp -d)
git archive 6b3e7b0 src testbed Cargo.toml examples scripts tests | tar -x -C "$out"
cp Cargo.lock "$out/"
python3 "$d/instrument.py" "$out"
(cd "$out" && cargo test --locked --lib protocol::b2::diagnose_b2 -- --nocapture > run.log)
sed -n 's/^B2 //p' "$out/run.log" > "$out/trace.jsonl"
python3 "$d/evaluate.py" "$out/trace.jsonl"
```
