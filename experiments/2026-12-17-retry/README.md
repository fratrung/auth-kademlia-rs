# 2G · When can a second startup pass reach a returning holder?

17 December 2026. [180 observations](trials.txt) and [summary](summary.json).
The experiment isolates the retry from bootstrap, ordinary publication
and the experimental responsibility filter. It uses real time and UDP
loopback on Linux. No Docker or external network is involved.

## Setup

Each independent case runs a listening Server with k = 20 and alpha = 3,
already joined, and ten primary contacts on distinct loopback IPs with
ephemeral ports. Nine answer with empty lists. The only holder has one
test record and ignores all requests during its outage. The serving
protocols do not initiate welcome transfers. This deliberately sparse
placement isolates discovery through the second pass. It does not model
how frequently the last available source goes offline in a deployed DHT.

Time zero is the first observation of a partial first pass (median
2.504 s after starting the pull). Each outage continues for the stated
time **after** zero. Before enabling the holder we discard queued UDP
packets. No unsolicited announcement tells the receiver it is back.
We observe when maintenance clears the contact failure, when the pull
finishes, and whether the record matches the original bytes with a
pass-2 origin. We keep observing contact recovery after an early miss.
The first pass is sampled every 5 ms, later events every 10 ms plus
scheduling time. Recovery time uses the first observation of finished
synchronization with the record present.

Each cell uses ten evenly spaced delay values, 0.25 to 4.75 s above the
lower bound in 0.5 s steps. The test tree reads the delay from the
receiver ID. All ten contacts fit, so changing the ID cannot remove
one from the contacted set. Routing backoff retains its usual random
jitter. All trials run concurrently, staggered by 25 ms. Each has
independent sockets and storage. The production controller and its
two-pass limit are unchanged apart from the choice of delay.

## Results

| Holder starts serving after | Median contact recovery | 5–10 s | 10–15 s | 30–35 s |
|---:|---:|---:|---:|---:|
| 2 s | 6.51 s | 7/10 | 10/10 | 10/10 |
| 5 s | 6.51 s | 7/10 | 10/10 | 10/10 |
| 10 s | 20.03 s | 0/10 | 0/10 | 10/10 |
| 15 s | 21.02 s | 0/10 | 0/10 | 10/10 |
| 25 s | 45.56 s | 0/10 | 0/10 | 0/10 |
| 40 s | 45.56 s | 0/10 | 0/10 | 0/10 |

Successful retries ended a median 8.27, 12.52 and 32.53 s after zero,
respectively. The windows recovered 14, 20 and 40 records in 60 trials
each. These totals give equal weight to all six outage durations.
They are not field success rates. Backoff and RPC timeouts explain
why a holder can be serving before the retry and still be skipped.
The 30–35 s window was the most effective of the three tested.

All 180 second passes reported complete. In the 106 misses the receiver
asked nine healthy contacts and never asked the holder. In the 74 hits
it asked ten contacts and fetched the record. A miss cost 18 datagrams
and 756 bytes. A hit cost 27 datagrams and 8,110 bytes, including the
record. Counts sum UDP payloads sent by all participants, including
framing. Maintenance Ping and Pong traffic is accounted for separately
through the later of contact recovery and pull completion. Raw counters
are [datagrams, bytes] per message type.

## Reproduce

From the repository root with the usual test dependencies cached, run

```sh
set -e
d=experiments/2026-12-17-retry
out=$(mktemp -d)
python3 -B "$d/prepare.py" "$out/tree"
cargo test --manifest-path "$out/tree/Cargo.toml" --offline --features testbed --lib measure_second_pass -- --nocapture > "$out/run.log"
python3 -B "$d/evaluate.py" "$out/run.log"
```

The script exports df60a92 into a new directory and copies Cargo.lock
from the checkout. The controlled delay leaves the original random
range import unused in this temporary build. To check the archived
summary offline run `python3 -B "$d/evaluate.py" "$d/trials.txt"`.
