Networks not in this run: lan-k20a3-before, lan-k20a3-now, lan-k25a5-before, lan-k25a5-now, wan-k20a3-before, wan-k20a3-now, wan-k25a5-before, wan-k25a5-now, loss-k20a3-before, loss-k20a3-now, loss-k25a5-before, loss-k25a5-now, crash-k25a5-before, crash-k25a5-now, cpu-k20a3-before, cpu-k20a3-now, cpu-k25a5-before, cpu-k25a5-now.

## 1. Lookups, by kind

The three parts of each network together. Requests and durations: median / p99 / maximum.


### nodes

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 20 | 0 | 20 / 28 / 28 | 53.8 ms / 7.59 s / 7.59 s | nodes 20 |
| crash | k20a3 | now | 20 | 0 | 20 / 29 / 29 | 59.8 ms / 8.05 s / 8.05 s | nodes 20 |

### value

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 1619 | 0 | 3 / 4 / 6 | 15.9 ms / 33.1 ms / 186.3 ms | found 1619 |
| crash | k20a3 | now | 1621 | 0 | 3 / 5 / 6 | 16.3 ms / 57.1 ms / 531.8 ms | found 1621 |

### value_with_deadline

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 399 | 0 | 20 / 27 / 28 | 2.00 s / 2.00 s / 2.00 s | incomplete 263, not_found 136 |
| crash | k20a3 | now | 397 | 0 | 20 / 26 / 27 | 2.00 s / 2.00 s / 2.00 s | incomplete 289, not_found 108 |

Log entries the nodes dropped before they were taken: 0.

## 2. Publications

Duration: median / p99 / maximum. Degraded: stored/expected, times.

| condition | config | version | complete | degraded | replicas of the degraded | duration |
|---|---|---|---|---|---|---|
| crash | k20a3 | before | 19 | 1 | 19/20 ×1 | 2.12 s / 9.61 s / 9.61 s |
| crash | k20a3 | now | 20 | 0 | – | 2.10 s / 10.07 s / 10.07 s |

## 3. Reads after each publication

Every other live node reads the new DID once the publication has returned. Duration of the reads that asked the network: median / p95 / p99 / maximum.

| condition | config | version | found | from a local copy | from the network | duration |
|---|---|---|---|---|---|---|
| crash | k20a3 | before | 1980/1980 | 397 | 1583 | 16.1 ms / 30.9 ms / 33.3 ms / 186.4 ms |
| crash | k20a3 | now | 1980/1980 | 393 | 1587 | 16.5 ms / 31.9 ms / 58.2 ms / 531.9 ms |

## 4. Copies in storage once the publication has returned

Copies: the nodes that found the record in their own storage, node-1 only where it was asked. Counted: the replicas the publication reported as having stored the record, and those that already held it where the data keeps them (`acknowledged`).

| condition | config | version | rounds | copies per round, median (min–max) | rounds with fewer than counted − 1 | counted − 1 | as many as counted | more | other outcomes |
|---|---|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 20 | 20 (20–20) | 0 | 0 | 19 | 1 | – |
| crash | k20a3 | now | 20 | 20 (19–20) | 0 | 0 | 20 | 0 | – |

### The replicas due

The replicas due: the `k` running nodes closest to the DID, each id derived from the node's name as testbed/node.rs does. node-1 is left out where it was not asked. Without copy: the replicas due that held no record of the DID, or another one, right after the publication returned; later: those that held none then and held it when looked at again, where the data has that look. Look failed: the replicas due whose look right after the publication failed, what they held then unknown. Beyond: rounds where a node outside the replicas due held a copy.

| condition | config | version | rounds | node-1 due | each held a copy | rounds with one without, complete / degraded | replicas due without copy | later | look failed | beyond |
|---|---|---|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 20 | 3 | 18 | 2 / 0 | 4 | 0 | 0 | 2 |
| crash | k20a3 | now | 20 | 5 | 17 | 3 / 0 | 3 | 0 | 0 | 2 |

### Each degraded publication

Replicas due without copy, right after the publication returned, and on the later look where the data has it; those whose look failed then are marked.

| condition | config | version | round | duration | stored / expected | node-1 due | replicas due without copy |
|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 8 | 2.62 s | 19 / 20 | yes | none |

## 5. The gateway, node-10, reading the 20 DIDs

Reads that asked the network: median / maximum. Waiting: the most requests node-10 kept waiting at one time. Drops: UDP receive-buffer drops at node-10 (runner.log).

| condition | config | version | at once | found | from a local copy | total | from the network | FindValue datagrams | waiting | drops |
|---|---|---|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 16 | 20/20 | 2 | 114.9 ms | 15.9 ms / 29.1 ms | 54 | 42 | 0 |
| crash | k20a3 | before | 64 | 20/20 | 2 | 90.8 ms | 15.4 ms / 16.2 ms | 54 | 54 | 0 |
| crash | k20a3 | now | 16 | 20/20 | 3 | 121.5 ms | 15.8 ms / 29.7 ms | 51 | 48 | 0 |
| crash | k20a3 | now | 64 | 20/20 | 3 | 87.1 ms | 16.9 ms / 17.5 ms | 51 | 51 | 0 |

## 6. The most requests waiting at one node during the publications

| condition | config | version | median over nodes | maximum | node |
|---|---|---|---|---|---|
| crash | k20a3 | before | 21 | 23 | node-1 |
| crash | k20a3 | now | 22 | 23 | node-1 |

## 7. The run

Publications: the step's duration and the host's CPU use during it. Throttled: the share of the containers' CPU periods in which their limit stopped them, from the start of the publications to the end of the gateway's reads. Logs: errors, panics, and the warnings of lookups cut short.

| condition | config | version | publications | host CPU | throttled | errors | panics | cut short |
|---|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 1.5 min | 5% | no limit | 0 | 0 | 0 |
| crash | k20a3 | now | 1.7 min | 5% | no limit | 0 | 0 | 0 |
