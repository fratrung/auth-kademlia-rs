## 1. Lookups, by kind

The three parts of each network together. Requests and durations: median / p99 / maximum.


### nodes

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 0 | 20 / 20 / 20 | 1.1 ms / 1.4 ms / 1.5 ms | nodes 100 |
| lan | k20a3 | now | 100 | 0 | 20 / 20 / 20 | 1.1 ms / 1.5 ms / 1.8 ms | nodes 100 |
| lan | k25a5 | before | 100 | 0 | 25 / 25 / 25 | 1.4 ms / 1.9 ms / 2.1 ms | nodes 100 |
| lan | k25a5 | now | 100 | 0 | 25 / 25 / 25 | 1.4 ms / 1.9 ms / 1.9 ms | nodes 100 |
| wan | k20a3 | before | 100 | 0 | 20 / 20 / 20 | 30.0 ms / 30.8 ms / 45.2 ms | nodes 100 |
| wan | k20a3 | now | 100 | 0 | 20 / 20 / 20 | 30.0 ms / 30.7 ms / 31.0 ms | nodes 100 |
| wan | k25a5 | before | 100 | 0 | 25 / 25 / 25 | 30.5 ms / 31.4 ms / 32.2 ms | nodes 100 |
| wan | k25a5 | now | 100 | 0 | 25 / 25 / 25 | 30.6 ms / 43.8 ms / 44.2 ms | nodes 100 |
| loss | k20a3 | before | 100 | 0 | 20 / 20 / 20 | 30.1 ms / 529.8 ms / 531.0 ms | nodes 100 |
| loss | k20a3 | now | 100 | 0 | 20 / 20 / 20 | 30.1 ms / 76.6 ms / 76.7 ms | nodes 100 |
| loss | k25a5 | before | 100 | 0 | 25 / 25 / 25 | 30.8 ms / 81.4 ms / 530.8 ms | nodes 100 |
| loss | k25a5 | now | 100 | 0 | 25 / 25 / 25 | 30.7 ms / 121.6 ms / 515.6 ms | nodes 100 |
| crash | k20a3 | before | 100 | 0 | 20 / 25 / 27 | 30.3 ms / 5.02 s / 5.05 s | nodes 100 |
| crash | k20a3 | now | 100 | 0 | 20 / 27 / 28 | 30.1 ms / 5.05 s / 7.53 s | nodes 100 |
| crash | k25a5 | before | 100 | 0 | 25 / 29 / 29 | 31.0 ms / 2.56 s / 5.03 s | nodes 100 |
| crash | k25a5 | now | 100 | 0 | 25 / 28 / 33 | 30.9 ms / 2.56 s / 5.05 s | nodes 100 |
| cpu | k20a3 | before | 100 | 0 | 20 / 25 / 29 | 30.5 ms / 5.08 s / 8.04 s | nodes 100 |
| cpu | k20a3 | now | 100 | 0 | 20 / 24 / 25 | 30.6 ms / 5.05 s / 7.52 s | nodes 100 |
| cpu | k25a5 | before | 100 | 0 | 25 / 31 / 33 | 31.4 ms / 5.03 s / 5.09 s | nodes 100 |
| cpu | k25a5 | now | 100 | 0 | 25 / 30 / 31 | 31.4 ms / 2.59 s / 5.05 s | nodes 100 |

### value

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 10785 | 0 | 3 / 4 / 7 | 1.8 ms / 6.6 ms / 12.9 ms | found 10785 |
| lan | k20a3 | now | 10784 | 0 | 3 / 4 / 6 | 1.8 ms / 6.9 ms / 13.1 ms | found 10784 |
| lan | k25a5 | before | 10267 | 0 | 5 / 6 / 10 | 2.5 ms / 8.3 ms / 22.5 ms | found 10267 |
| lan | k25a5 | now | 10284 | 0 | 5 / 6 / 10 | 2.5 ms / 8.6 ms / 24.2 ms | found 10284 |
| wan | k20a3 | before | 10784 | 0 | 3 / 4 / 6 | 14.6 ms / 19.5 ms / 59.8 ms | found 10784 |
| wan | k20a3 | now | 10773 | 0 | 3 / 4 / 6 | 14.6 ms / 19.6 ms / 60.3 ms | found 10773 |
| wan | k25a5 | before | 10259 | 0 | 5 / 7 / 10 | 14.7 ms / 20.0 ms / 44.0 ms | found 10259 |
| wan | k25a5 | now | 10289 | 0 | 5 / 7 / 10 | 14.8 ms / 20.1 ms / 62.3 ms | found 10289 |
| loss | k20a3 | before | 10770 | 0 | 3 / 4 / 6 | 14.6 ms / 28.6 ms / 59.8 ms | found 10770 |
| loss | k20a3 | now | 10794 | 0 | 3 / 4 / 6 | 14.6 ms / 28.8 ms / 61.0 ms | found 10794 |
| loss | k25a5 | before | 10273 | 0 | 5 / 7 / 10 | 14.7 ms / 20.1 ms / 43.6 ms | found 10273 |
| loss | k25a5 | now | 10278 | 0 | 5 / 6 / 10 | 14.8 ms / 20.1 ms / 44.4 ms | found 10278 |
| crash | k20a3 | before | 8094 | 0 | 3 / 4 / 6 | 15.2 ms / 31.4 ms / 518.7 ms | found 8094 |
| crash | k20a3 | now | 8072 | 0 | 3 / 4 / 7 | 15.2 ms / 32.3 ms / 518.2 ms | found 8072 |
| crash | k25a5 | before | 7610 | 0 | 5 / 5 / 10 | 15.1 ms / 31.1 ms / 61.0 ms | found 7610 |
| crash | k25a5 | now | 7588 | 0 | 5 / 6 / 9 | 15.1 ms / 30.9 ms / 60.1 ms | found 7588 |
| cpu | k20a3 | before | 8061 | 0 | 3 / 5 / 9 | 15.3 ms / 100.8 ms / 549.5 ms | found 8061 |
| cpu | k20a3 | now | 8089 | 0 | 3 / 5 / 9 | 15.3 ms / 107.0 ms / 534.3 ms | found 8089 |
| cpu | k25a5 | before | 7590 | 0 | 5 / 8 / 17 | 15.2 ms / 100.8 ms / 518.0 ms | found 7590 |
| cpu | k25a5 | now | 7580 | 0 | 5 / 7 / 20 | 15.2 ms / 98.6 ms / 317.8 ms | found 7580 |

### value_with_deadline

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 1983 | 0 | 20 / 24 / 28 | 3.4 ms / 6.0 ms / 7.8 ms | not_found 1983 |
| lan | k20a3 | now | 1984 | 0 | 20 / 23 / 34 | 3.4 ms / 6.1 ms / 7.5 ms | not_found 1984 |
| lan | k25a5 | before | 2481 | 0 | 25 / 27 / 33 | 5.2 ms / 9.0 ms / 10.8 ms | not_found 2481 |
| lan | k25a5 | now | 2482 | 0 | 25 / 26 / 33 | 5.3 ms / 9.3 ms / 11.4 ms | not_found 2482 |
| wan | k20a3 | before | 1990 | 0 | 20 / 24 / 32 | 18.0 ms / 46.5 ms / 53.1 ms | not_found 1990 |
| wan | k20a3 | now | 1989 | 0 | 20 / 23 / 26 | 17.9 ms / 46.3 ms / 50.3 ms | not_found 1989 |
| wan | k25a5 | before | 2491 | 0 | 25 / 27 / 31 | 19.0 ms / 40.9 ms / 50.1 ms | not_found 2491 |
| wan | k25a5 | now | 2483 | 0 | 25 / 27 / 34 | 19.1 ms / 41.8 ms / 49.9 ms | not_found 2483 |
| loss | k20a3 | before | 1990 | 0 | 20 / 23 / 33 | 18.3 ms / 516.8 ms / 2.00 s | incomplete 1, not_found 1989 |
| loss | k20a3 | now | 1986 | 0 | 20 / 23 / 27 | 18.1 ms / 163.3 ms / 1.04 s | not_found 1986 |
| loss | k25a5 | before | 2479 | 0 | 25 / 26 / 34 | 19.5 ms / 277.8 ms / 532.1 ms | not_found 2479 |
| loss | k25a5 | now | 2482 | 0 | 25 / 27 / 34 | 19.5 ms / 172.8 ms / 1.02 s | not_found 2482 |
| crash | k20a3 | before | 1976 | 0 | 20 / 24 / 30 | 18.8 ms / 2.00 s / 2.00 s | incomplete 439, not_found 1537 |
| crash | k20a3 | now | 1982 | 0 | 20 / 23 / 32 | 18.9 ms / 2.00 s / 2.00 s | incomplete 440, not_found 1542 |
| crash | k25a5 | before | 2480 | 0 | 25 / 29 / 45 | 21.1 ms / 2.00 s / 2.00 s | incomplete 642, not_found 1838 |
| crash | k25a5 | now | 2477 | 0 | 25 / 29 / 48 | 21.0 ms / 2.00 s / 2.00 s | incomplete 528, not_found 1949 |
| cpu | k20a3 | before | 1990 | 0 | 20 / 24 / 28 | 19.8 ms / 2.00 s / 2.00 s | incomplete 529, not_found 1461 |
| cpu | k20a3 | now | 1980 | 0 | 20 / 24 / 29 | 19.0 ms / 2.00 s / 2.00 s | incomplete 477, not_found 1503 |
| cpu | k25a5 | before | 2469 | 0 | 25 / 30 / 47 | 23.2 ms / 2.00 s / 2.00 s | incomplete 670, not_found 1799 |
| cpu | k25a5 | now | 2482 | 0 | 25 / 29 / 49 | 46.8 ms / 2.00 s / 2.00 s | incomplete 791, not_found 1691 |

Log entries the nodes dropped before they were taken: 0.

## 2. Publications

Duration: median / p99 / maximum. Degraded: stored/expected, times.

| condition | config | version | complete | degraded | replicas of the degraded | duration |
|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 0 | – | 8.3 ms / 10.8 ms / 11.2 ms |
| lan | k20a3 | now | 100 | 0 | – | 8.4 ms / 10.5 ms / 11.2 ms |
| lan | k25a5 | before | 100 | 0 | – | 12.2 ms / 14.4 ms / 16.5 ms |
| lan | k25a5 | now | 100 | 0 | – | 12.2 ms / 15.2 ms / 17.0 ms |
| wan | k20a3 | before | 100 | 0 | – | 66.9 ms / 102.5 ms / 109.7 ms |
| wan | k20a3 | now | 100 | 0 | – | 67.0 ms / 96.0 ms / 97.9 ms |
| wan | k25a5 | before | 100 | 0 | – | 68.2 ms / 95.2 ms / 96.6 ms |
| wan | k25a5 | now | 100 | 0 | – | 68.2 ms / 104.1 ms / 110.1 ms |
| loss | k20a3 | before | 100 | 0 | – | 147.1 ms / 1.14 s / 2.55 s |
| loss | k20a3 | now | 100 | 0 | – | 153.6 ms / 1.14 s / 2.55 s |
| loss | k25a5 | before | 100 | 0 | – | 158.9 ms / 627.8 ms / 1.08 s |
| loss | k25a5 | now | 100 | 0 | – | 157.8 ms / 633.6 ms / 1.07 s |
| crash | k20a3 | before | 99 | 1 | 19/20 ×1 | 2.05 s / 7.04 s / 7.07 s |
| crash | k20a3 | now | 100 | 0 | – | 2.05 s / 7.12 s / 9.65 s |
| crash | k25a5 | before | 97 | 3 | 24/25 ×2, 23/25 ×1 | 2.05 s / 5.06 s / 7.15 s |
| crash | k25a5 | now | 100 | 0 | – | 2.05 s / 4.66 s / 7.12 s |
| cpu | k20a3 | before | 98 | 2 | 19/20 ×2 | 2.05 s / 7.10 s / 10.06 s |
| cpu | k20a3 | now | 100 | 0 | – | 2.05 s / 7.07 s / 10.04 s |
| cpu | k25a5 | before | 98 | 2 | 24/25 ×2 | 2.05 s / 7.08 s / 7.11 s |
| cpu | k25a5 | now | 100 | 0 | – | 2.05 s / 4.69 s / 7.07 s |

## 3. Reads after each publication

Every other live node reads the new DID once the publication has returned. Duration of the reads that asked the network: median / p95 / p99 / maximum.

| condition | config | version | found | from a local copy | from the network | duration |
|---|---|---|---|---|---|---|
| lan | k20a3 | before | 12600/12600 | 1983 | 10617 | 1.9 ms / 4.9 ms / 6.6 ms / 13.0 ms |
| lan | k20a3 | now | 12600/12600 | 1984 | 10616 | 1.9 ms / 4.9 ms / 6.7 ms / 11.8 ms |
| lan | k25a5 | before | 12600/12600 | 2481 | 10119 | 2.7 ms / 6.0 ms / 8.0 ms / 16.4 ms |
| lan | k25a5 | now | 12600/12600 | 2482 | 10118 | 2.7 ms / 6.0 ms / 7.9 ms / 18.6 ms |
| wan | k20a3 | before | 12600/12600 | 1990 | 10610 | 14.7 ms / 17.5 ms / 19.6 ms / 45.1 ms |
| wan | k20a3 | now | 12600/12600 | 1989 | 10611 | 14.7 ms / 17.6 ms / 19.7 ms / 44.3 ms |
| wan | k25a5 | before | 12600/12600 | 2491 | 10109 | 14.8 ms / 18.3 ms / 20.2 ms / 44.2 ms |
| wan | k25a5 | now | 12600/12600 | 2483 | 10117 | 14.9 ms / 18.3 ms / 20.2 ms / 45.2 ms |
| loss | k20a3 | before | 12600/12600 | 1990 | 10610 | 14.8 ms / 17.8 ms / 28.7 ms / 59.9 ms |
| loss | k20a3 | now | 12600/12600 | 1986 | 10614 | 14.7 ms / 18.1 ms / 28.9 ms / 45.1 ms |
| loss | k25a5 | before | 12600/12600 | 2479 | 10121 | 14.9 ms / 18.4 ms / 20.4 ms / 43.8 ms |
| loss | k25a5 | now | 12600/12600 | 2482 | 10118 | 14.9 ms / 18.3 ms / 20.3 ms / 44.5 ms |
| crash | k20a3 | before | 9900/9900 | 1972 | 7928 | 15.3 ms / 29.5 ms / 31.6 ms / 518.9 ms |
| crash | k20a3 | now | 9900/9900 | 1978 | 7922 | 15.4 ms / 30.1 ms / 32.5 ms / 518.2 ms |
| crash | k25a5 | before | 9900/9900 | 2462 | 7438 | 15.3 ms / 28.7 ms / 31.3 ms / 44.0 ms |
| crash | k25a5 | now | 9900/9900 | 2472 | 7428 | 15.2 ms / 28.2 ms / 31.1 ms / 44.0 ms |
| cpu | k20a3 | before | 9900/9900 | 1985 | 7915 | 15.4 ms / 29.6 ms / 31.6 ms / 549.8 ms |
| cpu | k20a3 | now | 9900/9900 | 1975 | 7925 | 15.4 ms / 29.8 ms / 33.4 ms / 534.4 ms |
| cpu | k25a5 | before | 9900/9900 | 2466 | 7434 | 15.3 ms / 28.6 ms / 31.7 ms / 518.1 ms |
| cpu | k25a5 | now | 9900/9900 | 2472 | 7428 | 15.3 ms / 28.1 ms / 30.8 ms / 46.1 ms |

## 4. Copies in storage once the publication has returned

Copies: the nodes that found the record in their own storage, node-1 only where it was asked. Counted: the replicas the publication reported as having stored the record, and those that already held it where the data keeps them (`acknowledged`).

| condition | config | version | rounds | copies per round, median (min–max) | rounds with fewer than counted − 1 | counted − 1 | as many as counted | more | other outcomes |
|---|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 20 (20–20) | 0 | 0 | 100 | 0 | – |
| lan | k20a3 | now | 100 | 20 (20–20) | 0 | 0 | 100 | 0 | – |
| lan | k25a5 | before | 100 | 25 (25–25) | 0 | 0 | 100 | 0 | – |
| lan | k25a5 | now | 100 | 25 (25–25) | 0 | 0 | 100 | 0 | – |
| wan | k20a3 | before | 100 | 20 (20–20) | 0 | 0 | 100 | 0 | – |
| wan | k20a3 | now | 100 | 20 (20–20) | 0 | 0 | 100 | 0 | – |
| wan | k25a5 | before | 100 | 25 (25–25) | 0 | 0 | 100 | 0 | – |
| wan | k25a5 | now | 100 | 25 (25–25) | 0 | 0 | 100 | 0 | – |
| loss | k20a3 | before | 100 | 20 (20–20) | 0 | 0 | 100 | 0 | – |
| loss | k20a3 | now | 100 | 20 (20–20) | 0 | 0 | 100 | 0 | – |
| loss | k25a5 | before | 100 | 25 (25–25) | 0 | 0 | 100 | 0 | – |
| loss | k25a5 | now | 100 | 25 (25–25) | 0 | 0 | 100 | 0 | – |
| crash | k20a3 | before | 100 | 20 (18–20) | 0 | 0 | 99 | 1 | – |
| crash | k20a3 | now | 100 | 20 (18–20) | 0 | 0 | 100 | 0 | – |
| crash | k25a5 | before | 100 | 25 (21–25) | 0 | 0 | 97 | 3 | – |
| crash | k25a5 | now | 100 | 25 (22–25) | 0 | 0 | 100 | 0 | – |
| cpu | k20a3 | before | 100 | 20 (19–20) | 0 | 0 | 98 | 2 | – |
| cpu | k20a3 | now | 100 | 20 (16–20) | 0 | 0 | 100 | 0 | – |
| cpu | k25a5 | before | 100 | 25 (21–25) | 0 | 0 | 98 | 2 | – |
| cpu | k25a5 | now | 100 | 25 (22–25) | 0 | 0 | 100 | 0 | – |

### The replicas due

The replicas due: the `k` running nodes closest to the DID, each id derived from the node's name as testbed/node.rs does. node-1 is left out where it was not asked. Without copy: the replicas due that held no record of the DID, or another one, right after the publication returned; later: those that held none then and held it when looked at again, where the data has that look. Look failed: the replicas due whose look right after the publication failed, what they held then unknown. Beyond: rounds where a node outside the replicas due held a copy.

| condition | config | version | rounds | node-1 due | each held a copy | rounds with one without, complete / degraded | replicas due without copy | later | look failed | beyond |
|---|---|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 17 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| lan | k20a3 | now | 100 | 16 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| lan | k25a5 | before | 100 | 19 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| lan | k25a5 | now | 100 | 18 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| wan | k20a3 | before | 100 | 10 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| wan | k20a3 | now | 100 | 11 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| wan | k25a5 | before | 100 | 9 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| wan | k25a5 | now | 100 | 17 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| loss | k20a3 | before | 100 | 10 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| loss | k20a3 | now | 100 | 14 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| loss | k25a5 | before | 100 | 21 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| loss | k25a5 | now | 100 | 18 | 100 | 0 / 0 | 0 | 0 | 0 | 0 |
| crash | k20a3 | before | 100 | 23 | 98 | 2 / 0 | 5 | 0 | 0 | 2 |
| crash | k20a3 | now | 100 | 20 | 99 | 1 / 0 | 2 | 0 | 0 | 0 |
| crash | k25a5 | before | 100 | 24 | 96 | 4 / 0 | 14 | 0 | 0 | 4 |
| crash | k25a5 | now | 100 | 17 | 96 | 4 / 0 | 11 | 0 | 0 | 3 |
| cpu | k20a3 | before | 100 | 13 | 98 | 2 / 0 | 3 | 0 | 0 | 2 |
| cpu | k20a3 | now | 100 | 19 | 97 | 3 / 0 | 7 | 0 | 0 | 3 |
| cpu | k25a5 | before | 100 | 26 | 96 | 4 / 0 | 9 | 0 | 0 | 4 |
| cpu | k25a5 | now | 100 | 21 | 97 | 3 / 0 | 7 | 0 | 0 | 3 |

### Each degraded publication

Replicas due without copy, right after the publication returned, and on the later look where the data has it; those whose look failed then are marked.

| condition | config | version | round | duration | stored / expected | node-1 due | replicas due without copy |
|---|---|---|---|---|---|---|---|
| crash | k20a3 | before | 8 | 2.53 s | 19 / 20 | no | none |
| crash | k25a5 | before | 8 | 5.06 s | 24 / 25 | no | none |
| crash | k25a5 | before | 27 | 2.53 s | 24 / 25 | no | none |
| crash | k25a5 | before | 35 | 2.54 s | 23 / 25 | no | none |
| cpu | k20a3 | before | 4 | 2.53 s | 19 / 20 | no | none |
| cpu | k20a3 | before | 20 | 5.05 s | 19 / 20 | no | none |
| cpu | k25a5 | before | 8 | 2.60 s | 24 / 25 | no | none |
| cpu | k25a5 | before | 10 | 2.54 s | 24 / 25 | yes | none |

## 5. The gateway, node-10, reading the 100 DIDs

Reads that asked the network: median / maximum. Waiting: the most requests node-10 kept waiting at one time. Drops: UDP receive-buffer drops at node-10 (runner.log).

| condition | config | version | at once | found | from a local copy | total | from the network | FindValue datagrams | waiting | drops |
|---|---|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 16 | 100/100 | 16 | 110.3 ms | 2.2 ms / 4.0 ms | 252 | 37 | 0 |
| lan | k20a3 | before | 64 | 100/100 | 16 | 101.1 ms | 5.2 ms / 11.5 ms | 252 | 72 | 0 |
| lan | k20a3 | now | 16 | 100/100 | 16 | 108.1 ms | 2.2 ms / 4.0 ms | 252 | 39 | 0 |
| lan | k20a3 | now | 64 | 100/100 | 16 | 113.3 ms | 6.7 ms / 13.4 ms | 252 | 75 | 0 |
| lan | k25a5 | before | 16 | 100/100 | 26 | 133.5 ms | 2.4 ms / 21.5 ms | 380 | 56 | 187 |
| lan | k25a5 | before | 64 | 100/100 | 26 | 122.0 ms | 6.8 ms / 22.6 ms | 385 | 158 | 161 |
| lan | k25a5 | now | 16 | 100/100 | 17 | 159.1 ms | 2.3 ms / 21.7 ms | 432 | 75 | 260 |
| lan | k25a5 | now | 64 | 100/100 | 17 | 121.2 ms | 11.0 ms / 24.3 ms | 503 | 176 | 473 |
| wan | k20a3 | before | 16 | 100/100 | 13 | 248.3 ms | 15.3 ms / 59.8 ms | 271 | 48 | 52 |
| wan | k20a3 | before | 64 | 100/100 | 13 | 128.8 ms | 14.6 ms / 15.4 ms | 261 | 153 | 0 |
| wan | k20a3 | now | 16 | 100/100 | 19 | 258.0 ms | 15.1 ms / 60.3 ms | 247 | 45 | 33 |
| wan | k20a3 | now | 64 | 100/100 | 19 | 125.9 ms | 14.8 ms / 17.1 ms | 243 | 147 | 12 |
| wan | k25a5 | before | 16 | 100/100 | 25 | 217.1 ms | 15.2 ms / 15.9 ms | 375 | 65 | 37 |
| wan | k25a5 | before | 64 | 100/100 | 25 | 127.9 ms | 14.9 ms / 18.6 ms | 375 | 238 | 0 |
| wan | k25a5 | now | 16 | 100/100 | 14 | 252.1 ms | 15.8 ms / 62.4 ms | 450 | 80 | 259 |
| wan | k25a5 | now | 64 | 100/100 | 14 | 126.2 ms | 15.7 ms / 19.0 ms | 430 | 255 | 146 |
| loss | k20a3 | before | 16 | 100/100 | 20 | 208.9 ms | 15.3 ms / 16.1 ms | 240 | 42 | 0 |
| loss | k20a3 | before | 64 | 100/100 | 20 | 118.6 ms | 14.6 ms / 15.5 ms | 240 | 153 | 0 |
| loss | k20a3 | now | 16 | 100/100 | 10 | 262.1 ms | 15.4 ms / 61.1 ms | 288 | 48 | 84 |
| loss | k20a3 | now | 64 | 100/100 | 10 | 119.4 ms | 14.6 ms / 16.1 ms | 270 | 156 | 0 |
| loss | k25a5 | before | 16 | 100/100 | 24 | 203.7 ms | 15.4 ms / 16.4 ms | 380 | 70 | 107 |
| loss | k25a5 | before | 64 | 100/100 | 24 | 124.1 ms | 15.2 ms / 18.1 ms | 380 | 224 | 0 |
| loss | k25a5 | now | 16 | 100/100 | 20 | 203.2 ms | 15.5 ms / 16.3 ms | 400 | 70 | 138 |
| loss | k25a5 | now | 64 | 100/100 | 20 | 123.2 ms | 15.9 ms / 20.0 ms | 400 | 227 | 0 |
| crash | k20a3 | before | 16 | 100/100 | 17 | 198.3 ms | 15.2 ms / 16.6 ms | 249 | 45 | 0 |
| crash | k20a3 | before | 64 | 100/100 | 17 | 127.7 ms | 14.7 ms / 17.2 ms | 249 | 153 | 12 |
| crash | k20a3 | now | 16 | 100/100 | 25 | 276.6 ms | 14.8 ms / 85.1 ms | 227 | 45 | 0 |
| crash | k20a3 | now | 64 | 100/100 | 25 | 197.9 ms | 14.7 ms / 98.4 ms | 227 | 138 | 0 |
| crash | k25a5 | before | 16 | 100/100 | 14 | 279.0 ms | 15.8 ms / 61.1 ms | 440 | 81 | 85 |
| crash | k25a5 | before | 64 | 100/100 | 14 | 127.2 ms | 15.0 ms / 16.5 ms | 430 | 241 | 0 |
| crash | k25a5 | now | 16 | 100/100 | 20 | 262.0 ms | 15.6 ms / 60.2 ms | 408 | 70 | 126 |
| crash | k25a5 | now | 64 | 100/100 | 20 | 121.3 ms | 14.8 ms / 17.7 ms | 400 | 245 | 82 |
| cpu | k20a3 | before | 16 | 100/100 | 27 | 961.0 ms | 17.0 ms / 114.5 ms | 319 | 43 | 97 |
| cpu | k20a3 | before | 64 | 100/100 | 27 | 861.0 ms | 104.1 ms / 281.2 ms | 469 | 156 | 880 |
| cpu | k20a3 | now | 16 | 100/100 | 18 | 967.7 ms | 77.3 ms / 111.1 ms | 327 | 49 | 149 |
| cpu | k20a3 | now | 64 | 100/100 | 18 | 932.7 ms | 126.2 ms / 401.3 ms | 550 | 171 | 1232 |
| cpu | k25a5 | before | 16 | 100/100 | 22 | 1.11 s | 80.2 ms / 109.5 ms | 555 | 70 | 268 |
| cpu | k25a5 | before | 64 | 100/100 | 22 | 967.6 ms | 198.3 ms / 421.4 ms | 1019 | 290 | 3135 |
| cpu | k25a5 | now | 16 | 100/100 | 24 | 945.1 ms | 17.3 ms / 114.1 ms | 439 | 60 | 111 |
| cpu | k25a5 | now | 64 | 100/100 | 24 | 937.2 ms | 114.0 ms / 317.9 ms | 800 | 265 | 1972 |

## 6. The most requests waiting at one node during the publications

| condition | config | version | median over nodes | maximum | node |
|---|---|---|---|---|---|
| lan | k20a3 | before | 20 | 20 | node-1 |
| lan | k20a3 | now | 20 | 20 | node-1 |
| lan | k25a5 | before | 25 | 25 | node-1 |
| lan | k25a5 | now | 25 | 25 | node-1 |
| wan | k20a3 | before | 20 | 20 | node-1 |
| wan | k20a3 | now | 20 | 20 | node-1 |
| wan | k25a5 | before | 25 | 25 | node-1 |
| wan | k25a5 | now | 25 | 25 | node-1 |
| loss | k20a3 | before | 20 | 20 | node-1 |
| loss | k20a3 | now | 20 | 20 | node-1 |
| loss | k25a5 | before | 25 | 25 | node-1 |
| loss | k25a5 | now | 25 | 25 | node-1 |
| crash | k20a3 | before | 22 | 25 | node-90 |
| crash | k20a3 | now | 22 | 26 | node-8 |
| crash | k25a5 | before | 28 | 50 | node-21 |
| crash | k25a5 | now | 28 | 30 | node-1 |
| cpu | k20a3 | before | 22 | 23 | node-1 |
| cpu | k20a3 | now | 22 | 23 | node-1 |
| cpu | k25a5 | before | 28 | 41 | node-43 |
| cpu | k25a5 | now | 28 | 50 | node-21 |

## 7. The run

Publications: the step's duration and the host's CPU use during it. Throttled: the share of the containers' CPU periods in which their limit stopped them, from the start of the publications to the end of the gateway's reads. Logs: errors, panics, and the warnings of lookups cut short.

| condition | config | version | publications | host CPU | throttled | errors | panics | cut short |
|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 0.8 min | 19% | no limit | 0 | 0 | 0 |
| lan | k20a3 | now | 0.8 min | 19% | no limit | 0 | 0 | 0 |
| lan | k25a5 | before | 0.8 min | 20% | no limit | 0 | 0 | 0 |
| lan | k25a5 | now | 0.8 min | 20% | no limit | 0 | 0 | 0 |
| wan | k20a3 | before | 1.0 min | 19% | no limit | 0 | 0 | 0 |
| wan | k20a3 | now | 1.0 min | 19% | no limit | 0 | 0 | 0 |
| wan | k25a5 | before | 1.0 min | 19% | no limit | 0 | 0 | 0 |
| wan | k25a5 | now | 1.0 min | 19% | no limit | 0 | 0 | 0 |
| loss | k20a3 | before | 1.3 min | 15% | no limit | 0 | 0 | 0 |
| loss | k20a3 | now | 1.3 min | 16% | no limit | 0 | 0 | 0 |
| loss | k25a5 | before | 1.2 min | 17% | no limit | 0 | 0 | 0 |
| loss | k25a5 | now | 1.2 min | 17% | no limit | 0 | 0 | 0 |
| crash | k20a3 | before | 3.5 min | 7% | no limit | 0 | 0 | 0 |
| crash | k20a3 | now | 3.5 min | 7% | no limit | 0 | 0 | 0 |
| crash | k25a5 | before | 3.9 min | 6% | no limit | 0 | 0 | 0 |
| crash | k25a5 | now | 3.7 min | 6% | no limit | 0 | 0 | 0 |
| cpu | k20a3 | before | 3.9 min | 6% | 0.2% | 0 | 0 | 0 |
| cpu | k20a3 | now | 3.9 min | 6% | 0.1% | 0 | 0 | 0 |
| cpu | k25a5 | before | 4.0 min | 6% | 0.1% | 0 | 0 | 0 |
| cpu | k25a5 | now | 3.9 min | 6% | 0.2% | 0 | 0 | 0 |
