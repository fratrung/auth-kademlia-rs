## 1. Lookups, by kind

The three parts of each network together. Requests and durations: median / p99 / maximum.


### nodes

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 0 | 20 / 20 / 20 | 1.2 ms / 1.6 ms / 1.8 ms | nodes 100 |
| lan | k20a3 | now | 100 | 0 | 20 / 20 / 20 | 1.3 ms / 1.9 ms / 1.9 ms | nodes 100 |
| lan | k25a5 | before | 100 | 0 | 25 / 25 / 25 | 1.5 ms / 2.0 ms / 2.1 ms | nodes 100 |
| lan | k25a5 | now | 100 | 0 | 25 / 25 / 25 | 1.6 ms / 2.2 ms / 2.4 ms | nodes 100 |
| wan | k20a3 | before | 100 | 0 | 20 / 20 / 20 | 29.3 ms / 30.2 ms / 30.2 ms | nodes 100 |
| wan | k20a3 | now | 100 | 0 | 20 / 20 / 20 | 29.9 ms / 30.9 ms / 31.2 ms | nodes 100 |
| wan | k25a5 | before | 100 | 0 | 25 / 25 / 25 | 29.6 ms / 30.8 ms / 31.0 ms | nodes 100 |
| wan | k25a5 | now | 100 | 0 | 25 / 25 / 25 | 30.3 ms / 31.3 ms / 31.4 ms | nodes 100 |
| loss | k20a3 | before | 100 | 0 | 20 / 20 / 20 | 29.8 ms / 531.3 ms / 531.8 ms | nodes 100 |
| loss | k20a3 | now | 100 | 0 | 20 / 20 / 20 | 30.2 ms / 91.2 ms / 165.4 ms | nodes 100 |
| loss | k25a5 | before | 100 | 0 | 25 / 25 / 25 | 30.0 ms / 122.7 ms / 124.5 ms | nodes 100 |
| loss | k25a5 | now | 100 | 0 | 25 / 25 / 25 | 30.6 ms / 91.0 ms / 516.0 ms | nodes 100 |
| crash | k20a3 | before | 100 | 1 | 20 / 25 / 25 | 29.9 ms / 7.53 s / 10.04 s | nodes 100 |
| crash | k20a3 | now | 100 | 0 | 20 / 25 / 26 | 30.4 ms / 5.03 s / 5.03 s | nodes 100 |
| crash | k25a5 | before | 100 | 1 | 25 / 29 / 31 | 30.1 ms / 5.06 s / 10.01 s | nodes 100 |
| crash | k25a5 | now | 100 | 0 | 25 / 31 / 32 | 30.8 ms / 5.05 s / 5.58 s | nodes 100 |
| cpu | k20a3 | before | 100 | 1 | 20 / 23 / 26 | 29.7 ms / 10.01 s / 10.06 s | nodes 100 |
| cpu | k20a3 | now | 100 | 0 | 20 / 25 / 28 | 30.5 ms / 5.06 s / 5.06 s | nodes 100 |
| cpu | k25a5 | before | 100 | 1 | 25 / 29 / 30 | 30.1 ms / 7.60 s / 10.01 s | nodes 100 |
| cpu | k25a5 | now | 100 | 0 | 25 / 31 / 32 | 31.0 ms / 5.03 s / 5.03 s | nodes 100 |

### value

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 10805 | 0 | 3 / 3 / 6 | 1.6 ms / 5.1 ms / 24.0 ms | found 10805 |
| lan | k20a3 | now | 10791 | 0 | 3 / 4 / 6 | 1.7 ms / 5.2 ms / 22.8 ms | found 10791 |
| lan | k25a5 | before | 10280 | 0 | 5 / 5 / 10 | 1.9 ms / 6.5 ms / 24.5 ms | found 10280 |
| lan | k25a5 | now | 10292 | 0 | 5 / 6 / 10 | 2.1 ms / 6.1 ms / 24.1 ms | found 10292 |
| wan | k20a3 | before | 10788 | 0 | 3 / 3 / 6 | 14.6 ms / 18.1 ms / 59.4 ms | found 10788 |
| wan | k20a3 | now | 10781 | 0 | 3 / 4 / 6 | 14.6 ms / 18.2 ms / 61.2 ms | found 10781 |
| wan | k25a5 | before | 10262 | 0 | 5 / 5 / 10 | 14.9 ms / 18.2 ms / 59.1 ms | found 10262 |
| wan | k25a5 | now | 10286 | 0 | 5 / 7 / 10 | 14.9 ms / 18.1 ms / 62.8 ms | found 10286 |
| loss | k20a3 | before | 10786 | 0 | 3 / 3 / 6 | 14.6 ms / 18.7 ms / 62.5 ms | found 10786 |
| loss | k20a3 | now | 10783 | 0 | 3 / 4 / 6 | 14.6 ms / 18.6 ms / 45.5 ms | found 10783 |
| loss | k25a5 | before | 10283 | 0 | 5 / 5 / 10 | 14.6 ms / 19.6 ms / 146.5 ms | found 10283 |
| loss | k25a5 | now | 10271 | 0 | 5 / 6 / 10 | 14.6 ms / 19.6 ms / 60.6 ms | found 10271 |
| crash | k20a3 | before | 8080 | 0 | 3 / 3 / 6 | 15.2 ms / 32.1 ms / 2.53 s | found 8080 |
| crash | k20a3 | now | 8070 | 0 | 3 / 4 / 8 | 15.2 ms / 32.6 ms / 532.7 ms | found 8070 |
| crash | k25a5 | before | 7591 | 0 | 5 / 5 / 10 | 15.0 ms / 30.7 ms / 2.53 s | found 7591 |
| crash | k25a5 | now | 7566 | 0 | 5 / 5 / 10 | 15.0 ms / 30.7 ms / 59.2 ms | found 7566 |
| cpu | k20a3 | before | 8089 | 0 | 3 / 3 / 6 | 15.3 ms / 99.3 ms / 2.53 s | found 8089 |
| cpu | k20a3 | now | 8069 | 0 | 3 / 5 / 9 | 15.4 ms / 96.2 ms / 530.7 ms | found 8069 |
| cpu | k25a5 | before | 7580 | 0 | 5 / 5 / 10 | 15.1 ms / 98.8 ms / 2.53 s | found 7580 |
| cpu | k25a5 | now | 7589 | 0 | 5 / 7 / 11 | 15.2 ms / 85.2 ms / 298.3 ms | found 7589 |

### value_with_deadline

| condition | config | version | lookups | cut short | requests | duration | ends |
|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 1979 | 0 | 20 / 24 / 29 | 2.8 ms / 5.6 ms / 6.9 ms | not_found 1979 |
| lan | k20a3 | now | 1979 | 0 | 20 / 24 / 32 | 3.1 ms / 5.5 ms / 7.3 ms | not_found 1979 |
| lan | k25a5 | before | 2476 | 0 | 25 / 27 / 33 | 4.2 ms / 7.6 ms / 9.4 ms | not_found 2476 |
| lan | k25a5 | now | 2476 | 0 | 25 / 27 / 34 | 4.7 ms / 8.2 ms / 10.5 ms | not_found 2476 |
| wan | k20a3 | before | 1984 | 0 | 20 / 23 / 33 | 16.8 ms / 45.8 ms / 49.2 ms | not_found 1984 |
| wan | k20a3 | now | 1983 | 0 | 20 / 24 / 29 | 17.6 ms / 46.4 ms / 49.3 ms | not_found 1983 |
| wan | k25a5 | before | 2484 | 0 | 25 / 27 / 33 | 18.1 ms / 40.8 ms / 49.2 ms | not_found 2484 |
| wan | k25a5 | now | 2482 | 0 | 25 / 27 / 33 | 18.4 ms / 40.6 ms / 48.8 ms | not_found 2482 |
| loss | k20a3 | before | 1986 | 0 | 20 / 24 / 33 | 17.0 ms / 134.5 ms / 545.7 ms | not_found 1986 |
| loss | k20a3 | now | 1983 | 0 | 20 / 23 / 29 | 17.7 ms / 113.8 ms / 546.9 ms | not_found 1983 |
| loss | k25a5 | before | 2479 | 0 | 25 / 26 / 33 | 18.5 ms / 515.6 ms / 535.8 ms | not_found 2479 |
| loss | k25a5 | now | 2479 | 0 | 25 / 26 / 32 | 18.9 ms / 136.4 ms / 2.00 s | incomplete 1, not_found 2478 |
| crash | k20a3 | before | 1988 | 0 | 20 / 24 / 33 | 18.0 ms / 2.00 s / 2.00 s | incomplete 512, not_found 1476 |
| crash | k20a3 | now | 1983 | 0 | 20 / 23 / 32 | 18.6 ms / 2.00 s / 2.00 s | incomplete 519, not_found 1464 |
| crash | k25a5 | before | 2474 | 0 | 25 / 29 / 49 | 20.0 ms / 2.00 s / 2.00 s | incomplete 633, not_found 1841 |
| crash | k25a5 | now | 2484 | 0 | 25 / 30 / 48 | 20.4 ms / 2.00 s / 2.00 s | incomplete 690, not_found 1794 |
| cpu | k20a3 | before | 1978 | 0 | 20 / 23 / 30 | 18.3 ms / 2.00 s / 2.00 s | incomplete 567, not_found 1411 |
| cpu | k20a3 | now | 1989 | 0 | 20 / 23 / 28 | 19.1 ms / 2.00 s / 2.00 s | incomplete 544, not_found 1445 |
| cpu | k25a5 | before | 2481 | 0 | 25 / 29 / 49 | 20.2 ms / 2.00 s / 2.00 s | incomplete 661, not_found 1820 |
| cpu | k25a5 | now | 2474 | 0 | 25 / 29 / 48 | 21.3 ms / 2.00 s / 2.00 s | incomplete 620, not_found 1854 |

Log entries the nodes dropped before they were taken: 0.

## 2. Publications

Duration: median / p99 / maximum. Degraded: stored/expected, times.

| condition | config | version | complete | degraded | replicas of the degraded | duration |
|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 0 | – | 7.9 ms / 11.1 ms / 12.7 ms |
| lan | k20a3 | now | 100 | 0 | – | 8.3 ms / 11.2 ms / 11.5 ms |
| lan | k25a5 | before | 100 | 0 | – | 10.7 ms / 13.2 ms / 13.9 ms |
| lan | k25a5 | now | 100 | 0 | – | 12.0 ms / 13.9 ms / 15.6 ms |
| wan | k20a3 | before | 100 | 0 | – | 64.5 ms / 95.9 ms / 96.7 ms |
| wan | k20a3 | now | 100 | 0 | – | 66.4 ms / 97.1 ms / 97.3 ms |
| wan | k25a5 | before | 100 | 0 | – | 66.0 ms / 95.6 ms / 96.6 ms |
| wan | k25a5 | now | 100 | 0 | – | 67.2 ms / 96.6 ms / 96.9 ms |
| loss | k20a3 | before | 100 | 0 | – | 150.4 ms / 650.1 ms / 1.08 s |
| loss | k20a3 | now | 100 | 0 | – | 149.9 ms / 582.6 ms / 595.1 ms |
| loss | k25a5 | before | 100 | 0 | – | 160.3 ms / 614.4 ms / 651.6 ms |
| loss | k25a5 | now | 99 | 1 | 24/25 ×1 | 154.9 ms / 2.05 s / 2.58 s |
| crash | k20a3 | before | 95 | 5 | 19/20 ×3, 18/21 ×1, 18/20 ×1 | 2.05 s / 9.56 s / 12.54 s |
| crash | k20a3 | now | 99 | 1 | 19/20 ×1 | 2.05 s / 7.05 s / 7.10 s |
| crash | k25a5 | before | 96 | 4 | 24/25 ×2, 23/25 ×1, 19/24 ×1 | 2.05 s / 7.08 s / 12.51 s |
| crash | k25a5 | now | 96 | 4 | 24/25 ×4 | 2.05 s / 7.07 s / 7.70 s |
| cpu | k20a3 | before | 97 | 3 | 19/20 ×2, 16/20 ×1 | 2.05 s / 12.08 s / 12.51 s |
| cpu | k20a3 | now | 93 | 7 | 19/20 ×6, 18/20 ×1 | 2.05 s / 7.08 s / 7.13 s |
| cpu | k25a5 | before | 94 | 6 | 24/25 ×3, 23/26 ×1, 23/25 ×2 | 2.05 s / 9.62 s / 12.51 s |
| cpu | k25a5 | now | 96 | 4 | 24/25 ×4 | 2.05 s / 7.09 s / 7.10 s |

## 3. Reads after each publication

Every other live node reads the new DID once the publication has returned. Duration of the reads that asked the network: median / p95 / p99 / maximum.

| condition | config | version | found | from a local copy | from the network | duration |
|---|---|---|---|---|---|---|
| lan | k20a3 | before | 12600/12600 | 1979 | 10621 | 1.7 ms / 3.7 ms / 4.9 ms / 15.1 ms |
| lan | k20a3 | now | 12600/12600 | 1979 | 10621 | 1.8 ms / 3.8 ms / 5.0 ms / 10.2 ms |
| lan | k25a5 | before | 12600/12600 | 2476 | 10124 | 2.0 ms / 4.2 ms / 5.6 ms / 19.3 ms |
| lan | k25a5 | now | 12600/12600 | 2476 | 10124 | 2.2 ms / 4.5 ms / 6.1 ms / 12.8 ms |
| wan | k20a3 | before | 12600/12600 | 1984 | 10616 | 14.6 ms / 16.9 ms / 18.2 ms / 44.5 ms |
| wan | k20a3 | now | 12600/12600 | 1983 | 10617 | 14.7 ms / 17.0 ms / 18.3 ms / 44.1 ms |
| wan | k25a5 | before | 12600/12600 | 2484 | 10116 | 15.0 ms / 17.2 ms / 18.2 ms / 47.4 ms |
| wan | k25a5 | now | 12600/12600 | 2482 | 10118 | 15.0 ms / 17.2 ms / 18.2 ms / 46.3 ms |
| loss | k20a3 | before | 12600/12600 | 1986 | 10614 | 14.7 ms / 17.2 ms / 18.7 ms / 62.5 ms |
| loss | k20a3 | now | 12600/12600 | 1983 | 10617 | 14.7 ms / 17.2 ms / 18.7 ms / 45.6 ms |
| loss | k25a5 | before | 12600/12600 | 2479 | 10121 | 14.7 ms / 17.9 ms / 19.7 ms / 146.6 ms |
| loss | k25a5 | now | 12600/12600 | 2479 | 10121 | 14.7 ms / 18.2 ms / 19.8 ms / 45.9 ms |
| crash | k20a3 | before | 9900/9900 | 1980 | 7920 | 15.3 ms / 29.6 ms / 32.2 ms / 2.53 s |
| crash | k20a3 | now | 9900/9900 | 1978 | 7922 | 15.4 ms / 29.8 ms / 32.7 ms / 532.8 ms |
| crash | k25a5 | before | 9900/9900 | 2469 | 7431 | 15.1 ms / 28.2 ms / 30.9 ms / 2.53 s |
| crash | k25a5 | now | 9900/9900 | 2476 | 7424 | 15.1 ms / 21.3 ms / 30.9 ms / 57.7 ms |
| cpu | k20a3 | before | 9900/9900 | 1973 | 7927 | 15.4 ms / 29.8 ms / 32.2 ms / 2.53 s |
| cpu | k20a3 | now | 9900/9900 | 1989 | 7911 | 15.5 ms / 29.6 ms / 31.4 ms / 530.8 ms |
| cpu | k25a5 | before | 9900/9900 | 2474 | 7426 | 15.2 ms / 28.3 ms / 32.2 ms / 2.53 s |
| cpu | k25a5 | now | 9900/9900 | 2467 | 7433 | 15.3 ms / 23.8 ms / 31.0 ms / 35.9 ms |

## 4. Copies in storage once the publication has returned

Copies: the nodes that found the record in their own storage, node-1 only where it was asked. Counted: the replicas the publication reported as having stored the record, and those that already held it where the data keeps them (`acknowledged`); in this campaign's data only the first, and node-1 was not asked.

| condition | config | version | rounds | copies per round, median (min–max) | rounds with fewer than counted − 1 | counted − 1 | as many as counted | more | other outcomes |
|---|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 20 (19–20) | 0 | 21 | 79 | 0 | – |
| lan | k20a3 | now | 100 | 20 (19–20) | 0 | 21 | 79 | 0 | – |
| lan | k25a5 | before | 100 | 25 (24–25) | 0 | 24 | 76 | 0 | – |
| lan | k25a5 | now | 100 | 25 (24–25) | 0 | 24 | 76 | 0 | – |
| wan | k20a3 | before | 100 | 20 (19–20) | 0 | 16 | 84 | 0 | – |
| wan | k20a3 | now | 100 | 20 (19–20) | 0 | 17 | 83 | 0 | – |
| wan | k25a5 | before | 100 | 25 (24–25) | 0 | 16 | 84 | 0 | – |
| wan | k25a5 | now | 100 | 25 (24–25) | 0 | 18 | 82 | 0 | – |
| loss | k20a3 | before | 100 | 20 (19–20) | 0 | 13 | 80 | 7 | – |
| loss | k20a3 | now | 100 | 20 (19–20) | 0 | 17 | 76 | 7 | – |
| loss | k25a5 | before | 100 | 25 (24–25) | 0 | 20 | 73 | 7 | – |
| loss | k25a5 | now | 100 | 25 (24–25) | 0 | 19 | 66 | 15 | – |
| crash | k20a3 | before | 100 | 20 (18–20) | 0 | 17 | 73 | 10 | – |
| crash | k20a3 | now | 100 | 20 (17–20) | 0 | 18 | 76 | 6 | – |
| crash | k25a5 | before | 100 | 25 (19–25) | 0 | 19 | 75 | 6 | – |
| crash | k25a5 | now | 100 | 25 (20–25) | 0 | 18 | 71 | 11 | – |
| cpu | k20a3 | before | 100 | 20 (15–20) | 0 | 20 | 71 | 9 | – |
| cpu | k20a3 | now | 100 | 20 (19–20) | 0 | 10 | 78 | 12 | – |
| cpu | k25a5 | before | 100 | 25 (20–25) | 0 | 17 | 63 | 20 | – |
| cpu | k25a5 | now | 100 | 25 (21–25) | 0 | 24 | 70 | 6 | – |

### The replicas due

The replicas due: the `k` running nodes closest to the DID, each id derived from the node's name as testbed/node.rs does. node-1 is left out where it was not asked. Without copy: the replicas due that held no record of the DID, or another one, right after the publication returned; later: those that held none then and held it when looked at again, where the data has that look. Look failed: the replicas due whose look right after the publication failed, what they held then unknown. Beyond: rounds where a node outside the replicas due held a copy.

| condition | config | version | rounds | node-1 due | each held a copy | rounds with one without, complete / degraded | replicas due without copy | later | look failed | beyond |
|---|---|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 100 | 21 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| lan | k20a3 | now | 100 | 21 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| lan | k25a5 | before | 100 | 24 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| lan | k25a5 | now | 100 | 24 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| wan | k20a3 | before | 100 | 16 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| wan | k20a3 | now | 100 | 17 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| wan | k25a5 | before | 100 | 16 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| wan | k25a5 | now | 100 | 18 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| loss | k20a3 | before | 100 | 14 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| loss | k20a3 | now | 100 | 17 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| loss | k25a5 | before | 100 | 21 | 100 | 0 / 0 | 0 | – | 0 | 0 |
| loss | k25a5 | now | 100 | 21 | 97 | 3 / 0 | 3 | – | 0 | 3 |
| crash | k20a3 | before | 100 | 18 | 94 | 5 / 1 | 7 | – | 0 | 5 |
| crash | k20a3 | now | 100 | 16 | 97 | 3 / 0 | 7 | – | 0 | 1 |
| crash | k25a5 | before | 100 | 20 | 94 | 5 / 1 | 14 | – | 0 | 3 |
| crash | k25a5 | now | 100 | 15 | 92 | 8 / 0 | 14 | – | 0 | 5 |
| cpu | k20a3 | before | 100 | 21 | 95 | 4 / 1 | 9 | – | 0 | 3 |
| cpu | k20a3 | now | 100 | 10 | 87 | 12 / 1 | 13 | – | 0 | 12 |
| cpu | k25a5 | before | 100 | 19 | 93 | 5 / 2 | 15 | – | 0 | 5 |
| cpu | k25a5 | now | 100 | 26 | 96 | 3 / 1 | 8 | – | 0 | 1 |

### Each degraded publication

Replicas due without copy, right after the publication returned, and on the later look where the data has it; those whose look failed then are marked.

| condition | config | version | round | duration | stored / expected | node-1 due | replicas due without copy |
|---|---|---|---|---|---|---|---|
| loss | k25a5 | now | 91 | 2.58 s | 24 / 25 | no, not asked | none |
| crash | k20a3 | before | 2 | 12.54 s | 18 / 21 | no, not asked | node-12, node-123 |
| crash | k20a3 | before | 6 | 5.05 s | 19 / 20 | no, not asked | none |
| crash | k20a3 | before | 12 | 2.53 s | 19 / 20 | no, not asked | none |
| crash | k20a3 | before | 21 | 2.53 s | 19 / 20 | no, not asked | none |
| crash | k20a3 | before | 67 | 2.53 s | 18 / 20 | no, not asked | none |
| crash | k20a3 | now | 35 | 2.53 s | 19 / 20 | no, not asked | none |
| crash | k25a5 | before | 1 | 12.51 s | 19 / 24 | no, not asked | node-2, node-51, node-97, node-57, node-13, node-45 |
| crash | k25a5 | before | 32 | 2.53 s | 24 / 25 | no, not asked | none |
| crash | k25a5 | before | 38 | 2.53 s | 23 / 25 | no, not asked | none |
| crash | k25a5 | before | 69 | 2.58 s | 24 / 25 | no, not asked | none |
| crash | k25a5 | now | 3 | 2.59 s | 24 / 25 | no, not asked | none |
| crash | k25a5 | now | 9 | 2.53 s | 24 / 25 | no, not asked | none |
| crash | k25a5 | now | 16 | 2.54 s | 24 / 25 | no, not asked | none |
| crash | k25a5 | now | 24 | 2.58 s | 24 / 25 | no, not asked | none |
| cpu | k20a3 | before | 3 | 12.51 s | 16 / 20 | no, not asked | node-51, node-2, node-57, node-45, node-13 |
| cpu | k20a3 | before | 62 | 2.53 s | 19 / 20 | no, not asked | none |
| cpu | k20a3 | before | 79 | 2.53 s | 19 / 20 | no, not asked | none |
| cpu | k20a3 | now | 4 | 5.05 s | 19 / 20 | no, not asked | none |
| cpu | k20a3 | now | 10 | 5.03 s | 19 / 20 | no, not asked | none |
| cpu | k20a3 | now | 14 | 2.59 s | 19 / 20 | no, not asked | node-89 |
| cpu | k20a3 | now | 19 | 2.53 s | 18 / 20 | no, not asked | none |
| cpu | k20a3 | now | 26 | 2.58 s | 19 / 20 | no, not asked | none |
| cpu | k20a3 | now | 40 | 2.53 s | 19 / 20 | no, not asked | none |
| cpu | k20a3 | now | 43 | 2.53 s | 19 / 20 | no, not asked | none |
| cpu | k25a5 | before | 8 | 12.51 s | 23 / 26 | no, not asked | node-12, node-123 |
| cpu | k25a5 | before | 13 | 5.03 s | 23 / 25 | no, not asked | none |
| cpu | k25a5 | before | 15 | 2.58 s | 24 / 25 | no, not asked | none |
| cpu | k25a5 | before | 17 | 2.53 s | 24 / 25 | no, not asked | node-109 |
| cpu | k25a5 | before | 30 | 2.58 s | 23 / 25 | no, not asked | none |
| cpu | k25a5 | before | 46 | 2.53 s | 24 / 25 | no, not asked | none |
| cpu | k25a5 | now | 3 | 2.54 s | 24 / 25 | yes, not asked | none |
| cpu | k25a5 | now | 5 | 5.01 s | 24 / 25 | no, not asked | node-79 |
| cpu | k25a5 | now | 15 | 2.53 s | 24 / 25 | no, not asked | none |
| cpu | k25a5 | now | 80 | 2.53 s | 24 / 25 | yes, not asked | none |

## 5. The gateway, node-10, reading the 100 DIDs

Reads that asked the network: median / maximum. Waiting: the most requests node-10 kept waiting at one time. Drops: UDP receive-buffer drops at node-10 (runner.log).

| condition | config | version | at once | found | from a local copy | total | from the network | FindValue datagrams | waiting | drops |
|---|---|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 16 | 100/100 | 8 | 99.9 ms | 2.2 ms / 3.6 ms | 276 | 42 | 31 |
| lan | k20a3 | before | 64 | 100/100 | 8 | 135.0 ms | 4.6 ms / 24.0 ms | 284 | 108 | 174 |
| lan | k20a3 | now | 16 | 100/100 | 15 | 102.6 ms | 1.7 ms / 4.2 ms | 255 | 38 | 0 |
| lan | k20a3 | now | 64 | 100/100 | 15 | 109.1 ms | 4.8 ms / 22.9 ms | 274 | 116 | 151 |
| lan | k25a5 | before | 16 | 100/100 | 22 | 107.4 ms | 2.8 ms / 4.9 ms | 390 | 56 | 50 |
| lan | k25a5 | before | 64 | 100/100 | 22 | 119.8 ms | 7.8 ms / 24.6 ms | 395 | 151 | 214 |
| lan | k25a5 | now | 16 | 100/100 | 16 | 130.6 ms | 2.6 ms / 23.0 ms | 440 | 66 | 73 |
| lan | k25a5 | now | 64 | 100/100 | 16 | 105.7 ms | 4.6 ms / 24.2 ms | 440 | 149 | 116 |
| wan | k20a3 | before | 16 | 100/100 | 14 | 242.2 ms | 14.9 ms / 59.5 ms | 264 | 45 | 35 |
| wan | k20a3 | before | 64 | 100/100 | 14 | 120.3 ms | 14.3 ms / 16.0 ms | 258 | 153 | 0 |
| wan | k20a3 | now | 16 | 100/100 | 18 | 298.3 ms | 15.1 ms / 61.2 ms | 256 | 48 | 70 |
| wan | k20a3 | now | 64 | 100/100 | 18 | 113.1 ms | 14.4 ms / 15.4 ms | 246 | 147 | 0 |
| wan | k25a5 | before | 16 | 100/100 | 27 | 245.5 ms | 15.0 ms / 59.1 ms | 375 | 75 | 218 |
| wan | k25a5 | before | 64 | 100/100 | 27 | 117.4 ms | 14.4 ms / 15.8 ms | 365 | 245 | 0 |
| wan | k25a5 | now | 16 | 100/100 | 16 | 343.9 ms | 15.5 ms / 62.9 ms | 470 | 75 | 551 |
| wan | k25a5 | now | 64 | 100/100 | 16 | 121.4 ms | 14.6 ms / 18.3 ms | 420 | 235 | 211 |
| loss | k20a3 | before | 16 | 100/100 | 14 | 242.9 ms | 15.1 ms / 61.1 ms | 271 | 48 | 99 |
| loss | k20a3 | before | 64 | 100/100 | 14 | 120.4 ms | 14.4 ms / 15.2 ms | 258 | 156 | 0 |
| loss | k20a3 | now | 16 | 100/100 | 17 | 198.1 ms | 15.3 ms / 16.2 ms | 249 | 45 | 11 |
| loss | k20a3 | now | 64 | 100/100 | 17 | 124.1 ms | 14.3 ms / 15.4 ms | 249 | 153 | 0 |
| loss | k25a5 | before | 16 | 100/100 | 19 | 292.3 ms | 15.0 ms / 61.6 ms | 411 | 75 | 197 |
| loss | k25a5 | before | 64 | 100/100 | 19 | 123.8 ms | 14.5 ms / 16.9 ms | 405 | 250 | 17 |
| loss | k25a5 | now | 16 | 100/100 | 25 | 251.9 ms | 15.2 ms / 60.6 ms | 379 | 70 | 91 |
| loss | k25a5 | now | 64 | 100/100 | 25 | 117.5 ms | 14.5 ms / 16.1 ms | 375 | 245 | 8 |
| crash | k20a3 | before | 16 | 100/100 | 20 | 191.6 ms | 14.8 ms / 15.7 ms | 240 | 43 | 0 |
| crash | k20a3 | before | 64 | 100/100 | 20 | 124.3 ms | 14.3 ms / 16.1 ms | 240 | 147 | 0 |
| crash | k20a3 | now | 16 | 100/100 | 26 | 239.9 ms | 14.9 ms / 59.4 ms | 226 | 45 | 0 |
| crash | k20a3 | now | 64 | 100/100 | 26 | 115.4 ms | 14.3 ms / 16.3 ms | 222 | 144 | 0 |
| crash | k25a5 | before | 16 | 100/100 | 20 | 196.9 ms | 15.2 ms / 15.9 ms | 400 | 71 | 0 |
| crash | k25a5 | before | 64 | 100/100 | 20 | 112.7 ms | 14.8 ms / 18.5 ms | 400 | 255 | 6 |
| crash | k25a5 | now | 16 | 100/100 | 29 | 243.6 ms | 15.6 ms / 59.2 ms | 359 | 65 | 29 |
| crash | k25a5 | now | 64 | 100/100 | 29 | 115.5 ms | 14.8 ms / 18.0 ms | 355 | 230 | 62 |
| cpu | k20a3 | before | 16 | 100/100 | 19 | 933.5 ms | 16.5 ms / 112.7 ms | 266 | 36 | 0 |
| cpu | k20a3 | before | 64 | 100/100 | 19 | 3.00 s | 102.2 ms / 2.52 s | 408 | 121 | 813 |
| cpu | k20a3 | now | 16 | 100/100 | 21 | 985.5 ms | 15.9 ms / 106.8 ms | 282 | 41 | 72 |
| cpu | k20a3 | now | 64 | 100/100 | 21 | 798.9 ms | 112.2 ms / 415.4 ms | 530 | 198 | 1152 |
| cpu | k25a5 | before | 16 | 100/100 | 23 | 837.4 ms | 16.7 ms / 110.1 ms | 439 | 55 | 119 |
| cpu | k25a5 | before | 64 | 100/100 | 23 | 920.6 ms | 100.1 ms / 301.2 ms | 540 | 172 | 1008 |
| cpu | k25a5 | now | 16 | 100/100 | 22 | 938.6 ms | 17.8 ms / 113.1 ms | 604 | 97 | 308 |
| cpu | k25a5 | now | 64 | 100/100 | 22 | 887.6 ms | 96.5 ms / 298.4 ms | 685 | 231 | 1373 |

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
| crash | k20a3 | before | 22 | 23 | node-1 |
| crash | k20a3 | now | 22 | 27 | node-57 |
| crash | k25a5 | before | 28 | 41 | node-107 |
| crash | k25a5 | now | 27 | 58 | node-13 |
| cpu | k20a3 | before | 22 | 23 | node-1 |
| cpu | k20a3 | now | 22 | 23 | node-1 |
| cpu | k25a5 | before | 28 | 115 | node-79 |
| cpu | k25a5 | now | 28 | 32 | node-58 |

## 7. The run

Publications: the step's duration and the host's CPU use during it. Throttled: the share of the containers' CPU periods in which their limit stopped them, from the start of the publications to the end of the gateway's reads. Logs: errors, panics, and the warnings of lookups cut short.

| condition | config | version | publications | host CPU | throttled | errors | panics | cut short |
|---|---|---|---|---|---|---|---|---|
| lan | k20a3 | before | 0.1 min | 53% | no limit | 0 | 0 | 0 |
| lan | k20a3 | now | 0.1 min | 51% | no limit | 0 | 0 | 0 |
| lan | k25a5 | before | 0.1 min | 57% | no limit | 0 | 0 | 0 |
| lan | k25a5 | now | 0.1 min | 55% | no limit | 0 | 0 | 0 |
| wan | k20a3 | before | 0.3 min | 27% | no limit | 0 | 0 | 0 |
| wan | k20a3 | now | 0.3 min | 27% | no limit | 0 | 0 | 0 |
| wan | k25a5 | before | 0.3 min | 28% | no limit | 0 | 0 | 0 |
| wan | k25a5 | now | 0.3 min | 29% | no limit | 0 | 0 | 0 |
| loss | k20a3 | before | 0.6 min | 18% | no limit | 0 | 0 | 0 |
| loss | k20a3 | now | 0.6 min | 19% | no limit | 0 | 0 | 0 |
| loss | k25a5 | before | 0.6 min | 19% | no limit | 0 | 0 | 0 |
| loss | k25a5 | now | 0.6 min | 18% | no limit | 0 | 0 | 0 |
| crash | k20a3 | before | 3.4 min | 3% | no limit | 0 | 0 | 1 |
| crash | k20a3 | now | 2.9 min | 3% | no limit | 0 | 0 | 0 |
| crash | k25a5 | before | 3.5 min | 3% | no limit | 0 | 0 | 1 |
| crash | k25a5 | now | 3.1 min | 4% | no limit | 0 | 0 | 0 |
| cpu | k20a3 | before | 3.6 min | 2% | 0.1% | 0 | 0 | 1 |
| cpu | k20a3 | now | 3.4 min | 3% | 0.1% | 0 | 0 | 0 |
| cpu | k25a5 | before | 3.9 min | 3% | 0.1% | 0 | 0 | 1 |
| cpu | k25a5 | now | 3.3 min | 3% | 0.1% | 0 | 0 | 0 |
