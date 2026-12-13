# Publication retry on 127 nodes

Before is 6d4d965. Retry is 1ccb034. All times are in milliseconds. KiB and STORE datagrams are means per publication across all nodes. Copies count matching local records at the first sample. Enough counts degraded rounds with at least the expected number of copies. Missing counts the closest live replicas without the record at the first and second samples.

| Network | N | Degraded | Rejected | Enough | Acks | Copies | Missing first / later | GETs found | Median / p95 / p99 / max | KiB | STORE KiB | STORE datagrams | Already held |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| crash 20/3 before | 20 | 1 | 0 | 1 | 399/400 | 400 | 4 / 4 | 1980/1980 | 2123.9 / 7123.1 / 9612.8 / 9612.8 | 791.57 | 330.11 | 282.60 | 1 |
| crash 20/3 retry | 20 | 0 | 0 | 0 | 399/399 | 399 | 3 / 3 | 1980/1980 | 2097.8 / 9582.4 / 10072.9 / 10072.9 | 815.00 | 342.03 | 292.80 | 3 |
