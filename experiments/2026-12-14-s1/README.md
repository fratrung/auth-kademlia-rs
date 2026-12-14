# S1 through both passes, 2026-12-14

[Section 21 of EXPERIMENTS.md](../../EXPERIMENTS.md#21-s1-through-both-passes-on-bf87ed7)
reports the full series. The pilot tested the measurement procedure and
contributes no rounds to the results.

| Directory | Local time | Rounds per condition | Total |
|---|---|---:|---:|
| `pilot-2/` | 13:31:47–13:39:26 | 2 | 14 |
| `full/` | 13:39:52–14:48:26 | 20 | 140 |

The first pilot attempt stopped at the host settings check before any round.
The successful runs used WAN Europe, no injected packet loss, three seeds,
`alpha = 3`, one rotation and a 100 s observation limit. With 127 nodes and
`k = 20`, 0, 1, 5, 10 or 19 neighbours lied in ListKeys. With 10 nodes and
`k = 3`, the counts were 0 and 2. A restarted replica began empty.

## Build and host

Both runs used the following inputs and image. Each `console.log` records
the build and the binary hashes.

- Revision `bf87ed7cae4195f7c2e1bf0d73aa7b9558dd48ee`.
- Image `sha256:dba3bef001c453385c5f3796a5dc040f618265c6d544297aa4141cc99b14147e`.
- Local Cargo.lock SHA-256 `af495fbc7cc79e8899670e1db10922d70e7f756cbeb4421637e77e6f8fd2124f`.
  The lock file is untracked. Check its hash before rebuilding.
- Linux `net.ipv4.neigh.default.gc_thresh1/2/3` of 4096, 16384 and 32768
  respectively and `net.core.netdev_max_backlog=65536` for both phases.
  Check these again after reboot. See the [host setup](../../testbed/README.md).

## Files

- `data/runner.log` gives the order, times, exit codes, host and UDP drops
  and network log checks. Both runs ended with zero measured drops.
- `data/*.txt.gz` contains step output, including both network log reports.
- `data/*.json.gz` contains the seven schema 2 series per run. Each final
  series matched its checkpoint byte for byte. The archive keeps one copy.
  Gzip headers omit the original name and timestamp.
- `event.json` records the wrapper result. Only the directory was changed
  to a repository-relative path for publication. The wrapper was local
  during measurement and first committed in `0e47b1f`.

Read a series with `zcat full/data/sync-k3-wan-eu-liars2.json.gz`. In
round 8 node-7 held the current record before node-10 restarted. Neither
pass selected node-7. The trace shows the selected nodes, without the
list of all contacts known at selection time.

## Reproduction

From the repository root at the revision above, run the dedicated driver
with a new directory for each phase. Review both network reports and all
seven pilot series before starting the full run.

```sh
python3 testbed/run_s1.py /tmp/s1-pilot
python3 testbed/run_s1.py /tmp/s1-full --full
```

For later revisions see [S1 events](../../docs/maintenance/testing.md#s1-events).
DIDs and timing vary across runs. To reproduce the probability calculation
from the checkout containing this archive, without Docker, run

```sh
python3 -B experiments/2026-12-14-s1/coverage.py
```

The six highest bits suffice to order the ten fixed ids by XOR distance.
The script enumerates all 64 equally likely assignments under independent
uniform DID keys. It assumes all three responsible nodes hold the latest
position. When the owner is among them, it cannot lie and the event is
impossible. Otherwise the restarted replica cycles through the three
positions. The probabilities of both other replicas lying repeat as
7/16, 5/16 and 1/16. Combining the 20 round probabilities gives 5.625
expected cases, a 16.00% chance of at least eight and a 4.21% chance of
at most two. This calculation describes replica placement alone.
