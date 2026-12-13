# 0012. Retry a publication once after a receipt without a final answer

Status: Accepted, 2026-12-12. Implemented in `1ccb034` and tested against
a persistent replica in `8c179fc`.

## Context

An empty replica can finish its network check after the publisher has
sent all transport copies. Losing the final answer can leave the
publication degraded even though the replica holds the record.

## Decision

After a publication STORE ends without a result, start one further STORE
to that replica only if it sent a receipt. Use fresh ids and the same
record bytes. Normal transport resends remain bounded within each call.
A receipt alone never counts towards the replica total. An answer of
`Stored` or `AlreadyStored` counts once. Silence and a final answer both
end the attempt without this extra call. Daily republication and welcome
replication keep their existing behaviour.

## Consequences and checks

The extra call can cost a second RPC timeout. It can recover a lost
confirmation without increasing the number of copies. An identical
confirmed record renews in memory without another record file write.

The [loopback tests](../../src/network/publish/retry_tests.rs) observe
message ids, transport copies, receipts, final results and storage after
reopening. They cover normal delivery, silence, loss of one or all final
answers and a damaged signature on the retry.

The [K1 measurements](../../EXPERIMENTS.md) predate this change. P1, in
the same file, compares `6d4d965` with its child `1ccb034` on 127 nodes
under the conditions of K1, 1000 publications each. With 27 nodes gone,
8 of 400 publications were degraded before and none after (p ≈ 0.008
over all 1000). Each of the 8 had as many copies in place as replicas
expected. The mean traffic per publication stayed within 2.5% in every
network, in both directions, and the tail of the publication times moved
either way.
