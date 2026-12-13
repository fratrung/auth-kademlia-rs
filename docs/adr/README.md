# Architecture Decision Records

An ADR records one decision about the design of AuthKademlia: the context
that called for it, what was decided, and what follows from it. One file per
decision, numbered. An accepted ADR is not rewritten: a later decision that
changes it gets a new ADR, and the old one is marked superseded.

Status is one of: Proposed, Accepted, Superseded by NNNN, Amended by NNNN.
Amended means that a later ADR changes part of the decision and the rest
still holds; superseded, that the later ADR replaces all of it.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-split-the-two-large-modules.md) | Split the two large modules, keep the others | Accepted |
| [0002](0002-reserve-before-first-store.md) | Reserve the key before the first STORE | Superseded by [0005](0005-self-certifying-dids-and-pre-rotation.md) |
| [0003](0003-ml-dsa-records-and-ephemeral-ml-kem.md) | ML-DSA-65 for records, ephemeral ML-KEM-768 outside the DHT | Accepted |
| [0004](0004-sha-256-ids-and-canonical-uuid.md) | SHA-256 keys, 256-bit ids, and the canonical UUID | Accepted, amended by [0005](0005-self-certifying-dids-and-pre-rotation.md) |
| [0005](0005-self-certifying-dids-and-pre-rotation.md) | Self-certifying DIDs and a pre-rotated chain of versions | Accepted, amended by [0006](0006-merkle-committed-rotation-keys.md) |
| [0006](0006-merkle-committed-rotation-keys.md) | Commit a DID's rotation keys in a Merkle tree | Accepted, amended by [0010](0010-preserve-replica-state-on-restart.md) and [0015](0015-remember-the-hash-of-an-expired-record.md) |
| [0007](0007-pull-records-when-a-node-starts.md) | A node asks its neighbours for its records when it starts | Accepted, amended by [0015](0015-remember-the-hash-of-an-expired-record.md) |
| [0008](0008-bound-every-lookup.md) | Lookups without rounds, within a bound of time and requests | Accepted |
| [0009](0009-persistent-writes-by-key.md) | Wait for a persistent write by key | Accepted |
| [0010](0010-preserve-replica-state-on-restart.md) | Preserve replica state across renewals and a smaller storage budget | Accepted, amended by [0014](0014-serve-records-held-on-disk.md) |
| [0011](0011-read-replicated-records-at-send-time.md) | Read a replicated record when its turn to send comes | Accepted |
| [0012](0012-retry-an-unconfirmed-publication.md) | Retry a publication once after a receipt without a final answer | Accepted |
| [0013](0013-validate-time-before-opening-files.md) | Validate time before opening persistent storage or custody | Accepted |
| [0014](0014-serve-records-held-on-disk.md) | Serve records held on disk beyond the storage budget | Accepted |
| [0015](0015-remember-the-hash-of-an-expired-record.md) | Remember the SHA-256 of an expired record with its position | Accepted |

## Review of replica storage, replication and recovery

The review numbers below are independent of the ADR numbers. The decisions
are implemented. Some deployment measurements remain open.

| Review item | Decision | Evidence and remaining work |
|---|---|---|
| 1. Renewal with the clock set back | [0010](0010-preserve-replica-state-on-restart.md) | `bfb52d8` preserves the previous expiry. Item 7 covers time at boot. |
| 2. Lower storage budget at restart | [0010](0010-preserve-replica-state-on-restart.md) | `a94122b` preserves positions. `9aef7e1` covers an expired disk-only record. The digest of a live disk-only record refuses another record at its position. [0014](0014-serve-records-held-on-disk.md) serves, lists, sends and renews such a record from its file. [0015](0015-remember-the-hash-of-an-expired-record.md) keeps the digest in the marker once a record expires. |
| 3. Queued records | [0011](0011-read-replicated-records-at-send-time.md) | `9aef7e1` checks the current bytes when ready to send. |
| 4. Persistent writes | [0009](0009-persistent-writes-by-key.md) | `c918582` isolates the key. Queue limits and GET latency still need measurements on the target board and flash. |
| 5. STORE after a lost answer | [0012](0012-retry-an-unconfirmed-publication.md) | Local checks A and B passed. The paired testbed comparison C (`EXPERIMENTS.md`, P1): 0 of 1000 publications degraded, against 8 of 1000 before. |
| 6. Partial startup pull | [0007](0007-pull-records-when-a-node-starts.md) | `164bace` allows one delayed retry per listen. |
| 7. Time at startup and during operation | [0013](0013-validate-time-before-opening-files.md) | Simulated clock steps and restarts. RTC health, drift and suspend still need checks on the target board. |
