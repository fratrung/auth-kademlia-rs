# 0013. Validate time before opening persistent storage or custody

Status: Accepted, 2026-12-13.

## Context

Opening a replica can replace an expired record with its position or
remove both. A board that starts two lifetimes ahead can lose both before
it synchronizes. A first write with the clock far behind can expire as soon
as the clock is corrected. [ADR 0010](0010-preserve-replica-state-on-restart.md)
protects renewals of identical bytes.

An owner at position 2 that sees position 12 due can correct the time
and ask again. Once it prepares 12, the custody has durably advanced
even if the owner never publishes it. Positions 3 through 11 stay closed.

## Decision

Require a local UTC reference before opening a persistent replica or
opening or provisioning a file custody. If time is unavailable, return an
error before creating, locking or reading the directory. The caller can
retry after synchronization. A memory-only replica needs just elapsed time.

- By default Linux supplies time and synchronization status in one
  read-only [adjtimex](https://man7.org/linux/man-pages/man2/adjtimex.2.html)
  query. Reject a failed query, TIME_ERROR, STA_UNSYNC, STA_CLOCKERR or
  invalid time. A platform with a verified RTC can supply current UTC
  explicitly, also offline. Other systems require that explicit path.
- Advance this one sample by elapsed time. On Linux use
  [CLOCK_BOOTTIME](https://man7.org/linux/man-pages/man3/clock_gettime.3.html)
  so suspend counts. Elsewhere use Instant and verify suspend behaviour
  on the device. Share the reference between consumers when possible.
- Keep Unix milliseconds in replica files. A restart needs a fresh
  reference to include time powered off. Reopen with a fresh verified
  sample to adopt a clock step. Never decrease the highest position.

## Consequences and checks

The host remains trusted. A synchronization flag cannot detect a faulty
time source. The platform must check RTC health, allowable drift and
time since calibration. With no trustworthy time after a power cut,
availability of persistent data and signing waits. Saving the previous
time would only provide a lower bound. No extra flash writes or DHT
messages are needed. Record ordering still uses the signed position.

[Clock tests](../../src/clock.rs) check kernel status and units.
[Replica tests](../../src/storage.rs) cover startup refusal, retained
records and markers, new writes and real expiry after elapsed time.
[Custody tests](../../src/custody/acceptance_tests.rs) cover provisioning,
reopening, a spurious jump from 2 to 12, early activation and the true
boundary of position 3. Check RTC loss, offline boot, drift and suspend
on the target board before deployment.
