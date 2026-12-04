//! What a node sends, counted for measurements (Cargo feature `counters`,
//! off by default). Without the feature `Counters` holds nothing and its
//! methods do nothing.
//!
//! Counted:
//! - every datagram the node sends and its bytes (UDP payload, KADF header
//!   included), by message type, first copies and resends together. Each
//!   datagram is counted once, by its sender, so the sum over every node of a
//!   network is its traffic;
//! - the resends of a request, split by whether the round trip of its peer was
//!   measured when the request was first sent (`RoundTrips::is_measured`);
//! - the network check of a STORE to an empty replica (`rpc_store`,
//!   `network_check`): how it ended, how many rounds its lookup took, and how
//!   long it lasted, apart for the checks that fetched claimed records.
//!
//! Kept apart, and emptied each time they are taken (`take_lookups`):
//! - each lookup of nodes or of a value (`crate::crawling`): what it was,
//!   how it ended, the requests it sent and how long it took;
//! - the most requests the node had waiting for an answer at one time, all
//!   of them, lookups or not.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Serialize;

/// Message types, as `rpc_message_name` names them.
pub const MESSAGE_TYPES: [&str; 17] = [
    "Ping",
    "Pong",
    "Store",
    "StoreResult",
    "UpdateStatusList",
    "UpdateStatusListResult",
    "FindNode",
    "FindNodeResult",
    "FindValue",
    "FindValueHit",
    "FindValueNodes",
    "Leave",
    "FindHash",
    "FindHashHit",
    "Received",
    "ListKeys",
    "KeyList",
];

/// Lookups of the check by rounds: 1, 2, 3, 4, 5 or more.
pub const CHECK_ROUND_BUCKETS: usize = 5;

/// Upper bounds, in ms, of the buckets of check durations; one more bucket
/// holds the longer ones.
pub const CHECK_DURATION_BOUNDS_MS: [u64; 8] = [10, 25, 50, 100, 200, 500, 1000, 2000];

/// How the check of a STORE to an empty replica ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CheckEnd {
    /// The record fails the form: refused before any lookup.
    Invalid,
    /// The node knew nobody to ask: accepted without a lookup.
    NobodyToAsk,
    /// Every node asked answered, and none showed a higher position.
    Accepted,
    /// Some node did not answer by the deadline, and none showed a higher
    /// position: accepted all the same.
    AcceptedWithSilence,
    /// A node showed a verified record at a higher position: refused as
    /// stale, and that record stored instead.
    Superseded,
}

/// Ends of a check, one counter each.
#[cfg(feature = "counters")]
const CHECK_ENDS: usize = CheckEnd::Superseded as usize + 1;

/// The most lookups kept between two takes; beyond, they are counted only.
pub const LOOKUP_LOG_LEN: usize = 16_384;

/// What a lookup looked for, and for whom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupKind {
    /// The `k` closest nodes: publication, republication, join, refresh of
    /// buckets, update of the Status List.
    Nodes,
    /// A value, with no deadline of its caller: the read of a DID.
    Value,
    /// A value, within a deadline of its caller: the network check of an
    /// empty replica, the repair.
    ValueWithDeadline,
}

/// How a lookup ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LookupEnd {
    /// A lookup of nodes returned its nodes.
    Nodes,
    /// A value the caller approved.
    Found,
    /// Every node asked answered, none with a value the caller approved.
    NotFound,
    /// A node asked did not answer, or the lookup stopped at a bound or at
    /// its caller's deadline.
    Incomplete,
}

/// One lookup that ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Lookup {
    pub kind: LookupKind,
    pub end: LookupEnd,
    /// It stopped at a bound with nodes left to ask.
    pub cut_short: bool,
    /// The requests it sent, one per node asked: the resends of a request
    /// are that request.
    pub asked: usize,
    /// How long it took, in µs.
    pub us: u64,
}

/// The lookups a node ended since they were last taken, and the most
/// requests it had waiting at one time meanwhile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct LookupLog {
    /// The most requests waiting for an answer at one time, all of them,
    /// lookups or not. It starts again from those waiting when taken.
    pub most_waiting: usize,
    /// The requests waiting when taken.
    pub waiting: usize,
    /// In the order they ended, at most `LOOKUP_LOG_LEN`.
    pub lookups: Vec<Lookup>,
    /// Lookups beyond `LOOKUP_LOG_LEN`, not kept.
    pub dropped: u64,
}

/// Datagrams and bytes of one message type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Sent {
    pub datagrams: u64,
    pub bytes: u64,
}

/// The checks of STOREs to an empty replica.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CheckCounts {
    pub invalid: u64,
    pub nobody_to_ask: u64,
    pub accepted: u64,
    pub accepted_with_silence: u64,
    pub superseded: u64,
    /// Claims of a higher position dropped: the node did not show a valid
    /// record for its claim when asked for it.
    pub unshown_claims: u64,
    /// Checks that fetched claimed records.
    pub fetches: u64,
    /// Durations of those checks, whole check included
    /// (`CHECK_DURATION_BOUNDS_MS`, then longer).
    pub fetch_duration_ms: Vec<u64>,
    /// Lookups by rounds (`CHECK_ROUND_BUCKETS`).
    pub rounds: Vec<u64>,
    /// Lookups by duration (`CHECK_DURATION_BOUNDS_MS`, then longer).
    pub duration_ms: Vec<u64>,
    /// Sum of the lookup durations, in µs.
    pub duration_total_us: u64,
}

/// The counters of a node at one moment. They only grow: what happened
/// between two moments is the difference of their snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct CounterSnapshot {
    /// By message type; types never sent are left out.
    pub sent: BTreeMap<&'static str, Sent>,
    pub resends_to_measured_peers: u64,
    pub resends_to_unmeasured_peers: u64,
    pub checks: CheckCounts,
}

#[derive(Default)]
pub(crate) struct Counters {
    #[cfg(feature = "counters")]
    inner: enabled::Inner,
}

impl Counters {
    /// One datagram of `bytes` bytes sent, part of a message of type `kind`.
    #[inline]
    pub(crate) fn sent(&self, kind: &'static str, bytes: usize) {
        #[cfg(feature = "counters")]
        self.inner.sent(kind, bytes);
        #[cfg(not(feature = "counters"))]
        let _ = (kind, bytes);
    }

    /// A request sent again; `measured` tells whether its peer's round trip
    /// was known when the request was first sent.
    #[inline]
    pub(crate) fn resent(&self, measured: bool) {
        #[cfg(feature = "counters")]
        self.inner.resent(measured);
        #[cfg(not(feature = "counters"))]
        let _ = measured;
    }

    /// A check ended after a lookup of `rounds` rounds lasting `elapsed`;
    /// `rounds` is 0 when no lookup ran. `fetched` when it fetched claimed
    /// records.
    #[inline]
    pub(crate) fn check(&self, end: CheckEnd, rounds: usize, elapsed: Duration, fetched: bool) {
        #[cfg(feature = "counters")]
        self.inner.check(end, rounds, elapsed, fetched);
        #[cfg(not(feature = "counters"))]
        let _ = (end, rounds, elapsed, fetched);
    }

    /// `claims` claims of a higher position dropped, not shown.
    #[inline]
    pub(crate) fn unshown_claims(&self, claims: usize) {
        #[cfg(feature = "counters")]
        self.inner.unshown_claims(claims);
        #[cfg(not(feature = "counters"))]
        let _ = claims;
    }

    /// A request is waiting for its answer, and `waiting` with it.
    #[inline]
    pub(crate) fn waiting(&self, waiting: usize) {
        #[cfg(feature = "counters")]
        self.inner.waiting(waiting);
        #[cfg(not(feature = "counters"))]
        let _ = waiting;
    }

    /// A lookup ended.
    #[inline]
    pub(crate) fn lookup(&self, lookup: Lookup) {
        #[cfg(feature = "counters")]
        self.inner.lookup(lookup);
        #[cfg(not(feature = "counters"))]
        let _ = lookup;
    }

    #[cfg(feature = "counters")]
    pub(crate) fn snapshot(&self) -> CounterSnapshot {
        self.inner.snapshot()
    }

    /// The lookups ended and the most requests waiting since the last take,
    /// which this one starts again: from no lookup, and from `waiting`, the
    /// requests waiting now.
    #[cfg(feature = "counters")]
    pub(crate) fn take_lookups(&self, waiting: usize) -> LookupLog {
        self.inner.take_lookups(waiting)
    }
}

#[cfg(feature = "counters")]
mod enabled {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
    use std::sync::{Mutex, MutexGuard};
    use std::time::Duration;

    use super::*;

    /// The lookups kept since the last take.
    #[derive(Default)]
    struct Lookups {
        kept: Vec<Lookup>,
        dropped: u64,
    }

    #[derive(Default)]
    pub(super) struct Inner {
        most_waiting: AtomicUsize,
        lookups: Mutex<Lookups>,
        datagrams: [AtomicU64; MESSAGE_TYPES.len()],
        bytes: [AtomicU64; MESSAGE_TYPES.len()],
        resends_measured: AtomicU64,
        resends_unmeasured: AtomicU64,
        ends: [AtomicU64; CHECK_ENDS],
        rounds: [AtomicU64; CHECK_ROUND_BUCKETS],
        durations: [AtomicU64; CHECK_DURATION_BOUNDS_MS.len() + 1],
        unshown_claims: AtomicU64,
        fetches: AtomicU64,
        fetch_durations: [AtomicU64; CHECK_DURATION_BOUNDS_MS.len() + 1],
        duration_total_us: AtomicU64,
    }

    impl Inner {
        pub(super) fn sent(&self, kind: &'static str, bytes: usize) {
            let Some(index) = MESSAGE_TYPES.iter().position(|name| *name == kind) else {
                return;
            };
            self.datagrams[index].fetch_add(1, Relaxed);
            self.bytes[index].fetch_add(bytes as u64, Relaxed);
        }

        pub(super) fn resent(&self, measured: bool) {
            if measured {
                self.resends_measured.fetch_add(1, Relaxed);
            } else {
                self.resends_unmeasured.fetch_add(1, Relaxed);
            }
        }

        pub(super) fn check(&self, end: CheckEnd, rounds: usize, elapsed: Duration, fetched: bool) {
            self.ends[end as usize].fetch_add(1, Relaxed);
            if rounds == 0 {
                return;
            }
            self.rounds[rounds.min(CHECK_ROUND_BUCKETS) - 1].fetch_add(1, Relaxed);
            let ms = elapsed.as_millis() as u64;
            let bucket = CHECK_DURATION_BOUNDS_MS
                .iter()
                .position(|bound| ms <= *bound)
                .unwrap_or(CHECK_DURATION_BOUNDS_MS.len());
            self.durations[bucket].fetch_add(1, Relaxed);
            if fetched {
                self.fetches.fetch_add(1, Relaxed);
                self.fetch_durations[bucket].fetch_add(1, Relaxed);
            }
            self.duration_total_us
                .fetch_add(elapsed.as_micros() as u64, Relaxed);
        }

        pub(super) fn unshown_claims(&self, claims: usize) {
            self.unshown_claims.fetch_add(claims as u64, Relaxed);
        }

        pub(super) fn waiting(&self, waiting: usize) {
            self.most_waiting.fetch_max(waiting, Relaxed);
        }

        /// The log of lookups, also after a thread panicked holding it: it
        /// only counts.
        fn lookups(&self) -> MutexGuard<'_, Lookups> {
            self.lookups
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        }

        pub(super) fn lookup(&self, lookup: Lookup) {
            let mut lookups = self.lookups();
            if lookups.kept.len() < LOOKUP_LOG_LEN {
                lookups.kept.push(lookup);
            } else {
                lookups.dropped += 1;
            }
        }

        pub(super) fn take_lookups(&self, waiting: usize) -> LookupLog {
            let lookups = std::mem::take(&mut *self.lookups());
            LookupLog {
                most_waiting: self.most_waiting.swap(waiting, Relaxed),
                waiting,
                lookups: lookups.kept,
                dropped: lookups.dropped,
            }
        }

        pub(super) fn snapshot(&self) -> CounterSnapshot {
            let load = |counter: &AtomicU64| counter.load(Relaxed);
            let sent = MESSAGE_TYPES
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    let sent = Sent {
                        datagrams: load(&self.datagrams[index]),
                        bytes: load(&self.bytes[index]),
                    };
                    (*name, sent)
                })
                .filter(|(_, sent)| sent.datagrams > 0)
                .collect();
            CounterSnapshot {
                sent,
                resends_to_measured_peers: load(&self.resends_measured),
                resends_to_unmeasured_peers: load(&self.resends_unmeasured),
                checks: CheckCounts {
                    invalid: load(&self.ends[CheckEnd::Invalid as usize]),
                    nobody_to_ask: load(&self.ends[CheckEnd::NobodyToAsk as usize]),
                    accepted: load(&self.ends[CheckEnd::Accepted as usize]),
                    accepted_with_silence: load(&self.ends[CheckEnd::AcceptedWithSilence as usize]),
                    superseded: load(&self.ends[CheckEnd::Superseded as usize]),
                    unshown_claims: load(&self.unshown_claims),
                    fetches: load(&self.fetches),
                    fetch_duration_ms: self.fetch_durations.iter().map(load).collect(),
                    rounds: self.rounds.iter().map(load).collect(),
                    duration_ms: self.durations.iter().map(load).collect(),
                    duration_total_us: load(&self.duration_total_us),
                },
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::time::Duration;

        use crate::counters::{
            CheckEnd, Counters, Lookup, LookupEnd, LookupKind, LookupLog, Sent, LOOKUP_LOG_LEN,
            MESSAGE_TYPES,
        };

        #[test]
        fn every_message_type_has_a_counter() {
            let counters = Counters::default();
            for name in MESSAGE_TYPES {
                counters.sent(name, 10);
            }
            let snapshot = counters.snapshot();
            assert_eq!(snapshot.sent.len(), MESSAGE_TYPES.len());
            assert!(snapshot.sent.values().all(|sent| *sent
                == Sent {
                    datagrams: 1,
                    bytes: 10
                }));
        }

        #[test]
        fn a_check_is_counted_by_outcome_rounds_and_duration() {
            let counters = Counters::default();
            counters.check(CheckEnd::Invalid, 0, Duration::ZERO, false);
            counters.check(CheckEnd::Accepted, 1, Duration::from_millis(40), false);
            counters.check(CheckEnd::Superseded, 2, Duration::from_millis(20), false);
            counters.check(
                CheckEnd::AcceptedWithSilence,
                7,
                Duration::from_millis(2001),
                true,
            );
            let checks = counters.snapshot().checks;
            assert_eq!(
                (
                    checks.invalid,
                    checks.accepted,
                    checks.superseded,
                    checks.accepted_with_silence
                ),
                (1, 1, 1, 1)
            );
            assert_eq!(checks.rounds, vec![1, 1, 0, 0, 1]);
            assert_eq!(checks.duration_ms, vec![0, 1, 1, 0, 0, 0, 0, 0, 1]);
            assert_eq!(checks.duration_total_us, 2_061_000);
            assert_eq!(checks.fetches, 1);
            assert_eq!(checks.fetch_duration_ms, vec![0, 0, 0, 0, 0, 0, 0, 0, 1]);
        }

        /// A take returns the lookups ended and the most requests waiting
        /// since the last one, then starts again: from no lookup, and from
        /// the requests waiting then. Lookups beyond the log are counted.
        #[test]
        fn a_take_returns_the_lookups_and_the_most_waiting_and_starts_again() {
            let counters = Counters::default();
            let lookup = |asked| Lookup {
                kind: LookupKind::Value,
                end: LookupEnd::Found,
                cut_short: false,
                asked,
                us: 1_500,
            };
            counters.waiting(3);
            counters.waiting(9);
            counters.waiting(4);
            counters.lookup(lookup(7));
            let taken = counters.take_lookups(2);
            assert_eq!(
                taken,
                LookupLog {
                    most_waiting: 9,
                    waiting: 2,
                    lookups: vec![lookup(7)],
                    dropped: 0,
                }
            );
            // Taken again with the same two requests waiting and none sent
            // since: the most waiting starts again from those two, not from
            // zero.
            assert_eq!(counters.take_lookups(2).most_waiting, 2);
            assert_eq!(counters.take_lookups(2).most_waiting, 2);
            counters.waiting(3);
            let taken = counters.take_lookups(0);
            assert_eq!((taken.most_waiting, taken.lookups.len()), (3, 0));
            assert_eq!(counters.take_lookups(0).most_waiting, 0);

            for asked in 0..LOOKUP_LOG_LEN + 2 {
                counters.lookup(lookup(asked));
            }
            let taken = counters.take_lookups(0);
            assert_eq!(taken.lookups.len(), LOOKUP_LOG_LEN);
            assert_eq!(
                taken.lookups.last().map(|kept| kept.asked),
                Some(LOOKUP_LOG_LEN - 1)
            );
            assert_eq!(taken.dropped, 2);
            assert_eq!(counters.take_lookups(0).dropped, 0);
        }
    }
}
