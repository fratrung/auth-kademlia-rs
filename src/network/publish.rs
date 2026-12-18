//! SET: publish a record of any position on the `k` nodes closest to its
//! key, and report how many of them hold it (`SetReport`, `SetOutcome`).
//!
//! `set` checks its local copy, then finds the closest nodes and sends them
//! the record (Kademlia, section 2.3). A replica that refuses counts only once it
//! shows a record that proves why, a higher position or another record at
//! the same position, with a valid signature. Any other refusal, and any
//! number of them, is a replica that did not store.

use std::sync::Arc;

use crate::auth_handler::rules::{decide_locally, shown_against, Conflict, Held, Local, Proof};
use crate::crawling::{LookupNodes, NodeSpiderCrawl, RPCFindResponse, SpiderProtocol};
use crate::node::{select_responsible_nodes, Node};
use crate::protocol::StoreStatus;
use crate::storage::{ReplaceStatus, StorageWriteStatus, Turn};
use crate::utils::{digest, digest_bytes, ID_LEN, STATUS_LIST_KEY};

use super::{dht_key, Server};

/// Detailed result of a DHT publication attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetReport {
    pub expected_replicas: usize,
    pub stored_replicas: usize,
    pub already_present: usize,
    pub capacity_rejections: usize,
    /// Replicas that did not acknowledge, plus nodes the lookup knew were not
    /// responding. Those are not replicas: they do not count in `expected_replicas`
    /// and do not prevent a `Complete` outcome.
    pub unavailable_nodes: usize,
    /// Replicas that answered `Conflict`: they hold another record at the
    /// same position.
    pub conflict_rejections: usize,
    pub invalid_rejections: usize,
    /// Replicas that answered `Stale`: they hold, or verified, a higher
    /// position.
    pub stale_rejections: usize,
    /// Replicas that refused without showing a record that proves it: they
    /// count as replicas that did not store.
    pub unproven_refusals: usize,
}

impl SetReport {
    pub fn acknowledged_replicas(&self) -> usize {
        self.stored_replicas + self.already_present
    }

    fn record_status(&mut self, status: Option<StoreStatus>) {
        match status {
            Some(StoreStatus::Stored) => self.stored_replicas += 1,
            Some(StoreStatus::AlreadyStored) => self.already_present += 1,
            Some(StoreStatus::CapacityExceeded) => self.capacity_rejections += 1,
            Some(StoreStatus::Conflict) => self.conflict_rejections += 1,
            Some(StoreStatus::InvalidRecord) => self.invalid_rejections += 1,
            Some(StoreStatus::Stale) => self.stale_rejections += 1,
            None => self.unavailable_nodes += 1,
        }
    }
}

/// A refusal that counts only once the replica shows why.
fn is_refusal(status: Option<StoreStatus>) -> bool {
    matches!(status, Some(StoreStatus::Conflict | StoreStatus::Stale))
}

/// The rejection for another record shown at the published position.
fn rejection_of(kind: Conflict) -> SetRejection {
    match kind {
        Conflict::RepeatedSigning => SetRejection::SignedAgain,
        Conflict::Duplicity => SetRejection::OtherDocument,
    }
}

/// Which of two proofs shown by replicas decides the publication: another
/// document at this position, then the same document signed again, then a
/// higher position. Another record at this position is the owner's own
/// doing, or a leaked key: it decides over a higher position, and a leaked
/// key must not hide behind a second signature of the owner's.
fn weightier(proven: Proof, shows: Proof) -> Proof {
    fn weight(proof: Proof) -> u8 {
        match proof {
            Proof::Nothing => 0,
            Proof::Superseded => 1,
            Proof::Conflict(Conflict::RepeatedSigning) => 2,
            Proof::Conflict(Conflict::Duplicity) => 3,
        }
    }
    if weight(shows) > weight(proven) {
        shows
    } else {
        proven
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetRejection {
    /// A replica showed the same document at this position, signed again:
    /// the position was signed twice.
    SignedAgain,
    /// A replica showed another document at this position, signed by its
    /// key: unless the owner signed it, the key of this position has leaked.
    OtherDocument,
    InvalidRecord,
    ReplicaConflict,
    CapacityExceeded,
    Unavailable,
    NoResponsibleNodes,
    /// A replica showed a valid record at a higher position: the record is
    /// superseded.
    NewerVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetOutcome {
    Complete(SetReport),
    Degraded(SetReport),
    Rejected {
        reason: SetRejection,
        report: SetReport,
    },
}

impl SetOutcome {
    pub fn report(&self) -> &SetReport {
        match self {
            Self::Complete(report) | Self::Degraded(report) | Self::Rejected { report, .. } => {
                report
            }
        }
    }
}

/// The outcome of a publication from what the replicas answered and what
/// those that refused showed. A refusal shown decides; the others weigh only
/// as replicas that did not store.
fn classify_set_report(report: SetReport, proven: Proof) -> SetOutcome {
    match proven {
        Proof::Conflict(kind) => {
            return SetOutcome::Rejected {
                reason: rejection_of(kind),
                report,
            };
        }
        Proof::Superseded => {
            return SetOutcome::Rejected {
                reason: SetRejection::NewerVersion,
                report,
            };
        }
        Proof::Nothing => {}
    }
    if report.expected_replicas == 0 {
        return SetOutcome::Rejected {
            reason: SetRejection::NoResponsibleNodes,
            report,
        };
    }
    let acknowledged = report.acknowledged_replicas();
    if acknowledged == report.expected_replicas {
        SetOutcome::Complete(report)
    } else if acknowledged > 0 {
        SetOutcome::Degraded(report)
    } else {
        let reason = if report.unproven_refusals > 0 {
            SetRejection::ReplicaConflict
        } else if report.invalid_rejections > 0 {
            SetRejection::InvalidRecord
        } else if report.capacity_rejections > 0 {
            SetRejection::CapacityExceeded
        } else {
            SetRejection::Unavailable
        };
        SetOutcome::Rejected { reason, report }
    }
}

impl Server {
    /// What `record`, a copy of the DID `key` held by a replica, proves
    /// against `value`, the record being published: only what a replica
    /// holding it would decide, and only with a valid signature.
    async fn prove(&self, key: &str, dkey: &[u8; ID_LEN], value: &[u8], record: &[u8]) -> Proof {
        match shown_against(dkey, value, record) {
            Proof::Nothing => Proof::Nothing,
            proof if self.verify_value(key, record).await => proof,
            _ => Proof::Nothing,
        }
    }

    async fn discover_publish_nodes(&self, dkey: [u8; ID_LEN]) -> LookupNodes {
        let proto = match self.protocol.as_ref() {
            Some(protocol) => protocol,
            None => return LookupNodes::default(),
        };
        let target = Node::from_id(dkey);
        let nearest = proto.router.read().await.find_neighbors(&target, None);
        if nearest.is_empty() {
            return LookupNodes::default();
        }
        NodeSpiderCrawl::new(Arc::clone(proto), target, nearest, self.ksize, self.alpha)
            .find_lookup_nodes()
            .await
    }

    /// Publish a record of the DID `key`, at any position, and report the
    /// exact replica outcome.
    ///
    /// Re-publishing byte-identical data is idempotent and can complete a
    /// previously degraded publication. A replica that sent a receipt but no
    /// answer is sent the record once more. A replica that holds a lower
    /// position takes this one directly. The publication is rejected once a replica
    /// shows a higher position, or another record at this position.
    pub async fn set_detailed(&self, key: &str, value: Vec<u8>) -> SetOutcome {
        let Some(dkey) = dht_key(key) else {
            log::error!("set({}): not a DID", key);
            return SetOutcome::Rejected {
                reason: SetRejection::InvalidRecord,
                report: SetReport::default(),
            };
        };
        if !self.verify_value(key, &value).await {
            log::error!("set({}): invalid record or DID-key binding", key);
            return SetOutcome::Rejected {
                reason: SetRejection::InvalidRecord,
                report: SetReport::default(),
            };
        }
        if self.protocol.is_none() {
            log::error!("set({}): server is not listening", key);
            return SetOutcome::Rejected {
                reason: SetRejection::Unavailable,
                report: SetReport::default(),
            };
        }

        // This node's own copy is evidence even when held only on disk.
        let Some((local, _)) = self.storage.current_served(&dkey, Turn::Wait).await else {
            return SetOutcome::Rejected {
                reason: SetRejection::Unavailable,
                report: SetReport::default(),
            };
        };
        if let Some(held) = local.filter(|held| *held != value) {
            match self.prove(key, &dkey, &value, &held).await {
                Proof::Conflict(kind) => {
                    log::error!(
                        "set({}): this node holds another record at this position ({:?})",
                        key,
                        kind
                    );
                    return SetOutcome::Rejected {
                        reason: rejection_of(kind),
                        report: SetReport::default(),
                    };
                }
                Proof::Superseded => {
                    log::error!("set({}): this node holds a higher position", key);
                    return SetOutcome::Rejected {
                        reason: SetRejection::NewerVersion,
                        report: SetReport::default(),
                    };
                }
                Proof::Nothing => {}
            }
        }

        let lookup = self.discover_publish_nodes(dkey).await;
        log::info!("set({}): publishing to responsible replicas", key);
        self.set_digest_detailed(key, dkey, value, lookup).await
    }

    /// Compatibility wrapper around set_detailed.
    ///
    /// Complete publications return Some(true); degraded or unavailable
    /// publications return Some(false); invalid or conflicting records retain
    /// the historical None result.
    pub async fn set(&self, key: &str, value: Vec<u8>) -> Option<bool> {
        match self.set_detailed(key, value).await {
            SetOutcome::Complete(_) => Some(true),
            SetOutcome::Degraded(_) => Some(false),
            SetOutcome::Rejected { reason, .. } => match reason {
                SetRejection::SignedAgain
                | SetRejection::OtherDocument
                | SetRejection::InvalidRecord
                | SetRejection::ReplicaConflict
                | SetRejection::NewerVersion => None,
                SetRejection::CapacityExceeded
                | SetRejection::Unavailable
                | SetRejection::NoResponsibleNodes => Some(false),
            },
        }
    }

    /// Write the owner's verified `value` to this node's storage by the rules
    /// a replica follows, without the network check: the owner knows its own
    /// record. The Status List keeps its own rule, first writer wins. `None`
    /// when the stored record changed twice meanwhile, or the record could
    /// not be made durable.
    async fn store_locally(&self, dkey: &[u8; ID_LEN], value: &[u8]) -> Option<StoreStatus> {
        if *dkey == digest(STATUS_LIST_KEY) {
            let status = self
                .storage
                .insert_async(dkey.to_vec(), value.to_vec())
                .await;
            return StoreStatus::of_write(status);
        }
        for _ in 0..2 {
            let (stored, marker) = self.storage.current(dkey).await?;
            let status = match decide_locally(
                dkey,
                Held::of(stored.as_deref(), marker.map(|r| r.seq)),
                value,
            ) {
                Local::Invalid(_) => StoreStatus::InvalidRecord,
                Local::AskNetwork(ref form)
                    if marker.is_some_and(|r| !r.accepts(form.seq, || digest_bytes(value))) =>
                {
                    StoreStatus::Conflict
                }
                Local::AskNetwork(_) => {
                    match self
                        .storage
                        .insert_async(dkey.to_vec(), value.to_vec())
                        .await
                    {
                        StorageWriteStatus::Conflict => continue,
                        status => StoreStatus::of_write(status)?,
                    }
                }
                Local::AlreadyStored => {
                    match self
                        .storage
                        .replace_async(dkey, value, value.to_vec())
                        .await
                    {
                        ReplaceStatus::Replaced => StoreStatus::AlreadyStored,
                        ReplaceStatus::CapacityExceeded => StoreStatus::CapacityExceeded,
                        ReplaceStatus::WriteFailed => return None,
                        ReplaceStatus::Changed => continue,
                    }
                }
                Local::VerifyAndReplace => {
                    let Some(expected) = stored else {
                        continue;
                    };
                    match self
                        .storage
                        .replace_async(dkey, &expected, value.to_vec())
                        .await
                    {
                        ReplaceStatus::Replaced => StoreStatus::Stored,
                        ReplaceStatus::CapacityExceeded => StoreStatus::CapacityExceeded,
                        ReplaceStatus::Changed => continue,
                        ReplaceStatus::WriteFailed => return None,
                    }
                }
                Local::Stale { .. } => StoreStatus::Stale,
                Local::VerifyConflict(_) => StoreStatus::Conflict,
            };
            return Some(status);
        }
        None
    }

    async fn set_digest_detailed(
        &self,
        key: &str,
        dkey: [u8; ID_LEN],
        value: Vec<u8>,
        lookup: LookupNodes,
    ) -> SetOutcome {
        let proto = match &self.protocol {
            Some(protocol) => protocol,
            None => {
                return SetOutcome::Rejected {
                    reason: SetRejection::Unavailable,
                    report: SetReport::default(),
                };
            }
        };

        let target = Node::from_id(dkey);
        // Told from the lookup's answers, before the selection: with `k` = 1
        // the one replica due may be this node, and then no remote node is
        // selected though peers answered.
        let answered = !lookup.nodes.is_empty();
        let (store_local, remote_nodes) =
            select_responsible_nodes(&self.node, &target, lookup.nodes, self.ksize);
        // A node that no peer answered but with known contacts or seeds is cut
        // off, not alone: it holds at most one copy of a wider set of replicas.
        let cut_off =
            !answered && (proto.router.read().await.has_contacts() || !proto.seeds().is_empty());
        // A lookup cut short at its bounds may have missed nodes closer to the
        // key than those it found. Either way one replica counts as not
        // reached, so the publication is not complete and the owner retries.
        let unreached = cut_off || lookup.cut_short;
        let mut report = SetReport {
            expected_replicas: remote_nodes.len()
                + usize::from(store_local)
                + usize::from(unreached),
            unavailable_nodes: lookup.unresponsive.max(usize::from(unreached)),
            ..SetReport::default()
        };

        log::info!(
            "set_digest {}: storing on {} responsible replicas",
            hex::encode(dkey),
            report.expected_replicas
        );

        // The local copy may have changed during discovery. Read it again
        // on refusal and fetch the other replicas' copies by `FindValue`.
        let mut shown: Vec<Option<Vec<u8>>> = vec![];
        if store_local {
            let status = self.store_locally(&dkey, &value).await;
            report.record_status(status);
            if is_refusal(status) {
                shown.push(
                    self.storage
                        .current_served(&dkey, Turn::Wait)
                        .await
                        .and_then(|(record, _)| record),
                );
            }
        }

        // Retry only once and only after a receipt without an answer.
        let statuses = proto
            .store_replicas(&remote_nodes, dkey, &value, true)
            .await;
        let refusing: Vec<&Node> = remote_nodes
            .iter()
            .zip(&statuses)
            .filter(|(_, status)| is_refusal(**status))
            .map(|(node, _)| node)
            .collect();
        for status in statuses {
            report.record_status(status);
        }
        let fetches = refusing.iter().map(|node| {
            let call = Arc::clone(proto).call_find_value((*node).clone(), target.clone());
            async move { RPCFindResponse::new(call.await).get_value() }
        });
        shown.extend(futures::future::join_all(fetches).await);

        let mut proven = Proof::Nothing;
        for record in shown {
            let shows = match record {
                Some(record) => self.prove(key, &dkey, &value, &record).await,
                None => Proof::Nothing,
            };
            if shows == Proof::Nothing {
                report.unproven_refusals += 1;
            }
            proven = weightier(proven, shows);
        }
        if report.unproven_refusals > 0 {
            log::warn!(
                "set_digest {}: {} replicas refused without showing why",
                hex::encode(dkey),
                report.unproven_refusals
            );
        }

        let acknowledged = report.acknowledged_replicas();
        log::info!(
            "set_digest {}: {}/{} replicas acknowledged",
            hex::encode(dkey),
            acknowledged,
            report.expected_replicas
        );
        classify_set_report(report, proven)
    }
}

#[cfg(test)]
mod tests {
    use crate::auth_handler::test_tree::TreeOwner;
    use crate::auth_handler::DIDSignatureVerifierHandler;
    use crate::durable::test_dir::TestDir;
    use crate::storage::{ForgetfulStorage, IStorage, DEFAULT_MAX_STORAGE_BYTES, DEFAULT_TTL};

    use super::*;

    fn reason(outcome: SetOutcome) -> Option<SetRejection> {
        match outcome {
            SetOutcome::Rejected { reason, .. } => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn set_report_classification_is_explicit() {
        let complete = SetReport {
            expected_replicas: 2,
            stored_replicas: 1,
            already_present: 1,
            ..SetReport::default()
        };
        assert!(matches!(
            classify_set_report(complete, Proof::Nothing),
            SetOutcome::Complete(_)
        ));

        let degraded = SetReport {
            expected_replicas: 2,
            stored_replicas: 1,
            capacity_rejections: 1,
            ..SetReport::default()
        };
        assert!(matches!(
            classify_set_report(degraded, Proof::Nothing),
            SetOutcome::Degraded(_)
        ));

        let rejected = SetReport {
            expected_replicas: 2,
            capacity_rejections: 2,
            ..SetReport::default()
        };
        assert_eq!(
            reason(classify_set_report(rejected, Proof::Nothing)),
            Some(SetRejection::CapacityExceeded)
        );
    }

    /// A refusal decides only once shown: unshown, a replica that refused or
    /// called the record invalid is one that did not store, however many.
    #[test]
    fn a_refusal_decides_only_once_shown() {
        let refused = |field: fn(&mut SetReport)| {
            let mut report = SetReport {
                expected_replicas: 4,
                stored_replicas: 3,
                unproven_refusals: 1,
                ..SetReport::default()
            };
            field(&mut report);
            report
        };
        for field in [
            (|r: &mut SetReport| r.conflict_rejections = 1) as fn(&mut SetReport),
            |r| r.stale_rejections = 1,
            |r| {
                r.unproven_refusals = 0;
                r.invalid_rejections = 1;
            },
        ] {
            assert!(matches!(
                classify_set_report(refused(field), Proof::Nothing),
                SetOutcome::Degraded(_)
            ));
            for (kind, rejection) in [
                (Conflict::RepeatedSigning, SetRejection::SignedAgain),
                (Conflict::Duplicity, SetRejection::OtherDocument),
            ] {
                assert_eq!(
                    reason(classify_set_report(refused(field), Proof::Conflict(kind))),
                    Some(rejection)
                );
            }
            assert_eq!(
                reason(classify_set_report(refused(field), Proof::Superseded)),
                Some(SetRejection::NewerVersion)
            );
        }

        // 13 of 19 replicas answer `Stale` and show nothing: the publication
        // stands on the 6 that stored it.
        let unshown = SetReport {
            expected_replicas: 19,
            stored_replicas: 6,
            stale_rejections: 13,
            unproven_refusals: 13,
            ..SetReport::default()
        };
        assert!(matches!(
            classify_set_report(unshown, Proof::Nothing),
            SetOutcome::Degraded(_)
        ));

        // Nothing stored: refusals not shown are a replica conflict, before
        // an invalid record or capacity.
        let nothing_stored = SetReport {
            expected_replicas: 3,
            conflict_rejections: 1,
            invalid_rejections: 1,
            capacity_rejections: 1,
            unproven_refusals: 1,
            ..SetReport::default()
        };
        assert_eq!(
            reason(classify_set_report(nothing_stored, Proof::Nothing)),
            Some(SetRejection::ReplicaConflict)
        );
        let invalid = SetReport {
            expected_replicas: 2,
            invalid_rejections: 2,
            ..SetReport::default()
        };
        assert_eq!(
            reason(classify_set_report(invalid, Proof::Nothing)),
            Some(SetRejection::InvalidRecord)
        );
    }

    /// Replicas show records of every kind, in every order: another
    /// document at this position decides, then the same document signed
    /// again, then a higher position. A leaked key is reported even when
    /// another replica holds the owner's second signature.
    #[test]
    fn another_document_decides_whatever_else_is_shown() {
        let other = Proof::Conflict(Conflict::Duplicity);
        let again = Proof::Conflict(Conflict::RepeatedSigning);
        for (shown, decides) in [
            (vec![Proof::Nothing, Proof::Nothing], Proof::Nothing),
            (vec![Proof::Superseded, Proof::Nothing], Proof::Superseded),
            (vec![Proof::Superseded, again], again),
            (vec![again, Proof::Superseded], again),
            (vec![again, other], other),
            (vec![other, again], other),
            (vec![other, Proof::Superseded, again], other),
        ] {
            let proven = shown.iter().fold(Proof::Nothing, |a, b| weightier(a, *b));
            assert_eq!(proven, decides, "{shown:?}");
        }
    }

    async fn publisher_with_disk_copy(dir: &TestDir, owner: &TreeOwner, held: &[u8]) -> Server {
        let open = |budget| {
            ForgetfulStorage::persistent(dir.path(), DEFAULT_TTL, budget).expect("data directory")
        };
        assert_eq!(
            open(DEFAULT_MAX_STORAGE_BYTES).set(owner.key.to_vec(), held.to_vec()),
            StorageWriteStatus::Stored
        );
        // Restart with room for the position and digest alone.
        let store = Arc::new(open(128));
        let (cached, remembered) = store.snapshot(&owner.key);
        assert!(cached.is_none());
        assert!(remembered.is_some_and(|r| r.on_disk));
        let handler = Arc::new(DIDSignatureVerifierHandler::new("unused"));
        let mut publisher = Server::try_from(crate::network::ServerConfig {
            storage: Some(store),
            ..crate::network::ServerConfig::new(handler)
        })
        .expect("valid server configuration");
        publisher.listen(0, "127.0.0.1").await.expect("listen");
        publisher
    }

    #[tokio::test]
    async fn a_disk_copy_proves_a_refusal_before_and_after_the_lookup() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let held = owner.record(6, Some(&v5));
        let dir = TestDir::new();
        let mut publisher = publisher_with_disk_copy(&dir, &owner, &held).await;
        for (incoming, reason) in [
            (owner.record(6, Some(&v5)), SetRejection::SignedAgain),
            (owner.record(6, Some(b"other")), SetRejection::OtherDocument),
            (v5, SetRejection::NewerVersion),
        ] {
            assert_ne!(incoming, held);
            assert_eq!(
                publisher.set_detailed(&owner.did, incoming.clone()).await,
                SetOutcome::Rejected {
                    reason,
                    report: SetReport::default()
                }
            );
            // Enter after discovery as if the copy arrived during the lookup.
            let stale = reason == SetRejection::NewerVersion;
            assert_eq!(
                publisher
                    .set_digest_detailed(&owner.did, owner.key, incoming, LookupNodes::default())
                    .await,
                SetOutcome::Rejected {
                    reason,
                    report: SetReport {
                        expected_replicas: 1,
                        conflict_rejections: usize::from(!stale),
                        stale_rejections: usize::from(stale),
                        ..SetReport::default()
                    },
                }
            );
        }
        assert_eq!(publisher.get(&owner.did).await, Some(held));
        assert!(publisher.storage.snapshot(&owner.key).0.is_none());
        publisher.stop().await;
    }

    #[tokio::test]
    async fn a_damaged_disk_copy_leaves_a_local_refusal_unproven() {
        let owner = TreeOwner::new(1);
        let held = owner.record(6, Some(b"5"));
        let dir = TestDir::new();
        let mut publisher = publisher_with_disk_copy(&dir, &owner, &held).await;
        let file = dir.path().join(format!("{}.rec", hex::encode(owner.key)));
        std::fs::write(file, b"damaged").expect("damage the record file");
        let incoming = owner.record(6, Some(b"other"));
        assert_eq!(
            publisher.set_detailed(&owner.did, incoming).await,
            SetOutcome::Rejected {
                reason: SetRejection::ReplicaConflict,
                report: SetReport {
                    expected_replicas: 1,
                    conflict_rejections: 1,
                    unproven_refusals: 1,
                    ..SetReport::default()
                },
            }
        );
        publisher.stop().await;
    }

    /// A lookup that stopped at its bound with nodes left to ask may have
    /// missed nodes closer to the key: the publication is degraded even when
    /// every node it found holds the record, so the owner publishes again.
    /// Ports 16083-16084.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_publication_whose_lookup_was_cut_short_is_degraded() {
        let owner = TreeOwner::new(1);
        let record = owner.record(0, None);
        let handler = Arc::new(DIDSignatureVerifierHandler::new("unused"));
        let mut publisher = Server::try_from(crate::network::ServerConfig {
            node_id: Some([1; ID_LEN]),
            ..crate::network::ServerConfig::new(handler.clone())
        })
        .expect("valid server configuration");
        publisher.listen(16083, "127.0.0.1").await.unwrap();
        let mut replica = Server::try_from(crate::network::ServerConfig {
            node_id: Some([2; ID_LEN]),
            ..crate::network::ServerConfig::new(handler)
        })
        .expect("valid server configuration");
        replica.listen(16084, "127.0.0.1").await.unwrap();
        let lookup = |cut_short| LookupNodes {
            nodes: vec![Node::new(
                [2; ID_LEN],
                Some("127.0.0.1".to_string()),
                Some(16084),
            )],
            unresponsive: 0,
            cut_short,
        };

        let outcome = publisher
            .set_digest_detailed(&owner.did, owner.key, record.clone(), lookup(false))
            .await;
        assert!(matches!(outcome, SetOutcome::Complete(_)), "{outcome:?}");
        match publisher
            .set_digest_detailed(&owner.did, owner.key, record, lookup(true))
            .await
        {
            SetOutcome::Degraded(report) => {
                assert_eq!(report.acknowledged_replicas(), 2);
                assert_eq!(report.expected_replicas, 3);
                assert_eq!(report.unavailable_nodes, 1);
            }
            outcome => panic!("{outcome:?}"),
        }
        publisher.stop().await;
        replica.stop().await;
    }
}

#[cfg(test)]
mod retry_tests;
