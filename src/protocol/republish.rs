//! Republication of a held record to the nodes closest to its key (Kademlia
//! §2.5), and the repair of the holder from a replica that refuses it as
//! stale.

use std::sync::Arc;

use rand::seq::SliceRandom;

use crate::auth_handler::rules::{decide_locally, Held, Local};
use crate::crawling::{NodeSpiderCrawl, RPCFindResponse, SpiderProtocol};
use crate::node::{select_responsible_nodes, Node};
use crate::protocol::messages::StoreStatus;
use crate::storage::ReplaceStatus;
use crate::utils::{digest, ID_LEN, STATUS_LIST_KEY};

use super::AuthKademliaProtocol;

impl AuthKademliaProtocol {
    /// A daily pass keeps only keys. A renewal, rotation or expiry can
    /// happen while earlier keys are sent, or during this key's lookup.
    pub(crate) async fn republish_due(self: &Arc<Self>, age_secs: u64) {
        for key in self.storage.replication_keys(age_secs) {
            if !self.storage.is_due(&key, age_secs) {
                continue;
            }
            let nodes = self.republication_nodes(key).await;
            if nodes.is_empty() {
                continue;
            }
            if let Some(value) = self.storage.current_due(&key, age_secs).await {
                self.republish_to(key, value, &nodes).await;
            }
        }
    }

    /// Send `value`, the record this node holds under `key`, to the others
    /// of the `k` nodes closest to the key, this node included, as `set`
    /// chooses them, and return their answers, as `republish_to`. Sent to
    /// the `k` closest others, a replica gave a copy to the node after them,
    /// renewed by every republication.
    pub async fn republish(
        self: &Arc<Self>,
        key: [u8; ID_LEN],
        value: Vec<u8>,
    ) -> Vec<Option<StoreStatus>> {
        let nodes = self.republication_nodes(key).await;
        self.republish_to(key, value, &nodes).await
    }

    async fn republication_nodes(self: &Arc<Self>, key: [u8; ID_LEN]) -> Vec<Node> {
        let target = Node::from_id(key);
        let neighbours = self.router.read().await.find_neighbors(&target, None);
        if neighbours.is_empty() {
            return vec![];
        }
        let found = NodeSpiderCrawl::new(
            Arc::clone(self),
            target.clone(),
            neighbours,
            self.ksize,
            self.alpha,
        )
        .find()
        .await;
        let (_, nodes) = select_responsible_nodes(&self.source_node, &target, found, self.ksize);
        nodes
    }

    /// Send `value`, the record this node holds under `key`, to `nodes`.
    /// When replicas answer `Stale`, ask one of them, drawn at random, for its
    /// record, and take it as a replica holding `value` would: a higher
    /// position of the same DID with a valid signature. One fetch per call
    /// bounds what made-up refusals cost; the random draw keeps one node that
    /// always refuses without showing anything from blocking every repair.
    pub(crate) async fn republish_to(
        self: &Arc<Self>,
        key: [u8; ID_LEN],
        value: Vec<u8>,
        nodes: &[Node],
    ) -> Vec<Option<StoreStatus>> {
        let answers = self.store_replicas(nodes, key, &value, false).await;
        if key == digest(STATUS_LIST_KEY) {
            return answers;
        }
        let stale: Vec<&Node> = nodes
            .iter()
            .zip(&answers)
            .filter(|(_, answer)| **answer == Some(StoreStatus::Stale))
            .map(|(node, _)| node)
            .collect();
        let Some(&replica) = stale.choose(&mut rand::thread_rng()) else {
            return answers;
        };
        let call = Arc::clone(self).call_find_value(replica.clone(), Node::from_id(key));
        let taken = match RPCFindResponse::new(call.await).get_value() {
            Some(record) => self.take_higher(&key, &value, record).await,
            None => false,
        };
        if taken {
            log::info!(
                "republish {}: took the higher record {} showed",
                hex::encode(key),
                replica
            );
        } else {
            log::warn!(
                "republish {}: {} refused as stale without showing a higher record",
                hex::encode(key),
                replica
            );
        }
        answers
    }

    /// Replace `held`, the record stored under `key`, with `record` if a
    /// replica holding `held` would take it: a higher position, whose
    /// signature verifies, while `held` is still the stored record.
    async fn take_higher(&self, key: &[u8; ID_LEN], held: &[u8], record: Vec<u8>) -> bool {
        if decide_locally(key, Held::Record(held), &record) != Local::VerifyAndReplace {
            return false;
        }
        if !self.verify_for_key(key, &record).await {
            return false;
        }
        self.storage.replace_async(key, held, record).await == ReplaceStatus::Replaced
    }
}

#[cfg(test)]
mod tests {
    use crate::storage::IStorage;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use tokio::net::UdpSocket;

    use crate::auth_handler::test_tree::{body, TreeOwner, PLACEHOLDER};
    use crate::protocol::messages::{RpcMessage, WireNode};
    use crate::protocol::test_support::*;
    use crate::storage::ForgetfulStorage;

    use super::*;

    /// Delay FIND_NODE until the record changes. Observe the actual STOREs
    /// and acknowledge them so that an unexpected send cannot time out unseen.
    #[tokio::test]
    async fn daily_republication_rechecks_the_record_after_the_lookup() {
        use std::sync::atomic::AtomicU64;
        let owners = [TreeOwner::new(1), TreeOwner::new(2)];
        for change in ["unchanged", "rotation", "renewal", "expiry"] {
            let now = Arc::new(AtomicU64::new(0));
            let clock = Arc::clone(&now);
            let storage = Arc::new(ForgetfulStorage::in_memory(
                100,
                usize::MAX,
                Arc::new(move || clock.load(Ordering::Relaxed)),
            ));
            for owner in &owners {
                storage.set(owner.key.to_vec(), owner.record(6, Some(b"5")));
            }
            let holder =
                test_protocol_with_storage(Arc::new(CountingDidHandler::new()), false, storage)
                    .await;
            serve(&holder);
            let (socket, peer) = raw_peer([9; ID_LEN]).await;
            holder.router.write().await.add_contact(peer);
            now.store(50_000, Ordering::Relaxed);
            let run = holder.republish_due(50);
            tokio::pin!(run);
            let (lookup, from) = tokio::select! {
                _ = &mut run => panic!("missing lookup"),
                frame = read_frame(&socket) => frame,
            };
            let RpcMessage::FindNode { key, .. } = lookup.message else {
                panic!("expected FIND_NODE")
            };
            let owner = owners.iter().find(|o| o.key == key).unwrap();
            // Reuse the published bytes. Signing the same document again
            // can produce a different ML-DSA signature.
            let v6 = holder.storage.get(&key).unwrap();
            // The other key was queued too. Renew it before its turn.
            // Even a FIND_NODE for that key would be unnecessary.
            // At 100 s its age must still be below the 50 s threshold.
            now.store(51_000, Ordering::Relaxed);
            let other = owners.iter().find(|o| o.key != key).unwrap();
            let other_record = holder.storage.get(&other.key).unwrap();
            holder.storage.set(other.key.to_vec(), other_record);
            match change {
                "rotation" => {
                    holder
                        .storage
                        .set(owner.key.to_vec(), owner.record(7, Some(&v6)));
                }
                "renewal" => {
                    holder.storage.set(owner.key.to_vec(), v6.clone());
                }
                "expiry" => now.store(100_000, Ordering::Relaxed),
                _ => {}
            }
            send_raw(
                &socket,
                from,
                lookup.msg_id,
                false,
                RpcMessage::FindNodeResult { nodes: vec![] },
            )
            .await;
            let mut sent = 0;
            loop {
                tokio::select! {
                    _ = &mut run => break,
                    frame = try_read_message(&socket, Duration::from_secs(2)) => {
                        let (frame, from) = frame.expect("republication stalled");
                        let RpcMessage::Store { key, value, .. } = frame.message else {
                            panic!("unexpected message after {change}: {:?}", frame.message);
                        };
                        assert_eq!(key, owner.key);
                        assert!(value == v6, "unexpected record after {change}");
                        sent += 1;
                        let ack = RpcMessage::StoreResult { status: StoreStatus::Stored };
                        send_raw(&socket, from, frame.msg_id, false, ack).await;
                    }
                }
            }
            assert_eq!(sent, usize::from(change == "unchanged"), "{change}");
        }
    }

    async fn holder_of(key: [u8; ID_LEN], record: &[u8]) -> Arc<AuthKademliaProtocol> {
        let storage = Arc::new(ForgetfulStorage::new(-1));
        storage.set(key.to_vec(), record.to_vec());
        let protocol =
            test_protocol_with_storage(Arc::new(CountingDidHandler::new()), false, storage).await;
        serve(&protocol);
        protocol
    }

    /// A replica that refuses every STORE as stale and answers `FindValue`
    /// with `shown`, counting the fetches.
    fn stale_replica(socket: UdpSocket, shown: RpcMessage, fetches: Arc<AtomicUsize>) {
        tokio::spawn(async move {
            while let Some((frame, from)) = try_read_message(&socket, Duration::from_secs(5)).await
            {
                let answer = match frame.message {
                    RpcMessage::Store { .. } => RpcMessage::StoreResult {
                        status: StoreStatus::Stale,
                    },
                    RpcMessage::FindValue { .. } => {
                        fetches.fetch_add(1, Ordering::Relaxed);
                        shown.clone()
                    }
                    _ => continue,
                };
                send_raw(&socket, from, frame.msg_id, false, answer).await;
            }
        });
    }

    #[tokio::test]
    async fn a_holder_takes_the_higher_record_a_stale_replica_shows() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let holder = holder_of(owner.key, &v5).await;

        let storage = Arc::new(ForgetfulStorage::new(-1));
        storage.set(owner.key.to_vec(), v6.clone());
        let replica =
            test_protocol_with_storage(Arc::new(CountingDidHandler::new()), false, storage).await;
        serve(&replica);
        let port = replica.socket.local_addr().unwrap().port();

        let answers = holder
            .republish_to(owner.key, v5, &[contact_at([9; ID_LEN], port)])
            .await;
        assert_eq!(answers, vec![Some(StoreStatus::Stale)]);
        assert_eq!(holder.storage.get(&owner.key), Some(v6));
    }

    /// Nothing, another DID's record, a lower one, the same position signed
    /// again, or a record whose key is not the tree's: the holder keeps 5.
    #[tokio::test]
    async fn a_stale_replica_that_shows_no_valid_higher_record_changes_nothing() {
        let owner = TreeOwner::new(1);
        let v4 = owner.record(4, Some(b"3"));
        let v5 = owner.record(5, Some(&v4));
        let forged = owner.record_from(
            &body(PLACEHOLDER, owner.keys[5].public_key(), 6, Some(&v5)),
            6,
        );
        // The record of 6 with one bit of its signature flipped.
        let unsigned = {
            let mut record = owner.record(6, Some(&v5));
            record[20] ^= 1;
            record
        };
        let shown = [
            RpcMessage::FindValueNodes { nodes: vec![] },
            RpcMessage::FindValueHit {
                value: TreeOwner::new(2).record(6, Some(b"5")),
            },
            RpcMessage::FindValueHit { value: v4 },
            RpcMessage::FindValueHit {
                value: owner.record(5, Some(b"4")),
            },
            RpcMessage::FindValueHit { value: forged },
            RpcMessage::FindValueHit { value: unsigned },
        ];
        for message in shown {
            let holder = holder_of(owner.key, &v5).await;
            let (socket, contact) = raw_peer([9; ID_LEN]).await;
            let fetches = Arc::new(AtomicUsize::new(0));
            stale_replica(socket, message.clone(), Arc::clone(&fetches));
            holder.republish_to(owner.key, v5.clone(), &[contact]).await;
            assert_eq!(fetches.load(Ordering::Relaxed), 1, "{message:?}");
            assert_eq!(
                holder.storage.get(&owner.key),
                Some(v5.clone()),
                "{message:?}"
            );
        }
    }

    #[tokio::test]
    async fn one_republication_fetches_from_one_stale_replica() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let holder = holder_of(owner.key, &v5).await;
        let fetches = Arc::new(AtomicUsize::new(0));
        let mut replicas = vec![];
        for tag in 2..6u8 {
            let (socket, contact) = raw_peer([tag; ID_LEN]).await;
            stale_replica(
                socket,
                RpcMessage::FindValueNodes { nodes: vec![] },
                Arc::clone(&fetches),
            );
            replicas.push(contact);
        }
        let answers = holder.republish_to(owner.key, v5, &replicas).await;
        assert_eq!(answers, vec![Some(StoreStatus::Stale); 4]);
        assert_eq!(fetches.load(Ordering::Relaxed), 1);
    }

    /// A neighbour that answers each FIND_NODE with `k` nodes closer to the
    /// key than any before, made up on the spot at its own address, and
    /// each STORE as stored. It keeps the message ids of the FIND_NODE
    /// requests: a resend keeps its request's id, and is the same request.
    fn endless_neighbour(socket: UdpSocket, lookups: Arc<Mutex<HashSet<u32>>>) {
        tokio::spawn(async move {
            let port = socket.local_addr().unwrap().port();
            let mut closest = u64::MAX;
            while let Some((frame, from)) = try_read_message(&socket, Duration::from_secs(5)).await
            {
                let answer = match frame.message {
                    RpcMessage::FindNode { key, .. } => {
                        lookups.lock().unwrap().insert(frame.msg_id);
                        let nodes = (0..20)
                            .map(|_| {
                                closest -= 1;
                                let mut id = key;
                                for (byte, distance) in
                                    id[ID_LEN - 8..].iter_mut().zip(closest.to_be_bytes())
                                {
                                    *byte ^= distance;
                                }
                                WireNode::from(&contact_at(id, port))
                            })
                            .collect();
                        RpcMessage::FindNodeResult { nodes }
                    }
                    RpcMessage::Store { .. } => RpcMessage::StoreResult {
                        status: StoreStatus::Stored,
                    },
                    _ => continue,
                };
                send_raw(&socket, from, frame.msg_id, false, answer).await;
            }
        });
    }

    /// The daily republication sends one record after another, so a lookup
    /// without end held it up for every record. A neighbour that keeps
    /// answering with closer nodes made up on the spot holds the
    /// republication of a record for at most 8 × (k + alpha) requests.
    #[tokio::test]
    async fn a_neighbour_that_always_reports_closer_nodes_does_not_hold_up_a_republication() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let holder = holder_of(owner.key, &v5).await;
        let (socket, neighbour) = raw_peer([9; ID_LEN]).await;
        holder.router.write().await.add_contact(neighbour);
        let lookups = Arc::new(Mutex::new(HashSet::new()));
        endless_neighbour(socket, Arc::clone(&lookups));

        let answers = tokio::time::timeout(Duration::from_secs(5), holder.republish(owner.key, v5))
            .await
            .expect("the republication is held up in its lookup");
        assert!(lookups.lock().unwrap().len() <= 8 * (20 + 3));
        assert_eq!(answers, vec![Some(StoreStatus::Stored); 20]);
    }

    /// A writer stores 7 while the holder of 5 fetches 6: 7 stays.
    #[tokio::test]
    async fn a_higher_record_stored_meanwhile_is_kept() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let v7 = owner.record(7, Some(&v6));
        let holder = holder_of(owner.key, &v7).await;
        assert!(!holder.take_higher(&owner.key, &v5, v6).await);
        assert_eq!(holder.storage.get(&owner.key), Some(v7));
    }
}
