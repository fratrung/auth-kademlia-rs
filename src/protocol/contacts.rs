//! Upkeep of the routing table's contacts: failures and their backoff, nodes
//! seen alive again, new contacts, pings of failing contacts, and the ids of
//! the buckets to refresh.

use std::sync::Arc;
use std::time::Duration;

use crate::node::Node;
use crate::protocol::transport::RPC_TIMEOUT;
use crate::routing::random_id_in;
use crate::utils::ID_LEN;

use super::AuthKademliaProtocol;

/// A contact silent for this long may have missed records when it comes back.
pub(super) const RETURNED_AFTER: Duration = RPC_TIMEOUT;

impl AuthKademliaProtocol {
    pub(super) async fn note_failure(&self, peer: &Node) {
        self.router.write().await.record_failure(peer);
    }

    /// Returns how long the contact had been failing, if it was. The read lock
    /// keeps the common case, a healthy contact, off the write lock.
    ///
    /// Only the registered endpoint can vouch for a failing contact, so a forged
    /// message cannot redirect it. A stale contact also accepts a new endpoint,
    /// otherwise a peer that changed address could never be reached again.
    pub(super) async fn note_alive(&self, node: &Node) -> Option<Duration> {
        {
            let router = self.router.read().await;
            if !router.has_failures(&node.id) {
                return None;
            }
            let from_registered_endpoint = router
                .get_contact(&node.id)
                .is_some_and(|contact| contact.same_home_as(node));
            if !from_registered_endpoint && !router.is_stale(&node.id) {
                return None;
            }
        }
        self.router.write().await.record_success(&node.id)
    }

    /// Ping up to `limit` failing contacts whose backoff has elapsed. Probing
    /// here keeps the cost of a dead contact out of user lookups.
    pub(crate) async fn probe_failing_contacts(self: &Arc<Self>, limit: usize) {
        let due = self.router.read().await.contacts_due_for_probe(limit);
        futures::future::join_all(due.iter().map(|node| self.call_ping_node(node))).await;
    }

    /// Add `node` to the routing table. A full bucket that cannot split gives
    /// its oldest contact, which is pinged to learn whether it is still there
    /// (§2.2): at most one ping per contact at a time, however many new nodes
    /// fall into that bucket.
    pub(super) async fn add_contact(self: &Arc<Self>, node: Node) {
        let oldest = self.router.write().await.add_contact(node);
        self.contact_added.notify_waiters();
        let Some(oldest) = oldest else {
            return;
        };
        if self.oldest_pings_in_flight.insert(oldest.id, ()).is_some() {
            return;
        }
        let p = Arc::clone(self);
        self.spawn_task(async move {
            p.call_ping_node(&oldest).await;
            p.oldest_pings_in_flight.remove(&oldest.id);
        });
    }

    /// Ping `node` to check liveness (§4.2 LRU eviction).
    ///
    /// A failure is counted, and the node is replaced once stale if a replacement
    /// is available (`record_failure`). On success the Pong response triggers
    /// `schedule_welcome_if_new` in `handle_datagram`, refreshing the routing table.
    pub async fn call_ping_node(self: &Arc<Self>, node: &Node) {
        let addr = match node.address() {
            Some(a) => a,
            None => return,
        };
        let (ok, _) = self.call_ping_addr(&addr).await;
        if !ok {
            log::warn!("ping: no response from {}", node);
            self.note_failure(node).await;
        }
        // On success: the Pong, in handle_datagram, already calls schedule_welcome_if_new.
    }

    /// A random id in each bucket that does not contain this node's own id,
    /// for the refreshes that end a join (Kademlia §2.3): "u refreshes all
    /// k-buckets further away than its closest neighbor". A node outside the
    /// bucket of this node's id is farther from it than any inside, so these
    /// are the buckets further away than its closest neighbour, and at most
    /// a few empty ones nearer.
    pub async fn join_refresh_ids(&self) -> Vec<[u8; ID_LEN]> {
        let own = self.source_node.long_id;
        self.router
            .read()
            .await
            .buckets()
            .iter()
            .filter(|bucket| !bucket.covers(own))
            .map(|bucket| random_id_in(&bucket.range))
            .collect()
    }

    /// Return a random ID for each lonely bucket, constrained to that bucket's
    /// keyspace range (§2.3), as Python's `random.randint(*bucket.range)`.
    pub async fn get_refresh_ids(&self) -> Vec<[u8; ID_LEN]> {
        self.router
            .read()
            .await
            .lonely_buckets()
            .iter()
            .map(|b| random_id_in(&b.range))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use crate::protocol::test_support::*;

    use super::*;

    #[tokio::test]
    async fn forged_endpoint_cannot_clear_a_failing_contact() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let registered = contact_at([9; ID_LEN], 7000);
        {
            let mut router = protocol.router.write().await;
            router.add_contact(registered.clone());
            router.record_failure(&registered);
        }

        let forged = contact_at([9; ID_LEN], 7001);
        assert!(protocol.note_alive(&forged).await.is_none());
        assert!(protocol.router.read().await.has_failures(&registered.id));

        assert!(protocol.note_alive(&registered).await.is_some());
        assert!(!protocol.router.read().await.has_failures(&registered.id));
    }

    #[tokio::test]
    async fn stale_contact_accepts_a_new_endpoint() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let registered = contact_at([9; ID_LEN], 7000);
        {
            let mut router = protocol.router.write().await;
            router.add_contact(registered.clone());
            let mut now = Instant::now();
            for _ in 0..crate::routing::STALE_AFTER_FAILURES {
                router.record_failure_at(&registered, now);
                now += Duration::from_secs(10_000);
            }
            assert!(router.is_stale(&registered.id));
        }

        let moved = contact_at([9; ID_LEN], 7001);
        assert!(protocol.note_alive(&moved).await.is_some());
        assert!(!protocol.router.read().await.has_failures(&registered.id));
    }

    /// Twenty contacts at each of four distances split the table into the
    /// bucket of this node's id and three others: the join looks up one id
    /// in each of the three, none in its own.
    #[tokio::test]
    async fn a_join_looks_up_one_id_in_each_bucket_but_its_own() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        {
            let mut router = protocol.router.write().await;
            for top in [0x80, 0x40, 0x20, 0x10] {
                for low in 0..20u8 {
                    let mut id = [0; ID_LEN];
                    id[0] = top;
                    id[ID_LEN - 1] = low;
                    router.add_contact(contact_at(id, 7000));
                }
            }
        }
        let own = protocol.source_node.long_id;
        let ids = protocol.join_refresh_ids().await;
        let router = protocol.router.read().await;
        let others: Vec<_> = router
            .buckets()
            .iter()
            .filter(|bucket| !bucket.covers(own))
            .collect();
        assert_eq!(others.len(), 3, "{} buckets", router.buckets().len());
        assert_eq!(ids.len(), others.len());
        for (id, bucket) in ids.iter().zip(&others) {
            assert!(bucket.covers(Node::from_id(*id).long_id));
        }
    }
}
