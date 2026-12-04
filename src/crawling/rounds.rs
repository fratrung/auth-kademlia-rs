//! Asking in rounds, each waiting for every request it sent: one round of
//! a lookup (`find_round`), for the quorum read of the Status List
//! (`quorum.rs`), and the peers of the next round, also for a value lookup
//! in rounds (`ValueSpiderCrawl::in_rounds`, the STORE check of an empty
//! replica).

use std::collections::HashMap;
use std::sync::Arc;

use crate::node::Node;
use crate::utils::ID_LEN;

use super::{RawResponse, SpiderCrawl, SpiderProtocol};

impl<P: SpiderProtocol> SpiderCrawl<P> {
    /// Execute one round of the iterative lookup.
    ///
    /// Contacts up to `alpha` uncontacted nearest nodes concurrently using
    /// `rpcmethod`. Returns a map from peer ID to raw response.
    ///
    /// When the nearest set has not changed since the last round (convergence),
    /// *all* remaining uncontacted nodes are queried instead of just `alpha`.
    pub async fn find_round<F, Fut>(&mut self, rpcmethod: F) -> HashMap<[u8; ID_LEN], RawResponse>
    where
        F: Fn(Arc<P>, Node, Node) -> Fut + Clone,
        Fut: std::future::Future<Output = RawResponse> + Send,
    {
        self.find_round_limited(usize::MAX, rpcmethod).await
    }

    /// Execute one crawl round while contacting no more than `limit` peers.
    /// A value-quorum lookup uses this to cap record-bearing responses without
    /// limiting how many closer nodes it may discover over successive rounds.
    pub async fn find_round_limited<F, Fut>(
        &mut self,
        limit: usize,
        rpcmethod: F,
    ) -> HashMap<[u8; ID_LEN], RawResponse>
    where
        F: Fn(Arc<P>, Node, Node) -> Fut + Clone,
        Fut: std::future::Future<Output = RawResponse> + Send,
    {
        let peers = self.next_peers(limit);

        let mut futs: Vec<_> = Vec::with_capacity(peers.len());
        for peer in &peers {
            let proto = Arc::clone(&self.protocol);
            let peer_clone = peer.clone();
            let node_clone = self.node.clone();
            let f = rpcmethod.clone();
            let id = peer.id;
            futs.push(async move { (id, f(proto, peer_clone, node_clone).await) });
        }

        futures::future::join_all(futs).await.into_iter().collect()
    }

    /// Select up to `limit` peers for the next round, within the requests
    /// left to the lookup, and mark them as contacted.
    pub(super) fn next_peers(&mut self, limit: usize) -> Vec<Node> {
        log::info!("Crawling with nearest: {}", self.nearest);

        let current_ids = self.nearest.get_ids();
        let count = if self.ask_everyone || current_ids == self.last_ids_crawled {
            self.nearest.len()
        } else {
            self.alpha
        }
        .min(limit)
        .min(self.max_asked.saturating_sub(self.asked));
        self.last_ids_crawled = current_ids;

        let peers: Vec<Node> = self
            .nearest
            .get_uncontacted()
            .into_iter()
            .take(count)
            .collect();
        for peer in &peers {
            self.nearest.mark_contacted(peer);
        }
        if !peers.is_empty() {
            self.rounds += 1;
        }
        self.asked += peers.len();
        peers
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};

    use crate::crawling::test_support::*;
    use crate::crawling::{FindPayload, RawResponse, SpiderCrawl, SpiderProtocol};
    use crate::node::Node;
    use crate::utils::ID_LEN;

    struct RecordingProtocol {
        contacted: Mutex<Vec<[u8; ID_LEN]>>,
    }

    #[async_trait::async_trait]
    impl SpiderProtocol for RecordingProtocol {
        async fn call_find_node(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
            self.contacted.lock().unwrap().push(peer.id);
            RawResponse(true, FindPayload::Empty)
        }

        async fn call_find_value(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
            self.contacted.lock().unwrap().push(peer.id);
            RawResponse(true, FindPayload::Empty)
        }

        async fn failing_among(&self, _nodes: &[Node]) -> HashSet<[u8; ID_LEN]> {
            HashSet::new()
        }
    }

    #[test]
    fn converged_standard_crawl_contacts_all_remaining_peers() {
        test_runtime().block_on(async {
            let protocol = Arc::new(RecordingProtocol {
                contacted: Mutex::new(vec![]),
            });
            let target = Node::from_id([0; ID_LEN]);
            let peers = (1_u8..=5)
                .map(|marker| Node::from_id([marker; ID_LEN]))
                .collect();
            let mut crawl = SpiderCrawl::new(protocol.clone(), target, peers, 20, 2);

            crawl
                .find_round(
                    |proto, peer, node| async move { proto.call_find_node(peer, node).await },
                )
                .await;
            assert_eq!(protocol.contacted.lock().unwrap().len(), 2);

            crawl
                .find_round(
                    |proto, peer, node| async move { proto.call_find_node(peer, node).await },
                )
                .await;
            assert_eq!(
                protocol.contacted.lock().unwrap().len(),
                5,
                "a converged normal Kademlia crawl must contact all three remaining peers"
            );
        });
    }
}
