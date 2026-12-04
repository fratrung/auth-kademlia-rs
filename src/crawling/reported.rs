//! The nodes a lookup meets: those answers report, which join it unless
//! they failed in it or this node knows they are not responding, those that
//! failed, and the result of a lookup of nodes, the `k` closest that
//! answered.

use crate::node::Node;
use crate::utils::ID_LEN;

use super::{LookupNodes, SpiderCrawl, SpiderProtocol};

impl<P: SpiderProtocol> SpiderCrawl<P> {
    /// Add contacts reported by a peer, leaving out those that failed in this
    /// lookup or that this node knows are not responding (Kademlia §4.1). Other
    /// nodes may not have tried them yet, so they can keep reporting them.
    /// An answer counts for at most `ksize` nodes, those closest to the target,
    /// as FIND_NODE returns: a longer list would only grow the lookup.
    /// Whether one of them is closer to the target than every node met
    /// before.
    pub(super) async fn add_reported(&mut self, mut nodes: Vec<Node>) -> bool {
        if nodes.len() > self.ksize {
            nodes.sort_unstable_by_key(|node| node.distance_to(&self.node));
            nodes.truncate(self.ksize);
        }
        let known_failing = self.protocol.failing_among(&nodes).await;
        let usable: Vec<Node> = nodes
            .into_iter()
            .filter(|node| !self.failed.contains(&node.id) && !known_failing.contains(&node.id))
            .collect();
        self.skipped.extend(known_failing);
        let closest = usable.iter().map(|node| node.distance_to(&self.node)).min();
        let closer =
            closest.is_some_and(|closest| self.closest_seen.is_none_or(|seen| closest < seen));
        if closer {
            self.closest_seen = closest;
        }
        self.nearest.push(usable);
        closer
    }

    /// Drop peers that did not respond from this lookup for good, so that the
    /// result holds only peers that did (Kademlia §2.3).
    pub(super) fn remove_failed(&mut self, peers: Vec<[u8; ID_LEN]>) {
        self.nearest.remove(&peers);
        self.failed.extend(peers);
    }

    /// The `ksize` closest nodes that answered, however the lookup ended. One
    /// that ends by the rule of Kademlia (§2.3) has heard from the `ksize`
    /// closest nodes it met, so these are they; one cut short may have met
    /// closer nodes that it never asked, or that never answered, and a
    /// publication would send them its STOREs.
    pub(super) fn lookup_nodes(&self) -> LookupNodes {
        LookupNodes {
            nodes: self
                .nearest
                .closest_matching(self.ksize, |node| self.answered.contains(&node.id)),
            unresponsive: self.failed.union(&self.skipped).count(),
            cut_short: self.cut_short,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};

    use crate::crawling::test_support::*;
    use crate::crawling::{FindPayload, NodeSpiderCrawl, RawResponse, SpiderProtocol};
    use crate::node::Node;
    use crate::utils::ID_LEN;

    /// Peers answer FIND_NODE with a fixed list; peers in `dead` never answer.
    #[derive(Default)]
    struct ScriptedProtocol {
        reports: HashMap<[u8; ID_LEN], Vec<Node>>,
        dead: HashSet<[u8; ID_LEN]>,
        known_failing: HashSet<[u8; ID_LEN]>,
        contacted: Mutex<Vec<[u8; ID_LEN]>>,
    }

    #[async_trait::async_trait]
    impl SpiderProtocol for ScriptedProtocol {
        async fn call_find_node(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
            self.contacted.lock().unwrap().push(peer.id);
            if self.dead.contains(&peer.id) {
                return RawResponse(false, FindPayload::Empty);
            }
            let reported = self.reports.get(&peer.id).cloned().unwrap_or_default();
            let tuples = reported
                .into_iter()
                .map(|node| (node.id.to_vec(), node.ip, node.port))
                .collect();
            RawResponse(true, FindPayload::Nodes(tuples))
        }

        async fn call_find_value(self: Arc<Self>, _peer: Node, _target: Node) -> RawResponse {
            RawResponse(true, FindPayload::Empty)
        }

        async fn failing_among(&self, nodes: &[Node]) -> HashSet<[u8; ID_LEN]> {
            nodes
                .iter()
                .filter(|node| self.known_failing.contains(&node.id))
                .map(|node| node.id)
                .collect()
        }
    }

    #[test]
    fn peer_reported_after_failing_stays_out_of_the_lookup() {
        test_runtime().block_on(async {
            let (dead, alive) = (contact(1), contact(2));
            let protocol = Arc::new(ScriptedProtocol {
                reports: HashMap::from([(alive.id, vec![dead.clone()])]),
                dead: HashSet::from([dead.id]),
                ..ScriptedProtocol::default()
            });
            // alpha = 1 and `dead` is closer, so it fails before `alive` reports it.
            let lookup = NodeSpiderCrawl::new(
                protocol.clone(),
                Node::from_id([0; ID_LEN]),
                vec![dead.clone(), alive.clone()],
                20,
                1,
            )
            .find_lookup_nodes()
            .await;

            assert_eq!(lookup.nodes.len(), 1);
            assert_eq!(lookup.nodes[0].id, alive.id);
            assert_eq!(lookup.unresponsive, 1);
            let contacted = protocol.contacted.lock().unwrap();
            assert_eq!(contacted.iter().filter(|id| **id == dead.id).count(), 1);
        });
    }

    #[test]
    fn reported_peer_known_to_be_failing_is_not_queried() {
        test_runtime().block_on(async {
            let (failing, alive) = (contact(1), contact(2));
            let protocol = Arc::new(ScriptedProtocol {
                reports: HashMap::from([(alive.id, vec![failing.clone()])]),
                known_failing: HashSet::from([failing.id]),
                ..ScriptedProtocol::default()
            });
            let lookup = NodeSpiderCrawl::new(
                protocol.clone(),
                Node::from_id([0; ID_LEN]),
                vec![alive.clone()],
                20,
                3,
            )
            .find_lookup_nodes()
            .await;

            assert_eq!(lookup.nodes.len(), 1);
            assert_eq!(lookup.unresponsive, 1);
            assert_eq!(*protocol.contacted.lock().unwrap(), vec![alive.id]);
        });
    }

    #[test]
    fn known_failing_peer_is_still_queried_as_a_last_resort() {
        test_runtime().block_on(async {
            let failing = contact(1);
            let protocol = Arc::new(ScriptedProtocol {
                known_failing: HashSet::from([failing.id]),
                ..ScriptedProtocol::default()
            });
            let lookup = NodeSpiderCrawl::new(
                protocol.clone(),
                Node::from_id([0; ID_LEN]),
                vec![failing.clone()],
                20,
                3,
            )
            .find_lookup_nodes()
            .await;

            assert_eq!(*protocol.contacted.lock().unwrap(), vec![failing.id]);
            assert_eq!(lookup.nodes.len(), 1, "it responded, so it counts");
        });
    }

    /// k = 3: A does not answer, B and C report D. D was met beyond k and
    /// takes A's place, so the lookup still returns k nodes.
    #[test]
    fn a_node_met_beyond_k_replaces_a_peer_that_does_not_answer() {
        test_runtime().block_on(async {
            let (a, b, c, d) = (contact(1), contact(2), contact(3), contact(4));
            let protocol = Arc::new(ScriptedProtocol {
                reports: HashMap::from([(b.id, vec![d.clone()]), (c.id, vec![d.clone()])]),
                dead: HashSet::from([a.id]),
                ..ScriptedProtocol::default()
            });
            let lookup = NodeSpiderCrawl::new(
                protocol.clone(),
                Node::from_id([0; ID_LEN]),
                vec![a.clone(), b.clone(), c.clone()],
                3,
                3,
            )
            .find_lookup_nodes()
            .await;

            let ids: Vec<_> = lookup.nodes.iter().map(|node| node.id).collect();
            assert_eq!(ids, vec![b.id, c.id, d.id]);
            assert_eq!(lookup.unresponsive, 1);
            assert!(!lookup.cut_short, "it asked every node it met");
        });
    }

    /// A peer's answer counts for at most k nodes, the k closest to the target:
    /// a peer cannot fill the lookup with an unbounded list.
    #[test]
    fn an_answer_counts_for_at_most_k_nodes() {
        test_runtime().block_on(async {
            let reporter = contact(200);
            // Farthest first: the k closest are taken whatever the order.
            let reported: Vec<Node> = (1..=10).rev().map(contact).collect();
            let protocol = Arc::new(ScriptedProtocol {
                reports: HashMap::from([(reporter.id, reported)]),
                dead: (1..=3).map(|marker| contact(marker).id).collect(),
                ..ScriptedProtocol::default()
            });
            let lookup = NodeSpiderCrawl::new(
                protocol.clone(),
                Node::from_id([0; ID_LEN]),
                vec![reporter.clone()],
                3,
                3,
            )
            .find_lookup_nodes()
            .await;

            let mut contacted = protocol.contacted.lock().unwrap().clone();
            contacted.sort();
            let mut expected: Vec<_> = [1, 2, 3, 200].map(|marker| contact(marker).id).to_vec();
            expected.sort();
            assert_eq!(
                contacted, expected,
                "nodes 4 to 10 were beyond k in the answer"
            );
            let ids: Vec<_> = lookup.nodes.iter().map(|node| node.id).collect();
            assert_eq!(ids, vec![reporter.id]);
            assert_eq!(lookup.unresponsive, 3);
        });
    }
}
