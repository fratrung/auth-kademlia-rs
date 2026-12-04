//! Whether a lookup may still ask: within `LOOKUP_DEADLINE` of its start
//! and `max_requests` requests (`mod.rs`). A lookup stopped there with nodes
//! left to ask is cut short.

use tokio::time::Instant;

use super::{SpiderCrawl, SpiderProtocol, LOOKUP_DEADLINE};

impl<P: SpiderProtocol> SpiderCrawl<P> {
    pub(super) fn deadline(&self) -> Instant {
        self.started + LOOKUP_DEADLINE
    }

    /// Whether to start another round: some of the closest nodes met are
    /// still to ask, and the lookup is within its time and its requests.
    pub(super) fn more_to_ask(&mut self) -> bool {
        !self.nearest.have_contacted_all() && self.may_ask()
    }

    /// Whether the lookup may send one more request, asked when some of the
    /// closest nodes met are still to ask: within `LOOKUP_DEADLINE` and
    /// `max_asked`. A peer can keep a lookup going without end by reporting,
    /// in each answer, closer nodes made up on the spot; past its bounds the
    /// lookup is cut short and ends with the closest nodes that answered.
    pub(super) fn may_ask(&mut self) -> bool {
        if self.asked < self.max_asked && Instant::now() < self.deadline() {
            return true;
        }
        if !self.cut_short {
            self.cut_short = true;
            log::warn!(
                "Lookup for {} cut short after {} requests in {:.1?}, with nodes left to ask",
                self.node,
                self.asked,
                self.started.elapsed()
            );
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use crate::crawling::test_support::*;
    use crate::crawling::{
        FindPayload, Held, NodeSpiderCrawl, RawResponse, SpiderProtocol, ValueSearch,
        ValueSpiderCrawl, LOOKUP_DEADLINE,
    };
    use crate::node::Node;
    use crate::utils::ID_LEN;

    /// Answers every request, after `delay`, with `ksize` nodes met nowhere
    /// before, each closer to the target (all zeros) than every node before
    /// it: a lookup never runs out of closer nodes to ask.
    struct EndlessProtocol {
        delay: Duration,
        ksize: usize,
        closest: Mutex<u64>,
        asked: Mutex<usize>,
        asked_as: Mutex<HashSet<[u8; ID_LEN]>>,
    }

    impl EndlessProtocol {
        fn new(delay: Duration, ksize: usize) -> Arc<Self> {
            Arc::new(Self {
                delay,
                ksize,
                closest: Mutex::new(u64::MAX),
                asked: Mutex::new(0),
                asked_as: Mutex::new(HashSet::new()),
            })
        }

        fn asked(&self) -> usize {
            *self.asked.lock().unwrap()
        }

        async fn closer_nodes(&self, peer: Node) -> RawResponse {
            *self.asked.lock().unwrap() += 1;
            self.asked_as.lock().unwrap().insert(peer.id);
            tokio::time::sleep(self.delay).await;
            let mut closest = self.closest.lock().unwrap();
            let nodes = (0..self.ksize)
                .map(|_| {
                    *closest -= 1;
                    let mut id = [0; ID_LEN];
                    id[ID_LEN - 8..].copy_from_slice(&closest.to_be_bytes());
                    (id.to_vec(), Some("127.0.0.1".to_string()), Some(7000))
                })
                .collect();
            RawResponse(true, FindPayload::Nodes(nodes))
        }
    }

    #[async_trait::async_trait]
    impl SpiderProtocol for EndlessProtocol {
        async fn call_find_node(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
            self.closer_nodes(peer).await
        }

        async fn call_find_value(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
            self.closer_nodes(peer).await
        }

        async fn held_among(&self, _nodes: &[Node]) -> HashMap<Node, Held> {
            HashMap::new()
        }
    }

    /// A peer that answers each request with closer nodes made up on the
    /// spot keeps a lookup going without end. It stops after 8 × (k + alpha)
    /// requests, as cut short, with the closest nodes that answered: the
    /// closer nodes of the last answers were never asked.
    #[test]
    fn a_node_lookup_that_keeps_meeting_closer_nodes_stops_at_its_budget() {
        paused_runtime().block_on(async {
            let protocol = EndlessProtocol::new(Duration::from_millis(100), 3);
            let lookup = NodeSpiderCrawl::new(
                protocol.clone(),
                Node::from_id([0; ID_LEN]),
                vec![contact(0xff)],
                3,
                3,
            )
            .find_lookup_nodes();
            let lookup = tokio::time::timeout(Duration::from_secs(5), lookup)
                .await
                .expect("the lookup does not stop");
            assert_eq!(protocol.asked(), 48, "8 × (k + alpha) requests");
            assert!(lookup.cut_short);
            assert_eq!(lookup.nodes.len(), 3);
            let asked = protocol.asked_as.lock().unwrap();
            for node in &lookup.nodes {
                assert!(asked.contains(&node.id), "{node} was never asked");
            }
        });
    }

    /// The same for the lookups of a value: a GET's, which then tells that
    /// it is incomplete, the Status List's quorum, and `find`.
    #[test]
    fn a_value_lookup_that_keeps_meeting_closer_nodes_stops_at_its_budget() {
        paused_runtime().block_on(async {
            let target = Node::from_id([0; ID_LEN]);
            let within = Duration::from_secs(5);

            let protocol = EndlessProtocol::new(Duration::from_millis(100), 3);
            let mut crawl =
                ValueSpiderCrawl::new(protocol, target.clone(), vec![contact(0xff)], 3, 3);
            let search = crawl.search(
                None,
                |protocol, peer, target| protocol.call_find_value(peer, target),
                |_, _| async { None },
            );
            let outcome = tokio::time::timeout(within, search)
                .await
                .expect("the search does not stop");
            assert_eq!(outcome, ValueSearch::Incomplete);
            assert_eq!(crawl.asked(), 48, "8 × (k + alpha) requests");

            let protocol = EndlessProtocol::new(Duration::from_millis(100), 3);
            let quorum =
                ValueSpiderCrawl::new(protocol.clone(), target.clone(), vec![contact(0xff)], 3, 3)
                    .find_quorum(vec![], 2, 3);
            let value = tokio::time::timeout(within, quorum)
                .await
                .expect("the quorum lookup does not stop");
            assert_eq!(value, None);
            assert_eq!(protocol.asked(), 48);

            let protocol = EndlessProtocol::new(Duration::from_millis(100), 3);
            let find =
                ValueSpiderCrawl::new(protocol.clone(), target, vec![contact(0xff)], 3, 3).find();
            let (value, lookup) = tokio::time::timeout(within, find)
                .await
                .expect("the value lookup does not stop");
            assert_eq!(value, None);
            assert!(lookup.cut_short);
            assert_eq!(protocol.asked(), 48);
        });
    }

    /// A peer that answers slowly, each time with closer nodes, keeps a
    /// lookup asking well past the time any honest lookup takes before it
    /// sends that many requests. No round starts after `LOOKUP_DEADLINE`;
    /// the lookup ends with the round in flight.
    #[test]
    fn a_slow_node_lookup_stops_at_its_deadline() {
        paused_runtime().block_on(async {
            let delay = Duration::from_secs(1);
            let protocol = EndlessProtocol::new(delay, 20);
            let started = tokio::time::Instant::now();
            let lookup = NodeSpiderCrawl::new(
                protocol.clone(),
                Node::from_id([0; ID_LEN]),
                vec![contact(0xff)],
                20,
                3,
            )
            .find_lookup_nodes();
            let lookup = tokio::time::timeout(Duration::from_secs(60), lookup)
                .await
                .expect("the lookup does not stop");
            let took = started.elapsed();
            assert!(lookup.cut_short);
            assert!(
                protocol.asked() < 8 * (20 + 3),
                "stopped by the deadline, not by the requests"
            );
            assert!(
                took >= LOOKUP_DEADLINE && took <= LOOKUP_DEADLINE + delay,
                "{took:?}"
            );
        });
    }

    /// A search stops waiting at `LOOKUP_DEADLINE` even when its caller set
    /// no deadline, as a GET does, also for the requests in flight.
    #[test]
    fn a_slow_search_stops_waiting_at_its_deadline() {
        paused_runtime().block_on(async {
            let protocol = EndlessProtocol::new(Duration::from_millis(1500), 20);
            let started = tokio::time::Instant::now();
            let mut crawl = ValueSpiderCrawl::new(
                protocol,
                Node::from_id([0; ID_LEN]),
                vec![contact(0xff)],
                20,
                3,
            );
            let search = crawl.search(
                None,
                |protocol, peer, target| protocol.call_find_value(peer, target),
                |_, _| async { None },
            );
            let outcome = tokio::time::timeout(Duration::from_secs(60), search)
                .await
                .expect("the search does not stop");
            assert_eq!(outcome, ValueSearch::Incomplete);
            // The requests asked at 9 s would answer at 10.5 s.
            let took = started.elapsed();
            assert!(
                took >= LOOKUP_DEADLINE && took < LOOKUP_DEADLINE + Duration::from_millis(100),
                "{took:?}"
            );
        });
    }
}
