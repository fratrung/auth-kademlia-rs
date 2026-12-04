//! Asking without rounds (Kademlia §2.3): at most `alpha` requests hold a
//! place, a request is set aside after the wait before its first resend,
//! and each request runs in a task the lookup owns (`Requests`). The
//! lookups that ask this way are in `value.rs` and `nodes.rs`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::node::Node;
use crate::utils::ID_LEN;

use super::{RPCFindResponse, RawResponse, SpiderCrawl, SpiderProtocol};

/// A request of a lookup without rounds, running in its own task.
pub(super) struct Waiting {
    node: Node,
    asked_at: Instant,
    /// When the lookup stops counting it among the `alpha` and asks another
    /// node in its place, unless it has answered by then.
    set_aside_at: Instant,
    set_aside: bool,
}

/// The requests a lookup without rounds waits for. Each runs as its own
/// task, owned by the lookup, and those still running when the lookup
/// returns or is dropped are aborted (futurelock: see
/// `ValueSpiderCrawl::search`).
pub(super) struct Requests {
    tasks: JoinSet<([u8; ID_LEN], RawResponse)>,
    pub(super) waiting: HashMap<[u8; ID_LEN], Waiting>,
}

impl Requests {
    pub(super) fn new() -> Self {
        Self {
            tasks: JoinSet::new(),
            waiting: HashMap::new(),
        }
    }

    /// Requests not set aside: they hold one of the `alpha` places.
    fn holding_a_place(&self) -> usize {
        self.waiting
            .values()
            .filter(|request| !request.set_aside)
            .count()
    }

    /// The nodes asked at least `silent_for` ago that have not answered.
    pub(super) fn silent_for(&self, silent_for: Duration) -> Vec<Node> {
        self.waiting
            .values()
            .filter(|request| request.asked_at.elapsed() >= silent_for)
            .map(|request| request.node.clone())
            .collect()
    }
}

/// What a lookup without rounds met while it waited.
pub(super) enum Event {
    /// A node answered, or its request failed.
    Answer(Node, RawResponse),
    /// Requests reached the time to be set aside, or the deadline came.
    Timer,
    /// No request is waiting.
    Idle,
}

/// What an answer brought to a lookup.
pub(super) enum Answered {
    /// Nothing: the request failed, and the node left the lookup.
    Nothing,
    /// Nodes, which joined the lookup.
    Nodes,
    /// A value, for the caller to check.
    Value(Vec<u8>),
}

impl<P: SpiderProtocol> SpiderCrawl<P> {
    /// Ask, without rounds, the closest nodes met and not yet asked, while
    /// fewer than `alpha` requests hold a place and the lookup is within its
    /// bounds: "this recursion can begin before all α of the previous RPCs
    /// have returned" (Kademlia §2.3). Once `alpha` answers in a row brought
    /// no node closer than the closest met, up to `ksize` hold a place, so
    /// that every one of the `ksize` closest not yet asked is asked, the
    /// paper's rule for "a round of FIND_NODEs" that "fails to return a node
    /// any closer". A request is set aside, and gives up its place, after
    /// the wait before its first resend (`SpiderProtocol::set_aside_after`).
    pub(super) fn ask_more<R, RFut>(&mut self, requests: &mut Requests, rpc: &R)
    where
        R: Fn(Arc<P>, Node, Node) -> RFut,
        RFut: std::future::Future<Output = RawResponse> + Send + 'static,
    {
        let alpha = self.alpha.max(1);
        let places = if self.unimproved >= alpha {
            self.ksize.max(alpha)
        } else {
            alpha
        };
        while requests.holding_a_place() < places {
            let Some(peer) = self.nearest.get_uncontacted().into_iter().next() else {
                return;
            };
            if !self.may_ask() {
                return;
            }
            log::debug!("Lookup for {} asks {}", self.node, peer);
            self.nearest.mark_contacted(&peer);
            self.asked += 1;
            let asked_at = Instant::now();
            let set_aside_at = asked_at + self.protocol.set_aside_after(&peer);
            let id = peer.id;
            let request = rpc(Arc::clone(&self.protocol), peer.clone(), self.node.clone());
            requests.tasks.spawn(async move { (id, request.await) });
            requests.waiting.insert(
                id,
                Waiting {
                    node: peer,
                    asked_at,
                    set_aside_at,
                    set_aside: false,
                },
            );
        }
    }

    /// Wait for the next answer, the next request to set aside, or
    /// `deadline` if it has not passed, whichever comes first. The requests
    /// run in their own tasks, so nothing here stops them from being polled.
    pub(super) async fn next_event(&self, requests: &mut Requests, deadline: Instant) -> Event {
        let now = Instant::now();
        let next_set_aside = requests
            .waiting
            .values()
            .filter(|request| !request.set_aside)
            .map(|request| request.set_aside_at)
            .min();
        let wake = match (next_set_aside, (deadline > now).then_some(deadline)) {
            (Some(set_aside), Some(deadline)) => Some(set_aside.min(deadline)),
            (set_aside, deadline) => set_aside.or(deadline),
        };
        loop {
            let joined = match wake {
                Some(wake) => {
                    match tokio::time::timeout_at(wake, requests.tasks.join_next()).await {
                        Ok(joined) => joined,
                        Err(_) => {
                            let now = Instant::now();
                            for request in requests.waiting.values_mut() {
                                if request.set_aside_at <= now {
                                    request.set_aside = true;
                                }
                            }
                            return Event::Timer;
                        }
                    }
                }
                None => requests.tasks.join_next().await,
            };
            match joined {
                None => return Event::Idle,
                Some(Ok((id, raw))) => {
                    let node = requests
                        .waiting
                        .remove(&id)
                        .map_or_else(|| Node::from_id(id), |request| request.node);
                    return Event::Answer(node, raw);
                }
                // A request that panicked takes the lookup down, as when it
                // was polled from here.
                Some(Err(error)) if error.is_panic() => {
                    std::panic::resume_unwind(error.into_panic())
                }
                // Only `abort` cancels a request, and nothing aborts one
                // while the set is alive.
                Some(Err(_)) => continue,
            }
        }
    }

    /// A node's answer: it answered, and the nodes it reports join the
    /// lookup, or it brought a value; or its request failed, and it leaves
    /// the lookup.
    pub(super) async fn take_answer(&mut self, peer: &Node, raw: RawResponse) -> Answered {
        let response = RPCFindResponse::new(raw);
        if !response.happened() {
            self.remove_failed(vec![peer.id]);
            return Answered::Nothing;
        }
        self.answered.insert(peer.id);
        if let Some(value) = response.get_value() {
            self.unimproved += 1;
            return Answered::Value(value);
        }
        let closer = self.add_reported(response.get_node_list()).await;
        self.unimproved = if closer { 0 } else { self.unimproved + 1 };
        Answered::Nodes
    }

    /// Whether a lookup without rounds is over. Cut short, once no request
    /// is waiting, since any of them may still answer. Otherwise once it has
    /// asked, and heard from or dropped, each of the `ksize` closest nodes
    /// met (Kademlia §2.3): a node set aside among them may still answer, as
    /// a slow honest node does, so the lookup waits for it until its request
    /// times out. Requests to nodes no longer among them are aborted.
    pub(super) fn finished(&self, requests: &Requests) -> bool {
        if self.cut_short {
            return requests.waiting.is_empty();
        }
        self.nearest.iter().all(|node| {
            self.nearest.contacted.contains(&node.id) && !requests.waiting.contains_key(&node.id)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;
    use std::time::Duration;

    use crate::crawling::test_support::*;
    use crate::crawling::{
        FindPayload, NodeSpiderCrawl, RawResponse, SpiderProtocol, ValueSearch, ValueSpiderCrawl,
    };
    use crate::node::Node;
    use crate::utils::{digest, ID_LEN};

    /// A routing table behind Tokio's fair `RwLock`, as in `KademliaProtocol`.
    /// The request to `writer` takes it for writing, as when a node met in an
    /// answer enters the table; the others answer after a delay, reporting
    /// some nodes. The lookup reads it to leave out reported nodes known to
    /// fail, and writes it to mark the nodes silent at its deadline.
    struct TableProtocol {
        table: Arc<tokio::sync::RwLock<()>>,
        writer: [u8; ID_LEN],
        reports: HashMap<[u8; ID_LEN], (Duration, Vec<Node>)>,
    }

    impl TableProtocol {
        async fn answer(&self, peer: Node) -> RawResponse {
            if peer.id == self.writer {
                let _table = self.table.write().await;
                return RawResponse(true, FindPayload::Nodes(vec![]));
            }
            let (delay, reported) = self.reports.get(&peer.id).cloned().unwrap_or_default();
            tokio::time::sleep(delay).await;
            let tuples = reported
                .into_iter()
                .map(|node| (node.id.to_vec(), node.ip, node.port))
                .collect();
            RawResponse(true, FindPayload::Nodes(tuples))
        }
    }

    #[async_trait::async_trait]
    impl SpiderProtocol for TableProtocol {
        async fn call_find_node(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
            self.answer(peer).await
        }

        async fn call_find_value(self: Arc<Self>, peer: Node, _target: Node) -> RawResponse {
            self.answer(peer).await
        }

        async fn failing_among(&self, _nodes: &[Node]) -> HashSet<[u8; ID_LEN]> {
            let _table = self.table.read().await;
            HashSet::new()
        }

        async fn note_no_answer(&self, _nodes: &[Node]) {
            let _table = self.table.write().await;
        }
    }

    /// Someone else reads the table for `for_ms`, so a writer has to wait.
    async fn read_table_briefly(table: &Arc<tokio::sync::RwLock<()>>, for_ms: u64) {
        let held = Arc::clone(table).read_owned().await;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(for_ms)).await;
            drop(held);
        });
    }

    /// A request waiting to write the routing table must keep being polled
    /// while the lookup reads the table for another answer. Otherwise the
    /// fair lock is handed to a request nobody polls, and the node stops
    /// (futurelock, Oxide RFD 609).
    #[test]
    fn a_lookup_keeps_polling_a_request_that_waits_for_the_routing_table() {
        test_runtime().block_on(async {
            let table = Arc::new(tokio::sync::RwLock::new(()));
            let (writer, reporter, reported) = (contact(1), contact(2), contact(3));
            let protocol = Arc::new(TableProtocol {
                table: Arc::clone(&table),
                writer: writer.id,
                reports: HashMap::from([(
                    reporter.id,
                    (Duration::from_millis(10), vec![reported]),
                )]),
            });
            read_table_briefly(&table, 50).await;

            let mut crawl = ValueSpiderCrawl::new(
                protocol,
                Node::from_id([0; ID_LEN]),
                vec![writer, reporter],
                20,
                3,
            );
            let search = crawl.search(
                None,
                |protocol, peer, target| protocol.call_find_value(peer, target),
                |_, _| async { None },
            );
            let outcome = tokio::time::timeout(Duration::from_secs(2), search)
                .await
                .expect("the lookup is stuck on the routing table");
            assert_eq!(outcome, ValueSearch::NotFound);
        });
    }

    /// The same for a lookup of nodes, which reads the table between two
    /// answers too.
    #[test]
    fn a_node_lookup_keeps_polling_a_request_that_waits_for_the_routing_table() {
        test_runtime().block_on(async {
            let table = Arc::new(tokio::sync::RwLock::new(()));
            let (writer, reporter, reported) = (contact(1), contact(2), contact(3));
            let protocol = Arc::new(TableProtocol {
                table: Arc::clone(&table),
                writer: writer.id,
                reports: HashMap::from([(
                    reporter.id,
                    (Duration::from_millis(10), vec![reported]),
                )]),
            });
            read_table_briefly(&table, 50).await;

            let lookup = NodeSpiderCrawl::new(
                protocol,
                Node::from_id([0; ID_LEN]),
                vec![writer, reporter],
                20,
                3,
            )
            .find_lookup_nodes();
            let lookup = tokio::time::timeout(Duration::from_secs(2), lookup)
                .await
                .expect("the lookup is stuck on the routing table");
            assert_eq!(lookup.nodes.len(), 3);
        });
    }

    /// The same at the deadline of the STORE check: marking the silent peers
    /// writes the table while a request still waits for it.
    #[test]
    fn a_lookup_at_its_deadline_keeps_polling_a_request_that_waits_for_the_routing_table() {
        test_runtime().block_on(async {
            let table = Arc::new(tokio::sync::RwLock::new(()));
            let writer = contact(1);
            let protocol = Arc::new(TableProtocol {
                table: Arc::clone(&table),
                writer: writer.id,
                reports: HashMap::new(),
            });
            // Released after the deadline, which comes after SILENT_AFTER.
            read_table_briefly(&table, 1200).await;
            let deadline = tokio::time::Instant::now() + Duration::from_millis(1100);

            let mut crawl =
                ValueSpiderCrawl::new(protocol, Node::from_id([0; ID_LEN]), vec![writer], 20, 3);
            let search = crawl.search(
                Some(deadline),
                |protocol, peer, target| protocol.call_find_value(peer, target),
                |_, _| async { None },
            );
            let outcome = tokio::time::timeout(Duration::from_secs(3), search)
                .await
                .expect("the lookup is stuck on the routing table");
            assert_eq!(outcome, ValueSearch::Incomplete);
        });
    }

    /// No attacker: 25 nodes that all know each other, answering in 10 ms,
    /// except one of the 20 closest to the key, which answers in 1.5 s. A
    /// lookup of nodes goes on without it and still waits for it before it
    /// ends: it returns the 20 closest, the slow one among them.
    #[test]
    fn a_slow_node_among_the_closest_is_still_returned() {
        paused_runtime().block_on(async {
            let nodes: Vec<Node> = (1..=25).map(|first| at(first, 0)).collect();
            let slow = nodes[4].clone();
            let network = Network::new(
                20,
                nodes.iter().map(|node| {
                    let delay = if node.id == slow.id { 1500 } else { 10 };
                    (
                        node.clone(),
                        Peer {
                            delay: Duration::from_millis(delay),
                            knows: nodes.clone(),
                            ..Peer::default()
                        },
                    )
                }),
            );
            let started = tokio::time::Instant::now();
            let lookup = NodeSpiderCrawl::new(
                network,
                Node::from_id([0; ID_LEN]),
                nodes[22..].to_vec(),
                20,
                3,
            )
            .find_lookup_nodes()
            .await;
            let ids: Vec<_> = lookup.nodes.iter().map(|node| node.id).collect();
            let closest: Vec<_> = nodes[..20].iter().map(|node| node.id).collect();
            assert_eq!(ids, closest);
            assert!(!lookup.cut_short);
            assert!(started.elapsed() >= Duration::from_millis(1500));
        });
    }

    /// When `alpha` answers in a row bring no node closer than the closest
    /// seen, the lookup asks every one of the `k` closest it has not asked,
    /// all at once (Kademlia §2.3). alpha = 2, six peers that know nobody
    /// and answer in 100 ms: the first two, then the four left together.
    #[test]
    fn alpha_answers_without_a_closer_node_ask_every_closest_node_left() {
        paused_runtime().block_on(async {
            let nodes: Vec<Node> = (1..=6).map(|first| at(first, 0)).collect();
            let network = Network::new(
                20,
                nodes.iter().map(|node| {
                    (
                        node.clone(),
                        Peer {
                            delay: Duration::from_millis(100),
                            ..Peer::default()
                        },
                    )
                }),
            );
            let started = tokio::time::Instant::now();
            let lookup = NodeSpiderCrawl::new(
                Arc::clone(&network),
                Node::from_id([0; ID_LEN]),
                nodes.clone(),
                20,
                2,
            )
            .find_lookup_nodes()
            .await;
            assert_eq!(lookup.nodes.len(), 6);
            assert_eq!(network.asked.lock().unwrap().len(), 6);
            assert_eq!(started.elapsed(), Duration::from_millis(200));
        });
    }

    /// The routing table of `owner` among `nodes`, as Kademlia keeps it: at
    /// most `k` contacts per range of distance, the first ones met.
    fn table_of(owner: &Node, nodes: &[Node], ksize: usize) -> Vec<Node> {
        let mut buckets: HashMap<u32, Vec<Node>> = HashMap::new();
        for node in nodes.iter().filter(|node| node.id != owner.id) {
            let bucket = owner.distance_to(node).leading_zeros();
            let contacts = buckets.entry(bucket).or_default();
            if contacts.len() < ksize {
                contacts.push(node.clone());
            }
        }
        buckets.into_values().flatten().collect()
    }

    /// No attacker: 300 nodes with Kademlia's routing tables, answering in
    /// 10 to 190 ms. A newcomer's lookup of nodes, from the contacts of its
    /// own table closest to the key, returns the 20 nodes of the network
    /// closest to it.
    #[test]
    fn an_honest_lookup_finds_the_k_closest_nodes_of_the_network() {
        paused_runtime().block_on(async {
            let ksize = 20;
            let nodes: Vec<Node> = (0..300)
                .map(|i| {
                    let port = 10_000 + i as u16;
                    Node::new(
                        digest(&format!("node {i}")),
                        Some("127.0.0.1".into()),
                        Some(port),
                    )
                })
                .collect();
            let network = Network::new(
                ksize,
                nodes.iter().enumerate().map(|(i, node)| {
                    (
                        node.clone(),
                        Peer {
                            delay: Duration::from_millis(10 + 30 * (i as u64 % 7)),
                            knows: table_of(node, &nodes, ksize),
                            ..Peer::default()
                        },
                    )
                }),
            );
            for case in 0..5 {
                let newcomer = Node::from_id(digest(&format!("newcomer {case}")));
                let key = Node::from_id(digest(&format!("key {case}")));
                let mut known = table_of(&newcomer, &nodes, ksize);
                known.sort_by_key(|node| node.distance_to(&key));
                known.truncate(ksize);
                let lookup =
                    NodeSpiderCrawl::new(Arc::clone(&network), key.clone(), known, ksize, 3)
                        .find_lookup_nodes()
                        .await;
                let mut closest = nodes.clone();
                closest.sort_by_key(|node| node.distance_to(&key));
                closest.truncate(ksize);
                let ids: Vec<_> = lookup.nodes.iter().map(|node| node.id).collect();
                let expected: Vec<_> = closest.iter().map(|node| node.id).collect();
                assert_eq!(ids, expected, "case {case}");
                assert!(!lookup.cut_short, "case {case}");
            }
        });
    }
}
