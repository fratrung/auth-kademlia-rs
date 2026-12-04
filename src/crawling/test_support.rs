//! Helpers shared by the tests of the lookup modules: contacts, runtimes,
//! one whose clock moves only when every task waits, and a made-up network
//! of triples that answer after a delay, or never.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use crate::counters::Lookup;
use crate::crawling::{FindPayload, Held, RawResponse, SpiderProtocol};
use crate::node::Node;
use crate::utils::ID_LEN;

pub(super) fn contact(marker: u8) -> Node {
    Node::new([marker; ID_LEN], Some("127.0.0.1".to_string()), Some(7000))
}

/// A runtime whose clock moves only when every task waits, straight to
/// the next timer: seconds of lookups take milliseconds.
pub(super) fn paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
}

pub(super) fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// When a request to a node that never answers fails, as the protocol's
/// request timeout.
pub(super) const REQUEST_TIMEOUT: Duration = Duration::from_millis(2500);

/// A node of a `Network`.
#[derive(Clone, Default)]
pub(super) struct Peer {
    /// How long it takes to answer.
    pub(super) delay: Duration,
    /// The nodes it knows: it answers with the `k` closest to the target.
    pub(super) knows: Vec<Node>,
    /// What it answers to a FIND_VALUE instead, if it holds a value.
    pub(super) value: Option<Vec<u8>>,
}

/// A made-up network for lookups in virtual time, whose nodes are triples:
/// an id, an IP address and a port. A triple in `peers` answers as its
/// `Peer` says, whatever other triples share its id. A request to a triple
/// without an address that parses fails at once, as the protocol's does;
/// to any other triple it never answers, and fails at `REQUEST_TIMEOUT`, as
/// a node made up at an address where nobody listens. The reader's routing
/// table holds the triples in `table`. It notes each triple asked, with
/// the time of the request, and each lookup that ended.
#[derive(Default)]
pub(super) struct Network {
    pub(super) peers: HashMap<Node, Peer>,
    table: HashMap<Node, Held>,
    ksize: usize,
    pub(super) asked: Mutex<Vec<(Node, Instant)>>,
    pub(super) ended: Mutex<Vec<Lookup>>,
}

impl Network {
    pub(super) fn new(ksize: usize, peers: impl IntoIterator<Item = (Node, Peer)>) -> Arc<Self> {
        Self::with_table(ksize, peers, [])
    }

    /// A network whose reader's routing table holds `table`.
    pub(super) fn with_table(
        ksize: usize,
        peers: impl IntoIterator<Item = (Node, Peer)>,
        table: impl IntoIterator<Item = (Node, Held)>,
    ) -> Arc<Self> {
        Arc::new(Self {
            peers: peers.into_iter().collect(),
            table: table.into_iter().collect(),
            ksize,
            asked: Mutex::new(vec![]),
            ended: Mutex::new(vec![]),
        })
    }

    pub(super) fn was_asked(&self, node: &Node) -> bool {
        self.asked_when(node).is_some()
    }

    /// When `node` was first asked, if it was.
    pub(super) fn asked_when(&self, node: &Node) -> Option<Instant> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .find(|(asked, _)| asked == node)
            .map(|(_, when)| *when)
    }

    /// The triples asked under the id of `node`, in the order asked.
    pub(super) fn asked_under(&self, node: &Node) -> Vec<Node> {
        self.asked
            .lock()
            .unwrap()
            .iter()
            .filter(|(asked, _)| asked.id == node.id)
            .map(|(asked, _)| asked.clone())
            .collect()
    }

    async fn answer(&self, peer: Node, target: Node, find_value: bool) -> RawResponse {
        self.asked
            .lock()
            .unwrap()
            .push((peer.clone(), Instant::now()));
        if peer.socket_addr().is_none() {
            return RawResponse(false, FindPayload::Empty);
        }
        let Some(answer) = self.peers.get(&peer) else {
            tokio::time::sleep(REQUEST_TIMEOUT).await;
            return RawResponse(false, FindPayload::Empty);
        };
        tokio::time::sleep(answer.delay).await;
        if let (Some(value), true) = (&answer.value, find_value) {
            return RawResponse(true, FindPayload::Value(value.clone()));
        }
        let mut known = answer.knows.clone();
        known.sort_by_key(|node| node.distance_to(&target));
        known.truncate(self.ksize);
        let tuples = known
            .into_iter()
            .map(|node| (node.id.to_vec(), node.ip, node.port))
            .collect();
        RawResponse(true, FindPayload::Nodes(tuples))
    }
}

#[async_trait::async_trait]
impl SpiderProtocol for Network {
    async fn call_find_node(self: Arc<Self>, peer: Node, target: Node) -> RawResponse {
        self.answer(peer, target, false).await
    }

    async fn call_find_value(self: Arc<Self>, peer: Node, target: Node) -> RawResponse {
        self.answer(peer, target, true).await
    }

    async fn held_among(&self, nodes: &[Node]) -> HashMap<Node, Held> {
        nodes
            .iter()
            .filter_map(|node| Some((node.clone(), *self.table.get(node)?)))
            .collect()
    }

    fn lookup_ended(&self, lookup: Lookup) {
        self.ended.lock().unwrap().push(lookup);
    }
}

/// A node whose id starts with `first` and ends with `last`, zeros
/// between: the key of the lookups below is all zeros, so `first` sets
/// how close it is.
pub(super) fn at(first: u8, last: u8) -> Node {
    let mut id = [0u8; ID_LEN];
    id[0] = first;
    id[ID_LEN - 1] = last;
    let port = 9000 + 256 * u16::from(first % 64) + u16::from(last);
    Node::new(id, Some("127.0.0.1".into()), Some(port))
}
