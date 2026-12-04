//! Helpers shared by the tests of the lookup modules: contacts, runtimes,
//! one whose clock moves only when every task waits, and a made-up network
//! whose nodes answer after a delay, or never.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::crawling::{FindPayload, RawResponse, SpiderProtocol};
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
const REQUEST_TIMEOUT: Duration = Duration::from_millis(2500);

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

/// A made-up network for lookups in virtual time. A node in `peers`
/// answers as its `Peer` says; any other never answers, and its request
/// fails at `REQUEST_TIMEOUT`, as a node made up at an address where
/// nobody listens.
#[derive(Default)]
pub(super) struct Network {
    pub(super) peers: HashMap<[u8; ID_LEN], Peer>,
    ksize: usize,
    pub(super) asked: Mutex<Vec<[u8; ID_LEN]>>,
}

impl Network {
    pub(super) fn new(ksize: usize, peers: impl IntoIterator<Item = (Node, Peer)>) -> Arc<Self> {
        Arc::new(Self {
            peers: peers
                .into_iter()
                .map(|(node, peer)| (node.id, peer))
                .collect(),
            ksize,
            asked: Mutex::new(vec![]),
        })
    }

    pub(super) fn was_asked(&self, node: &Node) -> bool {
        self.asked.lock().unwrap().contains(&node.id)
    }

    async fn answer(&self, peer: Node, target: Node, find_value: bool) -> RawResponse {
        self.asked.lock().unwrap().push(peer.id);
        let Some(answer) = self.peers.get(&peer.id) else {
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

    async fn failing_among(&self, _nodes: &[Node]) -> HashSet<[u8; ID_LEN]> {
        HashSet::new()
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
