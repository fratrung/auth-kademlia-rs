//! Iterative Kademlia lookup (spider crawl, Kademlia §2.3).
//!
//! `SpiderCrawl` holds the state every lookup shares; `ValueSpiderCrawl`
//! ends when a value is found, `NodeSpiderCrawl` returns the `k` closest
//! nodes. This file holds the types of a lookup, the requests it needs
//! (`SpiderProtocol`), its bounds and `SpiderCrawl` with its constructor;
//! the rest is split by what it does:
//! - `bounds.rs`: whether a lookup may still ask;
//! - `reported.rs`: the nodes answers report, the nodes that failed, and the
//!   result of a lookup of nodes;
//! - `without_rounds.rs`: asking without rounds, the requests waiting and
//!   set aside;
//! - `rounds.rs`: asking in rounds;
//! - `value.rs`: the lookup of a value, without rounds, or in rounds for
//!   the STORE check of an empty replica;
//! - `quorum.rs`: the quorum read of the Status List;
//! - `nodes.rs`: the lookup of nodes.

#[cfg(test)]
mod acceptance_tests;
mod bounds;
mod nodes;
mod quorum;
mod reported;
mod rounds;
#[cfg(test)]
mod test_support;
mod value;
mod without_rounds;

pub use nodes::NodeSpiderCrawl;
pub use value::ValueSpiderCrawl;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use log;
use tokio::time::Instant;

use primitive_types::U256;

use crate::counters::{Lookup, LookupEnd, LookupKind};
use crate::node::{Node, NodeHeap};
use crate::retransmit::INITIAL_RESEND_AFTER;
use crate::utils::ID_LEN;

/// How long a lookup may go on asking: no round starts after it, and
/// `ValueSpiderCrawl::search` stops waiting for answers at it. The slowest
/// publication measured on the testbed, its lookup and its STOREs together,
/// took about 5 s; a round that asks a peer that is gone waits for the
/// request's timeout, 2.5 s.
pub const LOOKUP_DEADLINE: Duration = Duration::from_secs(10);

/// The most requests one lookup sends: 8 × (`ksize` + `alpha`). In a
/// simulation of honest networks of 100 to 10 000 nodes, each node knowing
/// all the others or a sample of them, a lookup sent at most 17 requests with
/// k = 3, 21 with k = 5 and 63 with k = 20, less than 3 × (k + alpha) with
/// alpha = 3. A peer that answers every request with closer nodes made up on
/// the spot kept a lookup sending requests without end.
fn max_requests(ksize: usize, alpha: usize) -> usize {
    ksize.saturating_add(alpha).saturating_mul(8)
}

/// Raw tuple returned by a protocol `call_find_*` method:
/// `(response_received, payload)`.
#[derive(Debug, Clone)]
pub struct RawResponse(pub bool, pub FindPayload);

/// The payload half of a `RawResponse`.
#[derive(Debug, Clone)]
pub enum FindPayload {
    /// A list of `(id_bytes, ip, port)` triples (find_node result or value miss).
    Nodes(Vec<(Vec<u8>, Option<String>, Option<u16>)>),
    /// A found value (find_value hit).
    Value(Vec<u8>),
    /// No response or a timeout.
    Empty,
}

pub struct RPCFindResponse {
    response: RawResponse,
}

impl RPCFindResponse {
    pub fn new(response: RawResponse) -> Self {
        Self { response }
    }

    pub fn happened(&self) -> bool {
        self.response.0
    }

    /// Did the response contain a value?
    pub fn has_value(&self) -> bool {
        matches!(self.response.1, FindPayload::Value(_))
    }

    /// Return the value, or `None` if the response did not contain one.
    pub fn get_value(&self) -> Option<Vec<u8>> {
        match &self.response.1 {
            FindPayload::Value(v) => Some(v.clone()),
            _ => None,
        }
    }

    /// Decode the node list from the payload.
    pub fn get_node_list(&self) -> Vec<Node> {
        match &self.response.1 {
            FindPayload::Nodes(tuples) => tuples
                .iter()
                .filter_map(|(id_bytes, ip, port)| {
                    if id_bytes.len() != ID_LEN {
                        return None;
                    }
                    let mut id = [0u8; ID_LEN];
                    id.copy_from_slice(id_bytes);
                    Some(Node::new(id, ip.clone(), *port))
                })
                .collect(),
            _ => vec![],
        }
    }
}

/// The subset of the Kademlia protocol needed by the spider crawl.
///
/// This trait is implemented by `AuthKademliaProtocol` and can be mocked in tests.
#[async_trait::async_trait]
pub trait SpiderProtocol: Send + Sync {
    /// `Arc<Self>` receiver so implementations can start tasks
    /// (`schedule_welcome_if_new`).
    async fn call_find_node(self: Arc<Self>, peer: Node, target: Node) -> RawResponse;
    async fn call_find_value(self: Arc<Self>, peer: Node, target: Node) -> RawResponse;
    /// The triples of `nodes` that this node's routing table holds for their
    /// ids, each `Live`, or `Failing` if it knows the contact is not
    /// responding. Any other triple is not the table's, even one of an id
    /// it holds at another IP address or port.
    async fn held_among(&self, nodes: &[Node]) -> HashMap<Node, Held>;
    /// `nodes` did not answer before a lookup gave up on them, so their
    /// requests never reached a timeout: count them as if they had.
    async fn note_no_answer(&self, _nodes: &[Node]) {}
    /// How long a lookup waits for `peer` before it sets its request aside
    /// and asks another node in its place: the wait before the first resend
    /// of a request to it. The request goes on until it is answered or
    /// times out.
    fn set_aside_after(&self, _peer: &Node) -> Duration {
        INITIAL_RESEND_AFTER
    }
    /// A lookup ended: for measurements (`src/counters.rs`).
    fn lookup_ended(&self, _lookup: Lookup) {}
}

/// What the routing table knows of a triple it holds for an id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// Responding, as far as it knows: a lookup asks it before the other
    /// triples of its id, and returns it if it answers.
    Live,
    /// Not responding: a lookup that meets it in an answer does not ask it.
    Failing,
}

/// Outcome of a value lookup that must hear from every peer it asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueSearch {
    /// A value the caller approved.
    Found(Vec<u8>),
    /// Every peer asked answered, none with an approved value.
    NotFound,
    /// A peer asked did not answer, by the deadline or at all, or the lookup
    /// reached its bounds with peers left to ask.
    Incomplete,
}

/// The nodes a lookup found, the `k` closest of those that responded, how
/// many others it knows did not respond, and whether it reached its bounds
/// with peers left to ask, so that nodes closer to the target may exist.
#[derive(Debug, Clone, Default)]
pub struct LookupNodes {
    pub nodes: Vec<Node>,
    pub unresponsive: usize,
    pub cut_short: bool,
}

/// Shared state for iterative Kademlia lookups.
pub struct SpiderCrawl<P: SpiderProtocol> {
    pub protocol: Arc<P>,
    pub ksize: usize,
    pub alpha: usize,
    /// The target key we are searching for.
    pub node: Node,
    /// The triples met, closest to `node` first, with contact tracking; the
    /// lookup works on those of the closest `ksize` ids.
    pub nearest: NodeHeap,
    /// IDs seen in the previous round, used to detect convergence.
    pub last_ids_crawled: Vec<[u8; ID_LEN]>,
    /// Triples that failed to respond during this lookup.
    failed: HashSet<Node>,
    /// Reported triples left out because this node knows they are not
    /// responding.
    skipped: HashSet<Node>,
    /// Triples that answered during this lookup, each with the order of its
    /// answer: the result is the `ksize` closest ids among them.
    answered: HashMap<Node, usize>,
    /// How many reported triples of each id the routing table does not hold
    /// joined the lookup: at most `alpha`. The triple the table holds, and
    /// the peers the lookup starts from, are not counted.
    triples: HashMap<[u8; ID_LEN], usize>,
    /// The distance to the target of the closest node met so far.
    closest_seen: Option<U256>,
    /// Answers in a row that brought no node closer than `closest_seen`.
    unimproved: usize,
    /// Ask in rounds, each waiting for every request it sent
    /// (`ValueSpiderCrawl::in_rounds`).
    in_rounds: bool,
    /// Ask every uncontacted peer in each round, not `alpha`
    /// (`ValueSpiderCrawl::asking_everyone`).
    ask_everyone: bool,
    /// Rounds that asked at least one peer.
    rounds: usize,
    /// Peers asked so far.
    asked: usize,
    /// When the lookup started: no request starts `LOOKUP_DEADLINE` later.
    started: Instant,
    /// The most peers the lookup asks (`max_requests`).
    max_asked: usize,
    /// It reached `LOOKUP_DEADLINE` or `max_asked` with peers left to ask.
    cut_short: bool,
}

impl<P: SpiderProtocol> SpiderCrawl<P> {
    /// A lookup of `node` that starts from `peers`: the contacts of the
    /// routing table closest to it, or the seeds of a bootstrap that
    /// answered, so it takes them as the table's triples of their ids.
    pub fn new(protocol: Arc<P>, node: Node, peers: Vec<Node>, ksize: usize, alpha: usize) -> Self {
        let mut nearest = NodeHeap::new(node.clone(), ksize);
        log::info!(
            "Starting lookup for key {} with {} initial peers",
            node,
            peers.len()
        );
        let closest_seen = peers.iter().map(|peer| peer.distance_to(&node)).min();
        nearest.push_preferred(peers);
        Self {
            protocol,
            ksize,
            alpha,
            node,
            nearest,
            last_ids_crawled: vec![],
            failed: HashSet::new(),
            skipped: HashSet::new(),
            answered: HashMap::new(),
            triples: HashMap::new(),
            closest_seen,
            unimproved: 0,
            in_rounds: false,
            ask_everyone: false,
            rounds: 0,
            asked: 0,
            started: Instant::now(),
            max_asked: max_requests(ksize, alpha),
            cut_short: false,
        }
    }

    /// Tell the protocol that this lookup ended, and how
    /// (`SpiderProtocol::lookup_ended`).
    fn report(&self, kind: LookupKind, end: LookupEnd) {
        self.protocol.lookup_ended(Lookup {
            kind,
            end,
            cut_short: self.cut_short,
            asked: self.asked,
            us: u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX),
        });
    }
}
