/// Iterative Kademlia lookup (spider crawl).
///
/// Implements the three-class crawl hierarchy from the original Python:
///
/// - `SpiderCrawl`       — shared crawl state; asks without rounds
///   (`ask_more`), or in rounds (`find_round`)
/// - `ValueSpiderCrawl`  — lookup terminating when a value is found
/// - `NodeSpiderCrawl`   — lookup terminating when the k-closest nodes are found
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use log;
use tokio::task::JoinSet;
use tokio::time::Instant;

use primitive_types::U256;

use crate::node::{Node, NodeHeap};
use crate::retransmit::INITIAL_RESEND_AFTER;
use crate::utils::ID_LEN;

/// When a lookup gives up at its deadline, a peer silent for at least this
/// long counts as not responding. One asked just before the deadline does not.
const SILENT_AFTER: Duration = Duration::from_secs(1);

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
/// This trait is implemented by `KademliaProtocol` and can be mocked in tests.
#[async_trait::async_trait]
pub trait SpiderProtocol: Send + Sync {
    /// `Arc<Self>` receiver so implementations can start tasks
    /// (`schedule_welcome_if_new`).
    async fn call_find_node(self: Arc<Self>, peer: Node, target: Node) -> RawResponse;
    async fn call_find_value(self: Arc<Self>, peer: Node, target: Node) -> RawResponse;
    /// Those of `nodes` that this node already knows are not responding.
    async fn failing_among(&self, nodes: &[Node]) -> HashSet<[u8; ID_LEN]>;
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
    /// The nodes met, closest to `node` first, with contact tracking; the
    /// lookup works on the closest `ksize`.
    pub nearest: NodeHeap,
    /// IDs seen in the previous round, used to detect convergence.
    pub last_ids_crawled: Vec<[u8; ID_LEN]>,
    /// Peers that failed to respond during this lookup.
    failed: HashSet<[u8; ID_LEN]>,
    /// Reported peers left out because this node knows they are not responding.
    skipped: HashSet<[u8; ID_LEN]>,
    /// Peers that answered during this lookup: its result is the `ksize`
    /// closest of them.
    answered: HashSet<[u8; ID_LEN]>,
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

/// A request of a lookup without rounds, running in its own task.
struct Waiting {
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
struct Requests {
    tasks: JoinSet<([u8; ID_LEN], RawResponse)>,
    waiting: HashMap<[u8; ID_LEN], Waiting>,
}

impl Requests {
    fn new() -> Self {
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
    fn silent_for(&self, silent_for: Duration) -> Vec<Node> {
        self.waiting
            .values()
            .filter(|request| request.asked_at.elapsed() >= silent_for)
            .map(|request| request.node.clone())
            .collect()
    }
}

/// What a lookup without rounds met while it waited.
enum Event {
    /// A node answered, or its request failed.
    Answer(Node, RawResponse),
    /// Requests reached the time to be set aside, or the deadline came.
    Timer,
    /// No request is waiting.
    Idle,
}

/// What an answer brought to a lookup.
enum Answered {
    /// Nothing: the request failed, and the node left the lookup.
    Nothing,
    /// Nodes, which joined the lookup.
    Nodes,
    /// A value, for the caller to check.
    Value(Vec<u8>),
}

impl<P: SpiderProtocol> SpiderCrawl<P> {
    pub fn new(protocol: Arc<P>, node: Node, peers: Vec<Node>, ksize: usize, alpha: usize) -> Self {
        let mut nearest = NodeHeap::new(node.clone(), ksize);
        log::info!(
            "Starting lookup for key {} with {} initial peers",
            node,
            peers.len()
        );
        let closest_seen = peers.iter().map(|peer| peer.distance_to(&node)).min();
        nearest.push(peers);
        Self {
            protocol,
            ksize,
            alpha,
            node,
            nearest,
            last_ids_crawled: vec![],
            failed: HashSet::new(),
            skipped: HashSet::new(),
            answered: HashSet::new(),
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

    fn deadline(&self) -> Instant {
        self.started + LOOKUP_DEADLINE
    }

    /// Whether to start another round: some of the closest nodes met are
    /// still to ask, and the lookup is within its time and its requests.
    fn more_to_ask(&mut self) -> bool {
        !self.nearest.have_contacted_all() && self.may_ask()
    }

    /// Whether the lookup may send one more request, asked when some of the
    /// closest nodes met are still to ask: within `LOOKUP_DEADLINE` and
    /// `max_asked`. A peer can keep a lookup going without end by reporting,
    /// in each answer, closer nodes made up on the spot; past its bounds the
    /// lookup is cut short and ends with the closest nodes that answered.
    fn may_ask(&mut self) -> bool {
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

    /// Add contacts reported by a peer, leaving out those that failed in this
    /// lookup or that this node knows are not responding (Kademlia §4.1). Other
    /// nodes may not have tried them yet, so they can keep reporting them.
    /// An answer counts for at most `ksize` nodes, those closest to the target,
    /// as FIND_NODE returns: a longer list would only grow the lookup.
    /// Whether one of them is closer to the target than every node met
    /// before.
    async fn add_reported(&mut self, mut nodes: Vec<Node>) -> bool {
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
    fn remove_failed(&mut self, peers: Vec<[u8; ID_LEN]>) {
        self.nearest.remove(&peers);
        self.failed.extend(peers);
    }

    /// The `ksize` closest nodes that answered, however the lookup ended. One
    /// that ends by the rule of Kademlia (§2.3) has heard from the `ksize`
    /// closest nodes it met, so these are they; one cut short may have met
    /// closer nodes that it never asked, or that never answered, and a
    /// publication would send them its STOREs.
    fn lookup_nodes(&self) -> LookupNodes {
        LookupNodes {
            nodes: self
                .nearest
                .closest_matching(self.ksize, |node| self.answered.contains(&node.id)),
            unresponsive: self.failed.union(&self.skipped).count(),
            cut_short: self.cut_short,
        }
    }

    /// Ask, without rounds, the closest nodes met and not yet asked, while
    /// fewer than `alpha` requests hold a place and the lookup is within its
    /// bounds: "this recursion can begin before all α of the previous RPCs
    /// have returned" (Kademlia §2.3). Once `alpha` answers in a row brought
    /// no node closer than the closest met, up to `ksize` hold a place, so
    /// that every one of the `ksize` closest not yet asked is asked, the
    /// paper's rule for "a round of FIND_NODEs" that "fails to return a node
    /// any closer". A request is set aside, and gives up its place, after
    /// the wait before its first resend (`SpiderProtocol::set_aside_after`).
    fn ask_more<R, RFut>(&mut self, requests: &mut Requests, rpc: &R)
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
    async fn next_event(&self, requests: &mut Requests, deadline: Instant) -> Event {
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
    async fn take_answer(&mut self, peer: &Node, raw: RawResponse) -> Answered {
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
    fn finished(&self, requests: &Requests) -> bool {
        if self.cut_short {
            return requests.waiting.is_empty();
        }
        self.nearest.iter().all(|node| {
            self.nearest.contacted.contains(&node.id) && !requests.waiting.contains_key(&node.id)
        })
    }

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
    fn next_peers(&mut self, limit: usize) -> Vec<Node> {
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

/// Iterative lookup that terminates when a value is found or the network is
/// exhausted. It only reads: unlike Kademlia §2.3, it stores no copy of the
/// value it found at the nearest node that lacked it, since that copy would
/// be one the reader neither chose nor verified.
pub struct ValueSpiderCrawl<P: SpiderProtocol> {
    pub base: SpiderCrawl<P>,
}

/// Return the unique value that has a strict majority, provided it also meets
/// `minimum_votes`. Values are compared byte-for-byte, so no signature work is
/// performed until the caller verifies the selected winner.
fn strict_quorum_value(values: &[Vec<u8>], minimum_votes: usize) -> Option<Vec<u8>> {
    let mut counts: HashMap<&[u8], usize> = HashMap::new();
    for value in values {
        *counts.entry(value.as_slice()).or_insert(0) += 1;
    }

    let required = minimum_votes.max(values.len() / 2 + 1);
    let highest = counts.values().copied().max()?;
    if highest < required {
        return None;
    }

    let mut winners = counts
        .into_iter()
        .filter(|(_, count)| *count == highest)
        .map(|(value, _)| value.to_vec());
    let winner = winners.next()?;
    if winners.next().is_some() {
        return None;
    }
    Some(winner)
}

impl<P: SpiderProtocol + 'static> ValueSpiderCrawl<P> {
    pub fn new(protocol: Arc<P>, node: Node, peers: Vec<Node>, ksize: usize, alpha: usize) -> Self {
        Self {
            base: SpiderCrawl::new(protocol, node, peers, ksize, alpha),
        }
    }

    /// Ask in rounds, each waiting for every request it sent, instead of
    /// asking the next node as soon as a request answers or is set aside:
    /// for the STORE check of an empty replica. Its rounds keep the claims
    /// of made-up nodes, asked only after the round whose answers name them,
    /// from arriving before the answers of the nodes it knew
    /// (`made_up_claims_cannot_use_up_the_fetches_before_a_known_holder`).
    pub fn in_rounds(mut self) -> Self {
        self.base.in_rounds = true;
        self
    }

    /// Ask in rounds (`in_rounds`), every peer in the shortlist at once, and
    /// in each later round every peer that entered it, rather than `alpha`
    /// per round until the shortlist stops changing. For a lookup that has
    /// to hear all of them anyway and starts among the nodes closest to the
    /// key: the STORE check of an empty replica. A peer asked late can be
    /// pushed out of the shortlist before it is asked, by made-up nodes in
    /// an earlier answer. `search` still waits for every peer it asked,
    /// including one pushed out since.
    pub fn asking_everyone(mut self) -> Self {
        self.base.in_rounds = true;
        self.base.ask_everyone = true;
        self
    }

    /// Rounds of this lookup so far that asked at least one peer, when it
    /// asks in rounds.
    pub fn rounds(&self) -> usize {
        self.base.rounds
    }

    /// Peers this lookup asked so far.
    pub fn asked(&self) -> usize {
        self.base.asked
    }

    /// Run the lookup. Returns the first value a peer answered with, unchecked,
    /// or the k closest nodes that answered.
    ///
    /// On a value hit: `(Some(value), empty)`.
    /// On a miss: `(None, k_closest)` — the caller can use the nodes directly
    /// for a subsequent STORE without a second traversal (Kademlia §2.3).
    pub async fn find(mut self) -> (Option<Vec<u8>>, LookupNodes) {
        let find_value = |protocol: Arc<P>, peer, target| protocol.call_find_value(peer, target);
        match self
            .search(None, find_value, |_, value| async move { Some(value) })
            .await
        {
            ValueSearch::Found(value) => (Some(value), LookupNodes::default()),
            ValueSearch::NotFound | ValueSearch::Incomplete => (None, self.base.lookup_nodes()),
        }
    }

    /// Return the first value that `accept` approves, as soon as it arrives:
    /// Kademlia §2.3 halts a value lookup when a node returns the value. A
    /// rejected value is discarded and the lookup continues, so one bad replica
    /// cannot end a read. Requests still in flight are cancelled.
    pub async fn find_first_valid<A, Fut>(mut self, accept: A) -> Option<Vec<u8>>
    where
        A: Fn(Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Option<Vec<u8>>>,
    {
        let find_value = |protocol: Arc<P>, peer, target| protocol.call_find_value(peer, target);
        match self
            .search(None, find_value, |_, value| accept(value))
            .await
        {
            ValueSearch::Found(value) => Some(value),
            ValueSearch::NotFound | ValueSearch::Incomplete => None,
        }
    }

    /// Like `find_first_valid`, but asks each peer through `rpc` (a
    /// `FindValue` or a `FindHash` call), gives `accept` the peer that
    /// answered with each value, tells a lookup in which every peer asked
    /// answered from one in which some did not, and stops waiting for
    /// answers at `deadline`, or at `LOOKUP_DEADLINE` from the start of the
    /// lookup if that comes first. Peers known not to respond are not asked,
    /// so they do not count. The peers silent for `SILENT_AFTER` at the
    /// deadline count as not responding, as after a timeout, so the next
    /// lookup does not wait for them again.
    ///
    /// It asks without rounds (`SpiderCrawl::ask_more`), unless `in_rounds`.
    ///
    /// Each request runs as its own task. Between two answers the lookup
    /// awaits other work that reads or writes the routing table, and a request
    /// can be waiting for that table too (a node met in an answer enters it).
    /// Polled from this future, such a request would stop being polled while
    /// the lookup waits; Tokio's fair lock would then be handed to it and never
    /// released, and the node would stop (futurelock, Oxide RFD 609). The
    /// requests still running when the lookup returns are aborted.
    pub async fn search<R, RFut, A, Fut>(
        &mut self,
        deadline: Option<Instant>,
        rpc: R,
        accept: A,
    ) -> ValueSearch
    where
        R: Fn(Arc<P>, Node, Node) -> RFut,
        RFut: std::future::Future<Output = RawResponse> + Send + 'static,
        A: Fn(Node, Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Option<Vec<u8>>>,
    {
        let own = self.base.deadline();
        let deadline = deadline.map_or(own, |deadline| deadline.min(own));
        if self.base.in_rounds {
            self.search_in_rounds(deadline, rpc, accept).await
        } else {
            self.search_without_rounds(deadline, rpc, accept).await
        }
    }

    async fn search_without_rounds<R, RFut, A, Fut>(
        &mut self,
        deadline: Instant,
        rpc: R,
        accept: A,
    ) -> ValueSearch
    where
        R: Fn(Arc<P>, Node, Node) -> RFut,
        RFut: std::future::Future<Output = RawResponse> + Send + 'static,
        A: Fn(Node, Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Option<Vec<u8>>>,
    {
        let mut requests = Requests::new();
        let mut incomplete = false;
        loop {
            if Instant::now() >= deadline {
                let silent = requests.silent_for(SILENT_AFTER);
                if !silent.is_empty() {
                    self.base.protocol.note_no_answer(&silent).await;
                }
                return ValueSearch::Incomplete;
            }
            self.base.ask_more(&mut requests, &rpc);
            if self.base.finished(&requests) {
                break;
            }
            match self.base.next_event(&mut requests, deadline).await {
                Event::Answer(peer, raw) => match self.base.take_answer(&peer, raw).await {
                    Answered::Nothing => incomplete = true,
                    Answered::Nodes => {}
                    Answered::Value(value) => {
                        if let Some(accepted) = accept(peer, value).await {
                            return ValueSearch::Found(accepted);
                        }
                    }
                },
                Event::Timer => {}
                Event::Idle => break,
            }
        }
        // Requests left to nodes no longer among the closest are aborted:
        // those nodes did not answer.
        if incomplete || self.base.cut_short || !requests.waiting.is_empty() {
            ValueSearch::Incomplete
        } else {
            ValueSearch::NotFound
        }
    }

    async fn search_in_rounds<R, RFut, A, Fut>(
        &mut self,
        deadline: Instant,
        rpc: R,
        accept: A,
    ) -> ValueSearch
    where
        R: Fn(Arc<P>, Node, Node) -> RFut,
        RFut: std::future::Future<Output = RawResponse> + Send + 'static,
        A: Fn(Node, Vec<u8>) -> Fut,
        Fut: std::future::Future<Output = Option<Vec<u8>>>,
    {
        let mut incomplete = false;
        while self.base.more_to_ask() {
            if Instant::now() >= deadline {
                return ValueSearch::Incomplete;
            }
            let mut in_flight = JoinSet::new();
            let mut waiting: HashMap<[u8; ID_LEN], Node> = HashMap::new();
            let asked_at = Instant::now();
            for peer in self.base.next_peers(usize::MAX) {
                let protocol = Arc::clone(&self.base.protocol);
                let target = self.base.node.clone();
                let id = peer.id;
                waiting.insert(id, peer.clone());
                let request = rpc(protocol, peer, target);
                in_flight.spawn(async move { (id, request.await) });
            }

            let mut to_remove: Vec<[u8; ID_LEN]> = vec![];
            loop {
                let next = match tokio::time::timeout_at(deadline, in_flight.join_next()).await {
                    Ok(next) => next,
                    Err(_) => {
                        if asked_at.elapsed() >= SILENT_AFTER {
                            let silent: Vec<Node> = waiting.into_values().collect();
                            self.base.protocol.note_no_answer(&silent).await;
                        }
                        return ValueSearch::Incomplete;
                    }
                };
                let (peer_id, raw) = match next {
                    None => break,
                    Some(Ok(answer)) => answer,
                    // A request that panicked takes the lookup down, as when
                    // it was polled from here.
                    Some(Err(error)) if error.is_panic() => {
                        std::panic::resume_unwind(error.into_panic())
                    }
                    // Only `abort` cancels a request, and nothing aborts one
                    // while the set is alive.
                    Some(Err(_)) => continue,
                };
                let peer = waiting
                    .remove(&peer_id)
                    .unwrap_or_else(|| Node::from_id(peer_id));
                let response = RPCFindResponse::new(raw);
                if !response.happened() {
                    to_remove.push(peer_id);
                    incomplete = true;
                    continue;
                }
                self.base.answered.insert(peer_id);
                if let Some(value) = response.get_value() {
                    if let Some(accepted) = accept(peer, value).await {
                        return ValueSearch::Found(accepted);
                    }
                } else {
                    self.base.add_reported(response.get_node_list()).await;
                }
            }
            self.base.remove_failed(to_remove);
        }
        if incomplete || self.base.cut_short {
            ValueSearch::Incomplete
        } else {
            ValueSearch::NotFound
        }
    }

    /// Iteratively discover closer peers and return a byte-identical value only
    /// when it has a strict quorum. At most `maximum_votes` record responses are
    /// collected; peers returning only closer-node lists do not consume a vote.
    /// `initial_values` lets the caller include a local status-list copy. Only
    /// the selected winner is returned for signature checking.
    ///
    /// It asks in rounds, each of at most the votes still missing: without
    /// rounds the answers that come first would be the votes, which is to be
    /// decided with the version of the Status List.
    pub async fn find_quorum(
        mut self,
        initial_values: Vec<Vec<u8>>,
        minimum_votes: usize,
        maximum_votes: usize,
    ) -> Option<Vec<u8>> {
        let mut found_values = initial_values;

        loop {
            if let Some(value) = strict_quorum_value(&found_values, minimum_votes) {
                return Some(value);
            }

            let remaining_votes = maximum_votes.saturating_sub(found_values.len());
            if remaining_votes == 0 || !self.base.more_to_ask() {
                break;
            }

            let responses = self
                .base
                .find_round_limited(remaining_votes, |proto, peer, node| async move {
                    proto.call_find_value(peer, node).await
                })
                .await;

            let mut to_remove: Vec<[u8; ID_LEN]> = vec![];
            for (peer_id, raw) in &responses {
                let response = RPCFindResponse::new(raw.clone());
                if !response.happened() {
                    to_remove.push(*peer_id);
                    continue;
                }
                self.base.answered.insert(*peer_id);
                if let Some(value) = response.get_value() {
                    found_values.push(value);
                } else {
                    self.base.add_reported(response.get_node_list()).await;
                }
            }
            self.base.remove_failed(to_remove);
        }

        if !found_values.is_empty() {
            log::warn!(
                "No strict value quorum for key {:?} after {} record responses",
                self.base.node.long_id,
                found_values.len()
            );
        }
        None
    }
}

/// Iterative lookup that returns the k closest nodes to a target.
pub struct NodeSpiderCrawl<P: SpiderProtocol> {
    pub base: SpiderCrawl<P>,
}

impl<P: SpiderProtocol + 'static> NodeSpiderCrawl<P> {
    pub fn new(protocol: Arc<P>, node: Node, peers: Vec<Node>, ksize: usize, alpha: usize) -> Self {
        Self {
            base: SpiderCrawl::new(protocol, node, peers, ksize, alpha),
        }
    }

    /// Run the lookup and return the k closest nodes found.
    pub async fn find(self) -> Vec<Node> {
        self.find_lookup_nodes().await.nodes
    }

    /// Run the lookup, without rounds (`SpiderCrawl::ask_more`), and also
    /// report how many nodes did not respond. Its requests run in their own
    /// tasks, as those of `ValueSpiderCrawl::search`, for the same reason:
    /// between two answers it reads the routing table.
    pub async fn find_lookup_nodes(mut self) -> LookupNodes {
        let find_node = |protocol: Arc<P>, peer, target| protocol.call_find_node(peer, target);
        let deadline = self.base.deadline();
        let mut requests = Requests::new();
        loop {
            self.base.ask_more(&mut requests, &find_node);
            if self.base.finished(&requests) {
                break;
            }
            match self.base.next_event(&mut requests, deadline).await {
                Event::Answer(peer, raw) => {
                    self.base.take_answer(&peer, raw).await;
                }
                Event::Timer => {}
                Event::Idle => break,
            }
        }
        self.base.lookup_nodes()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::{Arc, Mutex};

    use std::time::Duration;

    use super::{
        strict_quorum_value, FindPayload, Node, NodeSpiderCrawl, RawResponse, SpiderCrawl,
        SpiderProtocol, ValueSearch, ValueSpiderCrawl, ID_LEN, LOOKUP_DEADLINE,
    };
    use crate::utils::digest;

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

    fn contact(marker: u8) -> Node {
        Node::new([marker; ID_LEN], Some("127.0.0.1".to_string()), Some(7000))
    }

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

        async fn failing_among(&self, _nodes: &[Node]) -> HashSet<[u8; ID_LEN]> {
            HashSet::new()
        }
    }

    /// A runtime whose clock moves only when every task waits, straight to
    /// the next timer: seconds of lookups take milliseconds.
    fn paused_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap()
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

    /// When a request to a node that never answers fails, as the protocol's
    /// request timeout.
    const REQUEST_TIMEOUT: Duration = Duration::from_millis(2500);

    /// A node of a `Network`.
    #[derive(Clone, Default)]
    struct Peer {
        /// How long it takes to answer.
        delay: Duration,
        /// The nodes it knows: it answers with the `k` closest to the target.
        knows: Vec<Node>,
        /// What it answers to a FIND_VALUE instead, if it holds a value.
        value: Option<Vec<u8>>,
    }

    /// A made-up network for lookups in virtual time. A node in `peers`
    /// answers as its `Peer` says; any other never answers, and its request
    /// fails at `REQUEST_TIMEOUT`, as a node made up at an address where
    /// nobody listens.
    #[derive(Default)]
    struct Network {
        peers: HashMap<[u8; ID_LEN], Peer>,
        ksize: usize,
        asked: Mutex<Vec<[u8; ID_LEN]>>,
    }

    impl Network {
        fn new(ksize: usize, peers: impl IntoIterator<Item = (Node, Peer)>) -> Arc<Self> {
            Arc::new(Self {
                peers: peers
                    .into_iter()
                    .map(|(node, peer)| (node.id, peer))
                    .collect(),
                ksize,
                asked: Mutex::new(vec![]),
            })
        }

        fn was_asked(&self, node: &Node) -> bool {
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
    fn at(first: u8, last: u8) -> Node {
        let mut id = [0u8; ID_LEN];
        id[0] = first;
        id[ID_LEN - 1] = last;
        let port = 9000 + 256 * u16::from(first % 64) + u16::from(last);
        Node::new(id, Some("127.0.0.1".into()), Some(port))
    }

    /// An attack on the lookup of the key 0, k = 20. The holder holds the
    /// value; three honest peers report it. Each of `attackers` ids, closer
    /// to the key than the holder, reports 20 made-up nodes closer still,
    /// which never answer: its own 20, or, with `shared`, the same 20 for
    /// all. The reader knows the attacker ids, or, if not `known`, meets
    /// them in the answers of the honest peers it knows.
    struct Attack {
        network: Arc<Network>,
        initial: Vec<Node>,
        holder: Node,
        made_up: Vec<Node>,
    }

    fn attack(attackers: u8, shared: bool, known: bool) -> Attack {
        let holder = at(0x08, 0);
        let honest: Vec<Node> = (0x41..=0x43).map(|first| at(first, 0)).collect();
        let attacker_ids: Vec<Node> = (1..=attackers).map(|i| at(0x01, i)).collect();
        let made_up_of = |i: u8| -> Vec<Node> {
            let first = if shared { 1 } else { 20 * (i - 1) + 1 };
            (first..first + 20).map(|last| at(0, last)).collect()
        };
        let mut peers = vec![(
            holder.clone(),
            Peer {
                value: Some(b"record".to_vec()),
                ..Peer::default()
            },
        )];
        let mut made_up = vec![];
        for (i, attacker) in (1..=attackers).zip(&attacker_ids) {
            let reported = made_up_of(i);
            made_up.extend(reported.iter().cloned());
            peers.push((
                attacker.clone(),
                Peer {
                    knows: reported,
                    ..Peer::default()
                },
            ));
        }
        let mut reported_by_honest = vec![holder.clone()];
        if !known {
            reported_by_honest.extend(attacker_ids.iter().cloned());
        }
        for node in &honest {
            peers.push((
                node.clone(),
                Peer {
                    knows: reported_by_honest.clone(),
                    ..Peer::default()
                },
            ));
        }
        let initial = if known {
            attacker_ids
                .into_iter()
                .chain(honest.into_iter().take(2))
                .collect()
        } else {
            honest
        };
        made_up.sort_by_key(|node| node.id);
        made_up.dedup_by_key(|node| node.id);
        Attack {
            network: Network::new(20, peers),
            initial,
            holder,
            made_up,
        }
    }

    /// The read of the key 0 under `attack`: its outcome, whether it asked
    /// the holder, and how long it took.
    async fn read_under(attack: &Attack) -> (ValueSearch, bool, Duration) {
        let started = tokio::time::Instant::now();
        let mut crawl = ValueSpiderCrawl::new(
            Arc::clone(&attack.network),
            Node::from_id([0; ID_LEN]),
            attack.initial.clone(),
            20,
            3,
        );
        let outcome = crawl
            .search(
                None,
                |protocol, peer, target| protocol.call_find_value(peer, target),
                |_, value| async move { Some(value) },
            )
            .await;
        (
            outcome,
            attack.network.was_asked(&attack.holder),
            started.elapsed(),
        )
    }

    /// One attacker id among the reader's contacts reports 20 silent nodes
    /// closer to the key than the holder that two honest peers report. Each
    /// is set aside after 500 ms, the wait before the first resend to a
    /// node never measured, so the reader reaches the holder in about
    /// 3.5 s. Waiting for whole rounds, four rounds of 2.5 s used the 10 s
    /// first.
    #[test]
    fn silent_made_up_nodes_do_not_hide_the_holder() {
        paused_runtime().block_on(async {
            let (outcome, holder_asked, took) = read_under(&attack(0, false, true)).await;
            assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()));
            assert!(
                holder_asked && took < Duration::from_millis(100),
                "{took:?}"
            );

            let (outcome, holder_asked, took) = read_under(&attack(1, false, true)).await;
            assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()), "{took:?}");
            assert!(holder_asked);
            assert!(took <= Duration::from_secs(4), "{took:?}");
        });
    }

    /// The same when the reader does not know the attacker ids but meets
    /// three of them in the answers of the honest peers it asks first, each
    /// reporting the same 20 silent nodes.
    #[test]
    fn silent_made_up_nodes_met_in_answers_do_not_hide_the_holder() {
        paused_runtime().block_on(async {
            let (outcome, holder_asked, took) = read_under(&attack(3, true, false)).await;
            assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()), "{took:?}");
            assert!(holder_asked);
            assert!(took <= Duration::from_secs(4), "{took:?}");
        });
    }

    /// Two attacker ids, each with its own 20 silent nodes: the reader
    /// still reaches the holder within the bound, in about 7 s.
    #[test]
    fn two_peers_with_their_own_silent_nodes_do_not_hide_the_holder() {
        paused_runtime().block_on(async {
            let (outcome, holder_asked, took) = read_under(&attack(2, false, true)).await;
            assert_eq!(outcome, ValueSearch::Found(b"record".to_vec()), "{took:?}");
            assert!(holder_asked);
            assert!(took < LOOKUP_DEADLINE, "{took:?}");
        });
    }

    /// A lookup of nodes cut short by 60 silent made-up nodes returns only
    /// nodes that answered: no STORE goes to an address the attacker chose.
    #[test]
    fn a_node_lookup_cut_short_returns_only_nodes_that_answered() {
        paused_runtime().block_on(async {
            let attack = attack(3, false, true);
            let lookup = NodeSpiderCrawl::new(
                Arc::clone(&attack.network),
                Node::from_id([0; ID_LEN]),
                attack.initial.clone(),
                20,
                3,
            )
            .find_lookup_nodes()
            .await;
            assert!(lookup.cut_short);
            assert!(!lookup.nodes.is_empty());
            for node in &lookup.nodes {
                assert!(
                    attack.network.peers.contains_key(&node.id),
                    "{node} never answered"
                );
                assert!(attack.network.was_asked(node), "{node} was never asked");
            }
            assert!(lookup
                .nodes
                .iter()
                .all(|node| attack.made_up.iter().all(|made_up| made_up.id != node.id)));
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

    fn test_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn two_of_three_selects_the_majority() {
        let values = vec![b"v1".to_vec(), b"v2".to_vec(), b"v2".to_vec()];
        assert_eq!(strict_quorum_value(&values, 2), Some(b"v2".to_vec()));
    }

    #[test]
    fn three_distinct_values_have_no_quorum() {
        let values = vec![b"v1".to_vec(), b"v2".to_vec(), b"v3".to_vec()];
        assert_eq!(strict_quorum_value(&values, 2), None);
    }

    #[test]
    fn one_response_cannot_satisfy_two_vote_quorum() {
        let values = vec![b"v1".to_vec()];
        assert_eq!(strict_quorum_value(&values, 2), None);
    }

    #[test]
    fn tied_groups_are_not_selected() {
        let values = vec![
            b"v1".to_vec(),
            b"v1".to_vec(),
            b"v2".to_vec(),
            b"v2".to_vec(),
        ];
        assert_eq!(strict_quorum_value(&values, 2), None);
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
