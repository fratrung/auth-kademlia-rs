//! The lookup of a value: the first value the caller approves (Kademlia
//! §2.3), telling a lookup in which every peer asked answered from one in
//! which some did not; without rounds (`without_rounds.rs`), or in rounds
//! for the STORE check of an empty replica. The quorum read of the Status
//! List is in `quorum.rs`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::node::Node;
use crate::utils::ID_LEN;

use super::without_rounds::{Answered, Event, Requests};
use super::{LookupNodes, RPCFindResponse, RawResponse, SpiderCrawl, SpiderProtocol, ValueSearch};

/// When a lookup gives up at its deadline, a peer silent for at least this
/// long counts as not responding. One asked just before the deadline does not.
const SILENT_AFTER: Duration = Duration::from_secs(1);

/// Iterative lookup that terminates when a value is found or the network is
/// exhausted. It only reads: unlike Kademlia §2.3, it stores no copy of the
/// value it found at the nearest node that lacked it, since that copy would
/// be one the reader neither chose nor verified.
pub struct ValueSpiderCrawl<P: SpiderProtocol> {
    pub base: SpiderCrawl<P>,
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
}
