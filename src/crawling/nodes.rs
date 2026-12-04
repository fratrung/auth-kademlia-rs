//! The lookup of nodes: the `k` closest nodes that answered, asked without
//! rounds (`without_rounds.rs`).

use std::sync::Arc;

use crate::counters::{LookupEnd, LookupKind};
use crate::node::Node;

use super::without_rounds::{Event, Requests};
use super::{LookupNodes, SpiderCrawl, SpiderProtocol};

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
        let nodes = self.base.lookup_nodes();
        self.base.report(LookupKind::Nodes, LookupEnd::Nodes);
        nodes
    }
}
