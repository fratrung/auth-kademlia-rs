//! The requests this node sends: `call_*`, and the requests of the lookups
//! (`SpiderProtocol`, used by `crawling/`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use crate::counters::Lookup;
use crate::crawling::{FindPayload, Held, RawResponse, SpiderProtocol};
use crate::node::Node;
use crate::protocol::messages::{Frame, KeyEntry, RpcMessage, StoreStatus, RECORD_HASH_LEN};
use crate::retransmit::INITIAL_RESEND_AFTER;
use crate::utils::ID_LEN;

use super::transport::EncodedRequest;
use super::AuthKademliaProtocol;

#[async_trait]
impl SpiderProtocol for AuthKademliaProtocol {
    async fn call_find_node(self: Arc<Self>, peer: Node, target: Node) -> RawResponse {
        let Some(sock_addr) = peer.socket_addr() else {
            return RawResponse(false, FindPayload::Empty);
        };
        match self
            .call(
                sock_addr,
                RpcMessage::FindNode {
                    sender_id: self.source_node.id,
                    key: target.id,
                },
            )
            .await
        {
            Some(RpcMessage::FindNodeResult { nodes }) => {
                self.schedule_welcome_if_new(peer).await;
                let tuples = nodes
                    .into_iter()
                    .map(|w| (w.id.to_vec(), w.ip, w.port))
                    .collect();
                RawResponse(true, FindPayload::Nodes(tuples))
            }
            _ => {
                log::warn!("no response from {}", peer);
                self.note_failure(&peer).await;
                RawResponse(false, FindPayload::Empty)
            }
        }
    }

    async fn call_find_value(self: Arc<Self>, peer: Node, target: Node) -> RawResponse {
        let request = RpcMessage::FindValue {
            sender_id: self.source_node.id,
            key: target.id,
        };
        self.call_find(peer, request).await
    }

    async fn held_among(&self, nodes: &[Node]) -> HashMap<Node, Held> {
        let router = self.router.read().await;
        nodes
            .iter()
            .filter(|node| router.holds(node))
            .map(|node| {
                let held = if router.has_failures(&node.id) {
                    Held::Failing
                } else {
                    Held::Live
                };
                (node.clone(), held)
            })
            .collect()
    }

    async fn note_no_answer(&self, nodes: &[Node]) {
        for node in nodes {
            self.note_failure(node).await;
        }
    }

    /// The wait before the first resend of a request to `peer`
    /// (`RoundTrips::resend_after`): from then on `call` takes the request
    /// as possibly lost.
    fn set_aside_after(&self, peer: &Node) -> Duration {
        peer.socket_addr().map_or(INITIAL_RESEND_AFTER, |addr| {
            self.round_trips.resend_after(addr)
        })
    }

    fn lookup_ended(&self, lookup: Lookup) {
        self.counters.lookup(lookup);
    }
}

impl AuthKademliaProtocol {
    pub async fn call_ping_addr(&self, addr: &(String, u16)) -> (bool, Vec<u8>) {
        let Some(sock_addr) = socket_addr(addr) else {
            return (false, vec![]);
        };
        let resp = self
            .call(
                sock_addr,
                RpcMessage::Ping {
                    sender_id: self.source_node.id,
                },
            )
            .await;
        match resp {
            Some(RpcMessage::Pong { sender_id }) => (true, sender_id.to_vec()),
            _ => (false, vec![]),
        }
    }

    pub async fn call_store_rpc(
        &self,
        peer: &Node,
        key: [u8; ID_LEN],
        value: Vec<u8>,
    ) -> Option<StoreStatus> {
        let request = self.store_request(key, value)?;
        self.send_store(peer, &request).await.0
    }

    fn store_request(&self, key: [u8; ID_LEN], value: Vec<u8>) -> Option<EncodedRequest> {
        EncodedRequest::new(RpcMessage::Store {
            sender_id: self.source_node.id,
            key,
            value,
        })
    }

    /// The caller keeps its record for checking refusals. Serialize once and
    /// borrow the resulting frame across all calls and any publication retry.
    pub(crate) async fn store_replicas(
        &self,
        nodes: &[Node],
        key: [u8; ID_LEN],
        value: &[u8],
        retry_after_receipt: bool,
    ) -> Vec<Option<StoreStatus>> {
        if nodes.is_empty() {
            return vec![];
        }
        let Some(request) = self.store_request(key, value.to_vec()) else {
            return vec![None; nodes.len()];
        };
        futures::future::join_all(nodes.iter().map(|node| async {
            let (status, received) = self.send_store(node, &request).await;
            if retry_after_receipt && status.is_none() && received {
                // A publication gives a replica whose final answer was lost
                // one more chance. A new request gets fresh ids, same bytes.
                self.send_store(node, &request).await.0
            } else {
                status
            }
        }))
        .await
    }

    async fn send_store(
        &self,
        peer: &Node,
        request: &EncodedRequest,
    ) -> (Option<StoreStatus>, bool) {
        let Some(sock_addr) = peer.socket_addr() else {
            return (None, false);
        };
        let (answer, received) = self.call_noting_receipt(sock_addr, request).await;
        match answer {
            Some(RpcMessage::StoreResult { status }) => {
                self.note_alive(peer).await;
                (Some(status), received)
            }
            _ => {
                log::warn!("no response from {}", peer);
                self.note_failure(peer).await;
                (None, received)
            }
        }
    }

    /// Send an issuer-signed update of the Status List to `peer`.
    pub async fn call_status_list_update_rpc(
        &self,
        peer: &Node,
        key: [u8; ID_LEN],
        value: Vec<u8>,
    ) -> bool {
        let Some(sock_addr) = peer.socket_addr() else {
            return false;
        };
        match self
            .call(
                sock_addr,
                RpcMessage::UpdateStatusList {
                    sender_id: self.source_node.id,
                    key,
                    value,
                },
            )
            .await
        {
            Some(RpcMessage::UpdateStatusListResult { ok }) => {
                self.note_alive(peer).await;
                ok
            }
            _ => {
                log::warn!("no response from {}", peer);
                self.note_failure(peer).await;
                false
            }
        }
    }

    /// Notify `peer` of this node's departure. `Leave` has no response, so
    /// delivery is best-effort and there is nothing to wait for.
    pub async fn call_leave_rpc(&self, peer: &Node) {
        let Some(sock_addr) = peer.socket_addr() else {
            return;
        };
        let frame = Frame {
            msg_id: self.next_id(),
            is_request: true,
            message: RpcMessage::Leave {
                sender_id: self.source_node.id,
            },
        };
        self.send_frame(sock_addr, &frame).await;
    }

    /// Ask `peer` for one page of the keys this node should hold, from the
    /// key after `after`: the entries and whether more follow. `None` if it
    /// did not answer.
    pub(crate) async fn call_list_keys(
        &self,
        peer: &Node,
        after: Option<[u8; ID_LEN]>,
    ) -> Option<(Vec<KeyEntry>, bool)> {
        let sock_addr = peer.socket_addr()?;
        match self
            .call(
                sock_addr,
                RpcMessage::ListKeys {
                    sender_id: self.source_node.id,
                    after,
                },
            )
            .await
        {
            Some(RpcMessage::KeyList { entries, more }) => {
                self.note_alive(peer).await;
                Some((entries, more))
            }
            _ => {
                log::warn!("no list from {}", peer);
                self.note_failure(peer).await;
                None
            }
        }
    }

    /// Ask `peer` whether it holds a record for `target`, receiving its
    /// version and SHA-256 (`FindHash`) instead of the record. A hit is
    /// returned as `FindPayload::Value` holding both (`hash_hit_bytes`).
    pub(crate) async fn call_find_hash(self: Arc<Self>, peer: Node, target: Node) -> RawResponse {
        let request = RpcMessage::FindHash {
            sender_id: self.source_node.id,
            key: target.id,
        };
        self.call_find(peer, request).await
    }

    /// Send a `FindValue` or `FindHash` request and translate the answer.
    async fn call_find(self: Arc<Self>, peer: Node, request: RpcMessage) -> RawResponse {
        let Some(sock_addr) = peer.socket_addr() else {
            return RawResponse(false, FindPayload::Empty);
        };
        match self.call(sock_addr, request).await {
            Some(RpcMessage::FindValueHit { value }) => {
                self.schedule_welcome_if_new(peer).await;
                RawResponse(true, FindPayload::Value(value))
            }
            Some(RpcMessage::FindHashHit { seq, hash }) => {
                self.schedule_welcome_if_new(peer).await;
                RawResponse(true, FindPayload::Value(hash_hit_bytes(seq, &hash)))
            }
            Some(RpcMessage::FindValueNodes { nodes }) => {
                self.schedule_welcome_if_new(peer).await;
                let tuples = nodes
                    .into_iter()
                    .map(|w| (w.id.to_vec(), w.ip, w.port))
                    .collect();
                RawResponse(true, FindPayload::Nodes(tuples))
            }
            _ => {
                log::warn!("no response from {}", peer);
                self.note_failure(&peer).await;
                RawResponse(false, FindPayload::Empty)
            }
        }
    }
}

/// A `FindHashHit` as a lookup carries it: the version, 8 bytes big-endian,
/// then the SHA-256 of the record.
pub(crate) fn hash_hit_bytes(seq: u64, hash: &[u8; RECORD_HASH_LEN]) -> Vec<u8> {
    let mut bytes = seq.to_be_bytes().to_vec();
    bytes.extend_from_slice(hash);
    bytes
}

/// The version and hash of a `FindHashHit`, from `hash_hit_bytes`.
pub(crate) fn parse_hash_hit(bytes: &[u8]) -> Option<(u64, [u8; RECORD_HASH_LEN])> {
    let (seq, hash) = bytes.split_first_chunk::<8>()?;
    Some((u64::from_be_bytes(*seq), hash.try_into().ok()?))
}

/// The socket address of `addr`. `None` if its IP does not parse.
fn socket_addr(addr: &(String, u16)) -> Option<SocketAddr> {
    format!("{}:{}", addr.0, addr.1).parse().ok()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use crate::crawling::{Held, SpiderProtocol};
    use crate::protocol::test_support::*;
    use crate::utils::ID_LEN;

    /// The routing table holds a contact at one triple: a lookup takes that
    /// triple as the table's, live, then failing once the table knows it is
    /// not responding there. The same id at another IP address or port is
    /// not the table's, so a lookup still asks it there, as a node that
    /// changed its address.
    #[tokio::test]
    async fn a_contact_failing_at_its_triple_is_not_failing_at_another() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let registered = contact_at([9; ID_LEN], 7000);
        let elsewhere = contact_at([9; ID_LEN], 7001);
        let both = [registered.clone(), elsewhere];
        protocol
            .router
            .write()
            .await
            .add_contact(registered.clone());
        assert_eq!(
            protocol.held_among(&both).await,
            HashMap::from([(registered.clone(), Held::Live)])
        );
        protocol.router.write().await.record_failure(&registered);
        assert_eq!(
            protocol.held_among(&both).await,
            HashMap::from([(registered, Held::Failing)])
        );
    }
}
