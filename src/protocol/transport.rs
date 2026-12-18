//! Sending requests and receiving datagrams.
//!
//! Encoding into KADF fragments, sending, `call` with its resends (lost
//! datagrams, `retransmit.rs`), and the receive path: `handle_datagram`
//! reassembles fragments, matches answers to pending calls, and hands
//! requests to `dispatch_request` (`handlers.rs`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use tokio::sync::{oneshot, Mutex, Notify};

use crate::fragmentation::{
    accept_fragment, encode_fragment_into, parse_fragment, FRAG_CHUNK_SIZE, FRAG_HEADER_LEN,
    MAX_MESSAGE_SIZE,
};
use crate::node::Node;
use crate::protocol::messages::{
    carried_record, record_hash, rpc_message_name, ExpectedResponse, Frame, RpcMessage,
    RECORD_HASH_LEN,
};
use crate::protocol::store_check::{StoreLookupSlot, MAX_STORE_LOOKUPS};
use crate::retransmit::MAX_RESENDS;

use super::AuthKademliaProtocol;

/// Timeout for a single RPC call. A lookup pays it once for a contact that does
/// not respond: after that the contact is marked as failing and skipped.
pub(super) const RPC_TIMEOUT: Duration = Duration::from_millis(2500);

/// A request waiting for its answer.
pub(super) struct PendingCall {
    peer: SocketAddr,
    expected: ExpectedResponse,
    reply: oneshot::Sender<RpcMessage>,
    /// Signalled for each receipt (`Received`) the peer sends.
    received: Arc<Notify>,
}

pub(super) type PendingMap = Arc<Mutex<HashMap<u32, PendingCall>>>;

/// A request that carries a record, being handled: its sender's address and
/// the SHA-256 of the whole request. A copy of it, sent again because the
/// receipt or the answer was late, is identical, so it is recognised and not
/// handled twice. Another request under the same msg_id is not a copy.
pub(super) type RequestKey = (SocketAddr, [u8; RECORD_HASH_LEN]);

/// Marks a request as being handled until dropped.
struct InProgress {
    requests: Arc<DashMap<RequestKey, ()>>,
    key: RequestKey,
}

impl InProgress {
    /// `None` if the request is already being handled: this is a copy.
    fn start(requests: &Arc<DashMap<RequestKey, ()>>, key: RequestKey) -> Option<Self> {
        if requests.insert(key, ()).is_some() {
            return None;
        }
        Some(Self {
            requests: Arc::clone(requests),
            key,
        })
    }
}

impl Drop for InProgress {
    fn drop(&mut self) {
        self.requests.remove(&self.key);
    }
}

/// Removes a pending RPC when `call` ends, including when its caller cancels it
/// by dropping the future, so a request to a dead peer cannot leak its entry.
struct PendingGuard {
    pending: PendingMap,
    msg_id: u32,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.pending.try_lock() {
            pending.remove(&self.msg_id);
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let pending = Arc::clone(&self.pending);
            let msg_id = self.msg_id;
            runtime.spawn(async move {
                pending.lock().await.remove(&msg_id);
            });
        }
    }
}

/// One serialization for all destinations. Each call has its own pending
/// id, fragment id and retry state, and borrows these immutable bytes.
pub(super) struct EncodedRequest {
    bytes: Vec<u8>,
    kind: &'static str,
    expected: ExpectedResponse,
}

fn serialize_frame(frame: &Frame) -> Option<Vec<u8>> {
    match bincode::serialize(frame) {
        Ok(bytes) if bytes.len() <= MAX_MESSAGE_SIZE => Some(bytes),
        Ok(bytes) => {
            log::error!(
                "Refusing to send {} byte message (limit {})",
                bytes.len(),
                MAX_MESSAGE_SIZE
            );
            None
        }
        Err(e) => {
            log::error!("Serialization error: {}", e);
            None
        }
    }
}

impl EncodedRequest {
    pub(super) fn new(message: RpcMessage) -> Option<Self> {
        let kind = rpc_message_name(&message);
        let expected = ExpectedResponse::for_request(&message);
        let bytes = serialize_frame(&Frame {
            msg_id: 0,
            is_request: true,
            message,
        })?;
        Some(Self {
            bytes,
            kind,
            expected,
        })
    }
}

impl AuthKademliaProtocol {
    /// A message id for a new request: drawn by `draw` until it is one no
    /// pending request holds.
    pub(super) fn fresh_id<V>(pending: &HashMap<u32, V>, mut draw: impl FnMut() -> u32) -> u32 {
        loop {
            let id = draw();
            if !pending.contains_key(&id) {
                return id;
            }
        }
    }

    /// An unpredictable message id, from the thread-local generator of
    /// `rand`, seeded by the operating system: a node that learns the id of
    /// one request cannot tell the ids of the others, and answer them in
    /// another node's name. A request waiting for an
    /// answer takes its id through `fresh_id` instead.
    pub(super) fn next_id(&self) -> u32 {
        rand::random()
    }

    fn next_frag_id_val(&self) -> u32 {
        self.next_frag_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Only one datagram per active sender. A retry regenerates the same
    /// datagrams from the same bytes and ids. Replies already carry their id.
    async fn send_datagrams(
        &self,
        addr: SocketAddr,
        kind: &'static str,
        bytes: &[u8],
        frag_id: u32,
        request_id: Option<u32>,
    ) -> bool {
        let total = bytes.len().div_ceil(FRAG_CHUNK_SIZE) as u16;
        if total > 1 {
            log::debug!(
                "Sending {} byte frame to {} as {} fragments (frag_id={})",
                bytes.len(),
                addr,
                total,
                frag_id
            );
        }
        let mut buf = Vec::with_capacity(FRAG_HEADER_LEN + bytes.len().min(FRAG_CHUNK_SIZE));
        for (i, chunk) in bytes.chunks(FRAG_CHUNK_SIZE).enumerate() {
            let payload = encode_fragment_into(&mut buf, frag_id, i as u16, total, chunk);
            if i == 0 {
                if let Some(id) = request_id {
                    // Frame starts with a fixed-width bincode u32. Only this
                    // sender's scratch buffer changes, never the shared bytes.
                    if let Err(e) = bincode::serialize_into(payload, &id) {
                        log::error!("Failed to encode message id: {}", e);
                        return false;
                    }
                }
            }
            if let Err(e) = self.socket.send_to(&buf, addr).await {
                log::warn!("UDP send to {} failed: {}", addr, e);
                return false;
            }
            self.counters.sent(kind, buf.len());
        }
        true
    }

    pub(super) async fn send_frame(&self, addr: SocketAddr, frame: &Frame) -> bool {
        let Some(bytes) = serialize_frame(frame) else {
            return false;
        };
        self.send_datagrams(
            addr,
            rpc_message_name(&frame.message),
            &bytes,
            self.next_frag_id_val(),
            None,
        )
        .await
    }

    /// Send an RPC request to `addr` and wait for the matching response, for
    /// at most `RPC_TIMEOUT`.
    ///
    /// Over UDP the request or its answer can be lost. With no sign of the
    /// peer after a few of its round trips (`RoundTrips::resend_after`), the
    /// same datagrams are sent again, up to `MAX_RESENDS` times, waiting
    /// twice as long each time. Copies keep the fragment id, so a copy also
    /// completes a message that lost a fragment. A receipt (`Received`) means
    /// the request arrived and is being handled: the next copy waits longer,
    /// at most `RPC_TIMEOUT`, and only asks again for an answer that may have
    /// been lost.
    pub(super) async fn call(&self, addr: SocketAddr, message: RpcMessage) -> Option<RpcMessage> {
        let request = EncodedRequest::new(message)?;
        self.call_noting_receipt(addr, &request).await.0
    }

    /// `call`, and whether the peer sent a receipt: then the request reached
    /// it, and no answer means one lost, or sent after the copies ran out.
    pub(super) async fn call_noting_receipt(
        &self,
        addr: SocketAddr,
        request: &EncodedRequest,
    ) -> (Option<RpcMessage>, bool) {
        let (reply, mut answer) = oneshot::channel();
        let received = Arc::new(Notify::new());
        let expected = request.expected;
        // The id is drawn at random, under the lock of the pending requests,
        // so that no two pending requests share one; resends keep it.
        let msg_id = {
            let mut pending = self.pending.lock().await;
            let msg_id = Self::fresh_id(&pending, rand::random);
            pending.insert(
                msg_id,
                PendingCall {
                    peer: addr,
                    expected,
                    reply,
                    received: Arc::clone(&received),
                },
            );
            self.counters.waiting(pending.len());
            msg_id
        };
        let _guard = PendingGuard {
            pending: Arc::clone(&self.pending),
            msg_id,
        };
        let answer_measures = !expected.after_receipt();
        let frag_id = self.next_frag_id_val();
        let send =
            || self.send_datagrams(addr, request.kind, &request.bytes, frag_id, Some(msg_id));
        let first_sent = tokio::time::Instant::now();
        let deadline = first_sent + RPC_TIMEOUT;
        if !send().await {
            return (None, false);
        }
        let measured = self.round_trips.is_measured(addr);
        let mut wait = self.round_trips.resend_after(addr);
        let mut next_send = first_sent + wait;
        let mut resends = 0;
        let mut receipts = 0;
        loop {
            tokio::select! {
                result = &mut answer => {
                    let Ok(response) = result else {
                        log::debug!("Response channel closed for msg_id={}", msg_id);
                        return (None, receipts > 0);
                    };
                    // Karn's algorithm: after a copy, the answer may be to either.
                    if answer_measures && resends == 0 {
                        self.round_trips.record(addr, first_sent.elapsed());
                    }
                    return (Some(response), receipts > 0);
                }
                _ = received.notified() => {
                    receipts += 1;
                    // A peer sends one receipt per copy that reaches it, but
                    // nothing stops it from sending more: never beyond the
                    // whole call, since `next_send` is cut at the deadline
                    // anyway, so that no count of receipts overflows the
                    // wait or the clock.
                    wait = if receipts == 1 {
                        if resends == 0 {
                            self.round_trips.record(addr, first_sent.elapsed());
                        }
                        self.round_trips.resend_after(addr) * 2
                    } else {
                        wait * 2
                    }
                    .min(RPC_TIMEOUT);
                    next_send = tokio::time::Instant::now() + wait;
                }
                _ = tokio::time::sleep_until(next_send.min(deadline)) => {
                    if tokio::time::Instant::now() >= deadline {
                        log::debug!("RPC timeout for msg_id={}", msg_id);
                        return (None, receipts > 0);
                    }
                    if resends == MAX_RESENDS {
                        next_send = deadline;
                        continue;
                    }
                    resends += 1;
                    log::debug!(
                        "No answer from {} for msg_id={} after {:?}, sending it again ({}/{})",
                        addr,
                        msg_id,
                        wait,
                        resends,
                        MAX_RESENDS
                    );
                    self.counters.resent(measured);
                    if !send().await {
                        return (None, receipts > 0);
                    }
                    wait *= 2;
                    next_send = tokio::time::Instant::now() + wait;
                }
            }
        }
    }

    /// Parse and dispatch an incoming UDP datagram.
    /// Datagrams are reassembled from fragments before being deserialized.
    /// Responses are routed to waiting `call()` callers via the pending map.
    /// Requests are handled inline and a response is sent back.
    pub async fn handle_datagram(self: &Arc<Self>, data: Vec<u8>, peer: SocketAddr) {
        let (header, chunk) = match parse_fragment(&data) {
            Some(parts) => parts,
            None => {
                log::warn!(
                    "Discarded datagram from {} without valid fragment header",
                    peer
                );
                return;
            }
        };

        let payload: Vec<u8> = if header.total == 1 {
            chunk.to_vec()
        } else {
            match accept_fragment(&self.reassembly, peer, &header, chunk).await {
                Some(payload) => payload,
                None => return,
            }
        };

        let frame: Frame = match bincode::deserialize(&payload) {
            Ok(f) => f,
            Err(e) => {
                log::warn!("Failed to deserialize: {}", e);
                return;
            }
        };

        if !frame.is_request {
            let message = frame.message;
            if let RpcMessage::Received = message {
                let pending = self.pending.lock().await;
                match pending.get(&frame.msg_id) {
                    Some(call) if call.peer == peer && call.expected.after_receipt() => {
                        call.received.notify_one();
                    }
                    _ => log::debug!(
                        "Discarded receipt for msg_id={} from {}",
                        frame.msg_id,
                        peer
                    ),
                }
                return;
            }
            let tx = {
                let mut pending = self.pending.lock().await;
                match pending
                    .get(&frame.msg_id)
                    .map(|call| (call.peer, call.expected))
                {
                    Some((expected_peer, expected_response))
                        if expected_peer == peer && expected_response.accepts(&message) =>
                    {
                        pending.remove(&frame.msg_id).map(|call| call.reply)
                    }
                    Some((expected_peer, expected_response)) if expected_peer == peer => {
                        log::warn!(
                            "Discarded {} response for msg_id={} from {} (expected {})",
                            rpc_message_name(&message),
                            frame.msg_id,
                            peer,
                            expected_response.name()
                        );
                        None
                    }
                    Some((expected_peer, _)) => {
                        log::warn!(
                            "Discarded response for msg_id={} from {} (expected {})",
                            frame.msg_id,
                            peer,
                            expected_peer
                        );
                        None
                    }
                    None => None,
                }
            };
            if let Some(tx) = tx {
                if let RpcMessage::Pong { sender_id } = &message {
                    let source =
                        Node::new(*sender_id, Some(peer.ip().to_string()), Some(peer.port()));
                    self.schedule_welcome_if_new(source).await;
                }
                let _ = tx.send(message);
            }
            return;
        }

        // Persistent reads may await a writer. Keep receive workers free
        // for unrelated requests, receipts and replies during that wait.
        if self.storage.is_persistent()
            && matches!(
                frame.message,
                RpcMessage::FindValue { .. } | RpcMessage::FindHash { .. }
            )
        {
            let Ok(permit) = self.disk_reads.clone().try_acquire_owned() else {
                return;
            };
            let protocol = Arc::clone(self);
            self.spawn_task(async move {
                let _permit = permit;
                let response = protocol.dispatch_request(frame.message, peer).await;
                protocol.answer(peer, frame.msg_id, response).await;
            });
            return;
        }
        if carried_record(&frame.message).is_none() {
            let response = self.dispatch_request(frame.message, peer).await;
            self.answer(peer, frame.msg_id, response).await;
            return;
        }

        // A request carrying a record is answered only once the record is
        // handled. A copy of one still being handled, sent again because the
        // receipt was lost or late, gets the receipt again and nothing else.
        let Some(in_progress) =
            InProgress::start(&self.requests_in_progress, (peer, record_hash(&payload)))
        else {
            self.answer(peer, frame.msg_id, Some(RpcMessage::Received))
                .await;
            return;
        };

        // A STORE to an empty replica waits for a lookup, whose answers reach
        // this node through these same workers: handled here, it could leave
        // every worker waiting for answers queued behind it. It runs apart,
        // and its answer leaves when the lookup is over.
        // A persistent STORE may also wait for disk even on a hit.
        let slot = if self.storage.is_persistent()
            || matches!(&frame.message, RpcMessage::Store { key, .. } if self.store_needs_lookup(key))
        {
            let Some(slot) = StoreLookupSlot::take(&self.store_lookups) else {
                log::warn!(
                    "Dropped record from {}: {} record handlers busy",
                    peer,
                    MAX_STORE_LOOKUPS
                );
                return;
            };
            Some(slot)
        } else {
            None
        };

        // The receipt tells the sender the request arrived, so it does not
        // send it again while it waits for the answer.
        self.answer(peer, frame.msg_id, Some(RpcMessage::Received))
            .await;
        if let Some(slot) = slot {
            let protocol = Arc::clone(self);
            self.spawn_task(async move {
                let _slot = slot;
                let _in_progress = in_progress;
                let response = protocol.dispatch_request(frame.message, peer).await;
                protocol.answer(peer, frame.msg_id, response).await;
            });
            return;
        }

        let response = self.dispatch_request(frame.message, peer).await;
        self.answer(peer, frame.msg_id, response).await;
        drop(in_progress);
    }

    async fn answer(&self, peer: SocketAddr, msg_id: u32, response: Option<RpcMessage>) {
        if let Some(message) = response {
            let frame = Frame {
                msg_id,
                is_request: false,
                message,
            };
            self.send_frame(peer, &frame).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    use tokio::time::timeout;

    use crate::auth_handler::tree::MAX_RECORD_LEN;
    use crate::fragmentation::{
        encode_fragments, FRAGMENT_ALLOWANCE, FRAG_CHUNK_SIZE, MESSAGE_ALLOWANCE, REASSEMBLY_BUDGET,
    };
    use crate::protocol::messages::{ExpectedResponse, Frame, RpcMessage, StoreStatus};
    use crate::protocol::test_support::*;
    use crate::storage::{ForgetfulStorage, IStorage};
    use crate::utils::ID_LEN;

    use super::*;

    impl PendingCall {
        fn new(
            peer: SocketAddr,
            expected: ExpectedResponse,
            reply: oneshot::Sender<RpcMessage>,
        ) -> Self {
            Self {
                peer,
                expected,
                reply,
                received: Arc::new(Notify::new()),
            }
        }
    }

    /// Message ids are unpredictable: a node that learns the id of one request
    /// cannot tell the ids of the others, and answer them in other nodes' names.
    #[tokio::test]
    async fn a_thousand_requests_in_a_row_do_not_get_consecutive_ids() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let ids: Vec<u32> = (0..1000).map(|_| protocol.next_id()).collect();
        let consecutive = ids
            .windows(2)
            .filter(|pair| pair[1] == pair[0].wrapping_add(1))
            .count();
        assert_eq!(consecutive, 0, "{:?}", &ids[..5]);
    }

    /// An id a pending request holds is drawn again.
    #[test]
    fn an_id_a_pending_request_holds_is_not_given_out_again() {
        let pending: HashMap<u32, ()> = HashMap::from([(7, ()), (8, ())]);
        let mut draws = [7u32, 8, 7, 9].into_iter();
        assert_eq!(
            AuthKademliaProtocol::fresh_id(&pending, || draws.next().unwrap()),
            9
        );
        let mut draws = [3u32].into_iter();
        assert_eq!(
            AuthKademliaProtocol::fresh_id(&pending, || draws.next().unwrap()),
            3
        );
    }

    /// Two replicas share the serialization, never their pending ids. Check
    /// every datagram against ordinary Frame encoding, including a resend.
    #[tokio::test]
    async fn a_shared_store_has_independent_ids_and_byte_identical_resends() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        serve(&protocol);
        let (a, first) = raw_peer([8; ID_LEN]).await;
        let (b, second) = raw_peer([9; ID_LEN]).await;
        let nodes = [first, second];
        let key = [7; ID_LEN];
        let value: Vec<u8> = (0..5 * FRAG_CHUNK_SIZE).map(|i| i as u8).collect();
        let check = async {
            let mut ids = vec![];
            for peer in [&a, &b] {
                let mut buf = [0; 1500];
                let (len, from) = peer.peek_from(&mut buf).await.unwrap();
                let msg_id = *protocol
                    .pending
                    .lock()
                    .await
                    .iter()
                    .find(|(_, call)| call.peer == peer.local_addr().unwrap())
                    .unwrap()
                    .0;
                let frag_id = parse_fragment(&buf[..len]).unwrap().0.frag_id;
                ids.push((msg_id, frag_id, from));
            }
            assert_ne!(ids[0].0, ids[1].0);
            assert_ne!(ids[0].1, ids[1].1);
            for (i, peer) in [&a, &b].into_iter().enumerate() {
                let mut buf = [0; 1500];
                let (msg_id, frag_id, from) = ids[i];
                let frame = Frame {
                    msg_id,
                    is_request: true,
                    message: RpcMessage::Store {
                        sender_id: protocol.source_node.id,
                        key,
                        value: value.clone(),
                    },
                };
                let expected = encode_fragments(frag_id, &bincode::serialize(&frame).unwrap());
                // Leave the second replica unanswered for one resend.
                for _ in 0..=i {
                    for datagram in &expected {
                        let (len, _) = peer.recv_from(&mut buf).await.unwrap();
                        assert_eq!(&buf[..len], datagram);
                    }
                }
                send_raw(
                    peer,
                    from,
                    msg_id,
                    false,
                    RpcMessage::StoreResult {
                        status: StoreStatus::Stored,
                    },
                )
                .await;
            }
        };
        let (answers, ()) = timeout(RPC_TIMEOUT, async {
            tokio::join!(protocol.store_replicas(&nodes, key, &value, false), check)
        })
        .await
        .unwrap();
        assert_eq!(answers, vec![Some(StoreStatus::Stored); 2]);
    }

    /// The first copy of a STORE is lost: the sender sends the same request
    /// again, and does not wait for the RPC timeout.
    #[tokio::test]
    async fn a_store_whose_first_copy_is_lost_is_sent_again() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        serve(&protocol);
        let (peer, contact) = raw_peer([9; ID_LEN]).await;
        let started = Instant::now();
        let sender = Arc::clone(&protocol);
        let call = tokio::spawn(async move {
            sender
                .call_store_rpc(&contact, [7; ID_LEN], b"one".to_vec())
                .await
        });

        let (first, _) = read_frame(&peer).await;
        let (second, from) = read_frame(&peer).await;
        assert_eq!(second.msg_id, first.msg_id);
        assert!(matches!(second.message, RpcMessage::Store { .. }));
        send_raw(
            &peer,
            from,
            second.msg_id,
            false,
            RpcMessage::StoreResult {
                status: StoreStatus::Stored,
            },
        )
        .await;

        assert_eq!(call.await.unwrap(), Some(StoreStatus::Stored));
        assert!(started.elapsed() < Duration::from_millis(1500));
    }

    /// Once a peer has answered, a lost request is sent again after a few of
    /// its round trips, not after the wait for a peer never measured.
    #[tokio::test]
    async fn a_measured_peer_is_asked_again_after_a_few_round_trips() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        serve(&protocol);
        let (peer, contact) = raw_peer([9; ID_LEN]).await;
        let address = contact.address().unwrap();
        let pong = RpcMessage::Pong {
            sender_id: [9; ID_LEN],
        };

        let sender = Arc::clone(&protocol);
        let target = address.clone();
        let first_call = tokio::spawn(async move { sender.call_ping_addr(&target).await });
        let (ping, from) = read_frame(&peer).await;
        send_raw(&peer, from, ping.msg_id, false, pong.clone()).await;
        assert!(first_call.await.unwrap().0);

        let started = Instant::now();
        let sender = Arc::clone(&protocol);
        let second_call = tokio::spawn(async move { sender.call_ping_addr(&address).await });
        let (lost, _) = read_frame_of_kind(&peer, true).await;
        let (again, from) = read_frame_of_kind(&peer, true).await;
        assert_eq!(again.msg_id, lost.msg_id);
        send_raw(&peer, from, again.msg_id, false, pong).await;
        assert!(second_call.await.unwrap().0);
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "{:?}",
            started.elapsed()
        );
    }

    /// A peer that never answers gets the request once and then
    /// `MAX_RESENDS` more times, and the call still ends at `RPC_TIMEOUT`.
    #[tokio::test]
    async fn a_silent_peer_gets_the_request_at_most_three_times() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        serve(&protocol);
        let (peer, contact) = raw_peer([9; ID_LEN]).await;
        let address = contact.address().unwrap();
        let started = Instant::now();
        let sender = Arc::clone(&protocol);
        let call = tokio::spawn(async move { sender.call_ping_addr(&address).await });

        let mut copies = 0;
        let end = started + RPC_TIMEOUT + Duration::from_millis(300);
        while try_read_frame(&peer, end.saturating_duration_since(Instant::now()))
            .await
            .is_some()
        {
            copies += 1;
        }
        assert!(!call.await.unwrap().0);
        assert_eq!(copies, 1 + crate::retransmit::MAX_RESENDS);
        assert!(started.elapsed() >= RPC_TIMEOUT);
    }

    /// A receipt is not the answer. If the answer is lost after the receipt,
    /// the sender asks again and takes the answer to the copy.
    #[tokio::test]
    async fn a_lost_answer_after_a_receipt_is_asked_again() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        serve(&protocol);
        let (peer, contact) = raw_peer([9; ID_LEN]).await;
        let started = Instant::now();
        let sender = Arc::clone(&protocol);
        let call = tokio::spawn(async move {
            sender
                .call_store_rpc(&contact, [7; ID_LEN], b"one".to_vec())
                .await
        });

        let (store, from) = read_frame(&peer).await;
        send_raw(&peer, from, store.msg_id, false, RpcMessage::Received).await;
        // The answer to the first copy is lost; the copy finds the record stored.
        let (again, from) = read_frame(&peer).await;
        assert_eq!(again.msg_id, store.msg_id);
        send_raw(
            &peer,
            from,
            again.msg_id,
            false,
            RpcMessage::StoreResult {
                status: StoreStatus::AlreadyStored,
            },
        )
        .await;

        assert_eq!(call.await.unwrap(), Some(StoreStatus::AlreadyStored));
        assert!(started.elapsed() < Duration::from_millis(1500));
    }

    /// A STORE that waits for the network check is acknowledged at once. A
    /// copy that arrives during the check gets the receipt again and does not
    /// start a second check; another request under the same msg_id does.
    #[tokio::test]
    async fn a_store_is_acknowledged_at_once_and_its_copy_is_not_checked_twice() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        serve(&protocol);
        // The node's only contact never answers, so the check lasts until
        // its deadline.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        protocol
            .router
            .write()
            .await
            .add_contact(contact_at([5; ID_LEN], silent.local_addr().unwrap().port()));
        let (client, _) = raw_peer([9; ID_LEN]).await;
        let node = protocol.socket.local_addr().unwrap();
        // The same document signed twice: two requests, not copies.
        let owner = crate::auth_handler::test_tree::TreeOwner::new(1);
        let (one, two) = (owner.record(0, None), owner.record(0, None));
        let store = |value: &[u8]| RpcMessage::Store {
            sender_id: [9; ID_LEN],
            key: owner.key,
            value: value.to_vec(),
        };

        send_raw(&client, node, 5, true, store(&one)).await;
        let (receipt, _) = timeout(
            Duration::from_millis(200),
            read_frame_of_kind(&client, false),
        )
        .await
        .expect("a receipt before the check ends");
        assert_eq!(receipt.msg_id, 5);
        assert!(matches!(receipt.message, RpcMessage::Received));
        assert_eq!(protocol.store_lookups.load(Ordering::Acquire), 1);

        send_raw(&client, node, 5, true, store(&one)).await;
        let (receipt, _) = timeout(
            Duration::from_millis(200),
            read_frame_of_kind(&client, false),
        )
        .await
        .expect("a receipt for the copy");
        assert!(matches!(receipt.message, RpcMessage::Received));
        assert_eq!(protocol.store_lookups.load(Ordering::Acquire), 1);

        send_raw(&client, node, 5, true, store(&two)).await;
        timeout(
            Duration::from_millis(200),
            read_frame_of_kind(&client, false),
        )
        .await
        .expect("a receipt for the other request");
        assert_eq!(protocol.store_lookups.load(Ordering::Acquire), 2);
    }

    /// A peer that sends receipts without end, here 100 for one STORE,
    /// cannot keep the call past its deadline: each receipt makes the next
    /// copy wait longer, never beyond `RPC_TIMEOUT`. Doubled for each
    /// receipt with no bound, the wait outgrew the clock after about 64 and
    /// the call panicked, ending the task that made it.
    #[tokio::test]
    async fn receipts_without_end_do_not_outlast_the_call() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        serve(&protocol);
        let node = protocol.socket.local_addr().unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to_peer = peer.local_addr().unwrap();
        let caller = Arc::clone(&protocol);
        let call = tokio::spawn(async move {
            let store = RpcMessage::Store {
                sender_id: [1; ID_LEN],
                key: [3; ID_LEN],
                value: vec![0; 100],
            };
            caller.call(to_peer, store).await
        });
        let (request, _) = read_frame_of_kind(&peer, true).await;
        for _ in 0..100 {
            if call.is_finished() {
                break;
            }
            send_raw(&peer, node, request.msg_id, false, RpcMessage::Received).await;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let answer = timeout(RPC_TIMEOUT, call)
            .await
            .expect("the call ends by its deadline");
        assert!(answer.expect("the call does not panic").is_none());
    }

    #[tokio::test]
    async fn cancelled_call_leaves_no_pending_entry() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let call = protocol.call(
            silent.local_addr().unwrap(),
            RpcMessage::Ping {
                sender_id: [1; ID_LEN],
            },
        );
        assert!(timeout(Duration::from_millis(50), call).await.is_err());
        assert!(protocol.pending.lock().await.is_empty());
    }

    #[tokio::test]
    async fn response_from_an_unexpected_endpoint_is_ignored() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let expected_peer: SocketAddr = "127.0.0.1:9200".parse().unwrap();
        let unexpected_peer: SocketAddr = "127.0.0.1:9201".parse().unwrap();
        let (tx, mut rx) = oneshot::channel();
        protocol.pending.lock().await.insert(
            42,
            PendingCall::new(expected_peer, ExpectedResponse::StoreResult, tx),
        );

        let encode_response = || {
            let frame = Frame {
                msg_id: 42,
                is_request: false,
                message: RpcMessage::StoreResult {
                    status: StoreStatus::Stored,
                },
            };
            encode_fragments(1, &bincode::serialize(&frame).unwrap())
                .into_iter()
                .next()
                .unwrap()
        };

        protocol
            .handle_datagram(encode_response(), unexpected_peer)
            .await;
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(protocol.pending.lock().await.contains_key(&42));

        protocol
            .handle_datagram(encode_response(), expected_peer)
            .await;
        assert!(matches!(
            rx.await,
            Ok(RpcMessage::StoreResult {
                status: StoreStatus::Stored
            })
        ));
    }

    #[tokio::test]
    async fn pong_from_unexpected_endpoint_does_not_update_routing_table() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let expected_peer: SocketAddr = "127.0.0.1:9210".parse().unwrap();
        let unexpected_peer: SocketAddr = "127.0.0.1:9211".parse().unwrap();
        let expected_id = [10; ID_LEN];
        let unexpected_id = [11; ID_LEN];
        let (tx, mut rx) = oneshot::channel();
        protocol.pending.lock().await.insert(
            43,
            PendingCall::new(expected_peer, ExpectedResponse::Pong, tx),
        );

        let encode_pong = |sender_id| {
            let frame = Frame {
                msg_id: 43,
                is_request: false,
                message: RpcMessage::Pong { sender_id },
            };
            encode_fragments(1, &bincode::serialize(&frame).unwrap())
                .into_iter()
                .next()
                .unwrap()
        };

        protocol
            .handle_datagram(encode_pong(unexpected_id), unexpected_peer)
            .await;
        let unexpected_added = timeout(Duration::from_millis(50), async {
            loop {
                if protocol
                    .router
                    .read()
                    .await
                    .get_contact(&unexpected_id)
                    .is_some()
                {
                    break true;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            !unexpected_added,
            "an unexpected Pong must not update the routing table"
        );
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(protocol.pending.lock().await.contains_key(&43));

        protocol
            .handle_datagram(encode_pong(expected_id), expected_peer)
            .await;
        assert!(matches!(rx.await, Ok(RpcMessage::Pong { sender_id }) if sender_id == expected_id));
        timeout(Duration::from_millis(250), async {
            loop {
                if protocol
                    .router
                    .read()
                    .await
                    .get_contact(&expected_id)
                    .is_some()
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("a valid Pong from the expected endpoint should refresh routing");
    }

    #[tokio::test]
    async fn pong_for_pending_store_response_does_not_update_routing_table() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let expected_peer: SocketAddr = "127.0.0.1:9220".parse().unwrap();
        let pong_id = [12; ID_LEN];
        let (tx, mut rx) = oneshot::channel();
        protocol.pending.lock().await.insert(
            44,
            PendingCall::new(expected_peer, ExpectedResponse::StoreResult, tx),
        );

        let encode_response = |message| {
            let frame = Frame {
                msg_id: 44,
                is_request: false,
                message,
            };
            encode_fragments(1, &bincode::serialize(&frame).unwrap())
                .into_iter()
                .next()
                .unwrap()
        };

        protocol
            .handle_datagram(
                encode_response(RpcMessage::Pong { sender_id: pong_id }),
                expected_peer,
            )
            .await;
        let pong_added = timeout(Duration::from_millis(50), async {
            loop {
                if protocol.router.read().await.get_contact(&pong_id).is_some() {
                    break true;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or(false);
        assert!(
            !pong_added,
            "a Pong must not update routing for a non-Ping pending RPC"
        );
        assert!(matches!(
            rx.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(protocol.pending.lock().await.contains_key(&44));

        protocol
            .handle_datagram(
                encode_response(RpcMessage::StoreResult {
                    status: StoreStatus::Stored,
                }),
                expected_peer,
            )
            .await;
        assert!(matches!(
            rx.await,
            Ok(RpcMessage::StoreResult {
                status: StoreStatus::Stored
            })
        ));
    }

    #[tokio::test]
    async fn oversized_fragment_never_enters_reassembly() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let peer: SocketAddr = "127.0.0.1:9600".parse().unwrap();
        let mut fragment = encode_fragments(100, &vec![0; FRAG_CHUNK_SIZE + 1])
            .into_iter()
            .next()
            .unwrap();
        fragment.push(0);

        protocol.handle_datagram(fragment, peer).await;
        assert!(protocol.reassembly.lock().await.is_empty());
    }

    /// The reassembly keeps within its budget: past it, the newest message
    /// gets in and the oldest leave. A fragment whose total differs from the
    /// first one's drops the message.
    #[tokio::test]
    async fn reassembly_stays_within_its_budget_and_discards_inconsistent_totals() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let incomplete = encode_fragments(0, &vec![0; FRAG_CHUNK_SIZE + 1]);
        let opening = FRAG_CHUNK_SIZE + FRAGMENT_ALLOWANCE + MESSAGE_ALLOWANCE;
        let count = (REASSEMBLY_BUDGET / opening + 10) as u16;
        for port in 0..count {
            let peer = SocketAddr::from(([127, 0, 0, 1], 20_000 + port));
            protocol.handle_datagram(incomplete[0].clone(), peer).await;
        }
        let reassembly = protocol.reassembly.lock().await;
        assert!(reassembly.held() <= REASSEMBLY_BUDGET);
        assert!(reassembly.holds(SocketAddr::from(([127, 0, 0, 1], 20_000 + count - 1)), 0));
        assert!(!reassembly.holds(SocketAddr::from(([127, 0, 0, 1], 20_000)), 0));
        drop(reassembly);

        let fresh_protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let peer: SocketAddr = "127.0.0.1:9500".parse().unwrap();
        let two_fragments = encode_fragments(99, &vec![0; FRAG_CHUNK_SIZE + 1]);
        let three_fragments = encode_fragments(99, &vec![0; FRAG_CHUNK_SIZE * 2 + 1]);
        fresh_protocol
            .handle_datagram(two_fragments[0].clone(), peer)
            .await;
        fresh_protocol
            .handle_datagram(three_fragments[0].clone(), peer)
            .await;
        assert!(
            fresh_protocol.reassembly.lock().await.is_empty(),
            "an inconsistent fragment total must not poison the reassembly slot"
        );
    }

    /// A peer fills the reassembly with messages it never completes and
    /// keeps opening new ones, from 8 ports or under a new forged address
    /// each time, while an honest node sends a STORE: the STORE is stored.
    /// The 12-byte header alone is refused; the last fragment, which may be
    /// short, opens a message with one byte. 64 such headers from 8 ports
    /// once kept every fragmented message out for 10 s.
    #[tokio::test]
    async fn a_store_gets_through_while_a_peer_floods_the_reassembly() {
        fn opening(frag_id: u32, payload: usize) -> Vec<u8> {
            let mut datagram = b"KADF".to_vec();
            datagram.extend_from_slice(&frag_id.to_be_bytes());
            let index: u16 = if payload == 0 { 0 } else { 187 };
            datagram.extend_from_slice(&index.to_be_bytes());
            datagram.extend_from_slice(&188u16.to_be_bytes());
            datagram.resize(datagram.len() + payload, 0);
            datagram
        }
        fn attacker(forged: bool, frag_id: u32) -> SocketAddr {
            if forged {
                let [_, a, b, c] = frag_id.to_be_bytes();
                SocketAddr::from(([10, a, b, c], 4000))
            } else {
                SocketAddr::from(([127, 0, 0, 1], 9000 + (frag_id % 8) as u16))
            }
        }

        for forged in [false, true] {
            let victim = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
            serve(&victim);
            victim
                .handle_datagram(opening(0, 0), attacker(forged, 0))
                .await;
            assert!(victim.reassembly.lock().await.is_empty());

            let fill = (REASSEMBLY_BUDGET / (1 + FRAGMENT_ALLOWANCE + MESSAGE_ALLOWANCE)) as u32;
            for frag_id in 1..=fill {
                victim
                    .handle_datagram(opening(frag_id, 1), attacker(forged, frag_id))
                    .await;
            }
            let flooding = tokio::spawn({
                let victim = Arc::clone(&victim);
                async move {
                    for frag_id in fill + 1.. {
                        victim
                            .handle_datagram(opening(frag_id, 1), attacker(forged, frag_id))
                            .await;
                        tokio::task::yield_now().await;
                    }
                }
            });

            let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            let sender = Arc::new(
                AuthKademliaProtocol::new(
                    Node::from_id([2; ID_LEN]),
                    socket,
                    Arc::new(ForgetfulStorage::new(-1)),
                    crate::protocol::AuthKademliaConfig::default(),
                    Arc::new(TestHandler::new(true, true)),
                    None,
                )
                .expect("valid protocol configuration"),
            );
            serve(&sender);
            let owner = crate::auth_handler::test_tree::TreeOwner::new(3);
            let record = owner.record(0, None);
            let port = victim.socket.local_addr().unwrap().port();
            let status = sender
                .call_store_rpc(&contact_at([1; ID_LEN], port), owner.key, record)
                .await;
            flooding.abort();
            assert_eq!(status, Some(StoreStatus::Stored), "forged: {forged}");
            assert!(victim.storage.get(&owner.key).is_some());
            assert!(victim.reassembly.lock().await.held() <= REASSEMBLY_BUDGET);
        }
    }

    /// The longest record a replica accepts fits, with its envelope, in a
    /// STORE and in the answer that serves it: no record the custody signs
    /// is too long to send.
    #[test]
    fn the_longest_record_fits_in_a_store_and_in_an_answer() {
        let record = vec![0xff; MAX_RECORD_LEN];
        for message in [
            RpcMessage::Store {
                sender_id: [0xff; ID_LEN],
                key: [0xff; ID_LEN],
                value: record.clone(),
            },
            RpcMessage::FindValueHit { value: record },
        ] {
            let frame = Frame {
                msg_id: u32::MAX,
                is_request: true,
                message,
            };
            let len = bincode::serialize(&frame).unwrap().len();
            assert!(len <= MAX_MESSAGE_SIZE, "{len}");
        }
    }

    /// The receiver takes into reassembly the first fragment of a message
    /// of `MAX_MESSAGE_SIZE` bytes, which the sender lets through. It counted
    /// every fragment as full and dropped it.
    #[tokio::test]
    async fn the_receiver_takes_a_message_of_the_longest_length() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let peer: SocketAddr = "127.0.0.1:9600".parse().unwrap();
        let fragments = encode_fragments(7, &vec![0; MAX_MESSAGE_SIZE]);
        protocol.handle_datagram(fragments[0].clone(), peer).await;
        assert!(!protocol.reassembly.lock().await.is_empty());
    }
}
