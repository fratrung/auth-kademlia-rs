//! Helpers shared by the tests of the protocol modules: a verification handler
//! with fixed answers, protocols on loopback sockets, and raw peers that read
//! and send frames.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

use crate::auth_handler::{AuthHandlerError, SignatureVerifierHandler};
use crate::fragmentation::{encode_fragments, parse_fragment};
use crate::node::Node;
use crate::protocol::messages::{Frame, RpcMessage};
use crate::protocol::transport::RPC_TIMEOUT;
use crate::signature_cache::SignatureCache;
use crate::storage::ForgetfulStorage;
use crate::utils::ID_LEN;

use super::AuthKademliaProtocol;

pub(super) struct TestHandler {
    pub(super) key_binding_result: bool,
    pub(super) self_signed_result: bool,
    pub(super) issuer_signed_result: bool,
    pub(super) key_binding_calls: AtomicUsize,
    pub(super) self_signed_calls: AtomicUsize,
    pub(super) issuer_signed_calls: AtomicUsize,
}

impl TestHandler {
    pub(super) fn new(self_signed_result: bool, issuer_signed_result: bool) -> Self {
        Self {
            key_binding_result: true,
            self_signed_result,
            issuer_signed_result,
            key_binding_calls: AtomicUsize::new(0),
            self_signed_calls: AtomicUsize::new(0),
            issuer_signed_calls: AtomicUsize::new(0),
        }
    }

    pub(super) fn with_key_binding_result(mut self, result: bool) -> Self {
        self.key_binding_result = result;
        self
    }
}

impl SignatureVerifierHandler for TestHandler {
    fn handle_key_binding_verification(
        &self,
        _key: &[u8; ID_LEN],
        _value: &[u8],
    ) -> Result<bool, AuthHandlerError> {
        self.key_binding_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.key_binding_result)
    }

    fn handle_signature_verification(&self, _value: &[u8]) -> Result<bool, AuthHandlerError> {
        self.self_signed_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.self_signed_result)
    }

    fn handle_issuer_node_signature_verification(
        &self,
        _value: &[u8],
    ) -> Result<bool, AuthHandlerError> {
        self.issuer_signed_calls.fetch_add(1, Ordering::Relaxed);
        Ok(self.issuer_signed_result)
    }
}

/// The real DID rules, counting the signatures it verifies.
pub(super) struct CountingDidHandler {
    inner: crate::auth_handler::DIDSignatureVerifierHandler,
    pub(super) self_signed_calls: AtomicUsize,
}

impl CountingDidHandler {
    pub(super) fn new() -> Self {
        Self {
            inner: crate::auth_handler::DIDSignatureVerifierHandler::new("unused"),
            self_signed_calls: AtomicUsize::new(0),
        }
    }

    pub(super) fn verified(&self) -> usize {
        self.self_signed_calls.load(Ordering::Relaxed)
    }
}

impl SignatureVerifierHandler for CountingDidHandler {
    fn handle_key_binding_verification(
        &self,
        key: &[u8; ID_LEN],
        value: &[u8],
    ) -> Result<bool, AuthHandlerError> {
        self.inner.handle_key_binding_verification(key, value)
    }

    fn handle_signature_verification(&self, value: &[u8]) -> Result<bool, AuthHandlerError> {
        self.self_signed_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.handle_signature_verification(value)
    }

    fn handle_issuer_node_signature_verification(
        &self,
        value: &[u8],
    ) -> Result<bool, AuthHandlerError> {
        self.inner.handle_issuer_node_signature_verification(value)
    }
}

pub(super) async fn test_protocol(
    handler: Arc<dyn SignatureVerifierHandler>,
    use_cache: bool,
) -> Arc<AuthKademliaProtocol> {
    test_protocol_with_storage(handler, use_cache, Arc::new(ForgetfulStorage::new(-1))).await
}

pub(super) async fn test_protocol_with_storage(
    handler: Arc<dyn SignatureVerifierHandler>,
    use_cache: bool,
    storage: Arc<ForgetfulStorage>,
) -> Arc<AuthKademliaProtocol> {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    Arc::new(
        AuthKademliaProtocol::new(
            Node::from_id([1; ID_LEN]),
            socket,
            storage,
            crate::protocol::AuthKademliaConfig::default(),
            handler,
            use_cache.then(|| Arc::new(SignatureCache::new(32))),
        )
        .expect("valid protocol configuration"),
    )
}

/// Read datagrams and handle them, as a listening node does.
pub(super) fn serve(protocol: &Arc<AuthKademliaProtocol>) {
    let protocol = Arc::clone(protocol);
    tokio::spawn(async move {
        let socket = Arc::clone(&protocol.socket);
        let mut buffer = vec![0u8; 65_536];
        while let Ok((len, from)) = socket.recv_from(&mut buffer).await {
            protocol.handle_datagram(buffer[..len].to_vec(), from).await;
        }
    });
}

/// A node that holds nothing and answers lookups, known to `protocol`, so
/// that a STORE to `protocol` can ask the network.
pub(super) async fn give_answering_contact(protocol: &Arc<AuthKademliaProtocol>, id: [u8; ID_LEN]) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = socket.local_addr().unwrap().port();
    let peer = Arc::new(
        AuthKademliaProtocol::new(
            contact_at(id, port),
            socket,
            Arc::new(ForgetfulStorage::new(-1)),
            crate::protocol::AuthKademliaConfig::default(),
            Arc::new(TestHandler::new(true, true)),
            None,
        )
        .expect("valid protocol configuration"),
    );
    serve(&peer);
    serve(protocol);
    protocol
        .router
        .write()
        .await
        .add_contact(contact_at(id, port));
}

pub(super) fn contact_at(id: [u8; ID_LEN], port: u16) -> Node {
    Node::new(id, Some("127.0.0.1".to_string()), Some(port))
}

/// A socket standing in for a peer, and the contact that reaches it.
pub(super) async fn raw_peer(id: [u8; ID_LEN]) -> (UdpSocket, Node) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, contact_at(id, port))
}

/// Next frame that reaches `socket` within `wait`, which must fit in one
/// datagram.
pub(super) async fn try_read_frame(
    socket: &UdpSocket,
    wait: Duration,
) -> Option<(Frame, SocketAddr)> {
    let mut buffer = vec![0u8; 65_536];
    let (len, from) = timeout(wait, socket.recv_from(&mut buffer))
        .await
        .ok()?
        .unwrap();
    let (header, chunk) = parse_fragment(&buffer[..len]).unwrap();
    assert_eq!(header.total, 1, "a test frame must fit in one datagram");
    Some((bincode::deserialize(chunk).unwrap(), from))
}

/// Next message that reaches `socket` within `wait`, its fragments put back
/// together: a request carrying a record takes several datagrams.
pub(super) async fn try_read_message(
    socket: &UdpSocket,
    wait: Duration,
) -> Option<(Frame, SocketAddr)> {
    let mut parts: HashMap<(SocketAddr, u32), Vec<Option<Vec<u8>>>> = HashMap::new();
    let mut buffer = vec![0u8; 65_536];
    loop {
        let (len, from) = timeout(wait, socket.recv_from(&mut buffer))
            .await
            .ok()?
            .ok()?;
        let (header, chunk) = parse_fragment(&buffer[..len])?;
        let slots = parts
            .entry((from, header.frag_id))
            .or_insert_with(|| vec![None; usize::from(header.total)]);
        slots[usize::from(header.index)] = Some(chunk.to_vec());
        if slots.iter().all(Option::is_some) {
            let bytes: Vec<u8> = slots.iter().flatten().flatten().copied().collect();
            return Some((bincode::deserialize(&bytes).ok()?, from));
        }
    }
}

/// Next frame that reaches `socket`. A test waiting for a frame that never
/// comes fails instead of hanging.
pub(super) async fn read_frame(socket: &UdpSocket) -> (Frame, SocketAddr) {
    try_read_frame(socket, RPC_TIMEOUT + Duration::from_millis(500))
        .await
        .expect("no frame arrived")
}

/// Next frame of `kind` (`true` for a request) that reaches `socket`,
/// skipping the others.
pub(super) async fn read_frame_of_kind(socket: &UdpSocket, request: bool) -> (Frame, SocketAddr) {
    loop {
        let (frame, from) = read_frame(socket).await;
        if frame.is_request == request {
            return (frame, from);
        }
    }
}

pub(super) async fn send_raw(
    socket: &UdpSocket,
    to: SocketAddr,
    msg_id: u32,
    is_request: bool,
    message: RpcMessage,
) {
    let frame = Frame {
        msg_id,
        is_request,
        message,
    };
    for datagram in encode_fragments(msg_id, &bincode::serialize(&frame).unwrap()) {
        socket.send_to(&datagram, to).await.unwrap();
    }
}
