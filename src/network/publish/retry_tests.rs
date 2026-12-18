//! Observe publication after a fixed lookup. Two real servers exchange
//! STOREs through a loopback socket. Only the replica can produce answers.

use super::*;
use crate::auth_handler::{test_tree::TreeOwner, DIDSignatureVerifierHandler};
use crate::durable::test_dir::TestDir;
use crate::fragmentation::{accept_fragment, encode_fragments, parse_fragment, ReassemblyMap};
use crate::protocol::RpcMessage;
use crate::retransmit::MAX_RESENDS;
use crate::storage::{ForgetfulStorage, IStorage, DEFAULT_MAX_STORAGE_BYTES};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Normal,
    Silent,
    LoseFirst,
    LoseAll,
    DamageRetry,
}

/// Copies of one RPC share its ids. A publication retry starts a new RPC.
#[derive(Debug)]
struct Request {
    msg_id: u32,
    frag_id: u32,
    copies: u32,
    receipts: u32,
    answers: Vec<StoreStatus>,
}

#[derive(Debug, Default)]
struct Trace {
    requests: Vec<Request>,
    datagrams: usize,
    dropped: usize,
}

impl Trace {
    /// The copy must already be present before the new request reaches
    /// the replica. Transport resends keep both ids.
    fn store(&mut self, msg_id: u32, frag_id: u32, replica: &Server, key: &[u8], record: &[u8]) {
        if self.requests.last().is_none_or(|r| r.msg_id != msg_id) {
            assert!(self.requests.len() < 2, "more than one publication retry");
            if let Some(first) = self.requests.first() {
                assert_ne!(first.frag_id, frag_id);
                assert_eq!(first.answers, [StoreStatus::Stored]);
                assert_eq!(replica.storage.get(key).as_deref(), Some(record));
                assert_eq!(replica.storage.record_writes(), 1);
            }
            self.requests.push(Request {
                msg_id,
                frag_id,
                copies: 0,
                receipts: 0,
                answers: vec![],
            });
        }
        let current = self.requests.last_mut().unwrap();
        assert_eq!(frag_id, current.frag_id);
        current.copies += 1;
        assert!(current.copies <= 1 + MAX_RESENDS);
    }

    /// The relay only forwards publication traffic. A welcome STORE in the
    /// opposite direction is independent of the publication.
    async fn forward(
        &mut self,
        case: Case,
        relay: &UdpSocket,
        source: SocketAddr,
        replica: &Server,
        owner: &TreeOwner,
        record: &[u8],
    ) {
        let target = address(replica);
        // Keep the first STORE in progress through its transport copies.
        // Each copy then earns a receipt, but only one final answer exists
        // to lose. Release on the last receipt, independently of wall time.
        let mut gate = matches!(case, Case::LoseFirst | Case::LoseAll | Case::DamageRetry)
            .then(|| replica.storage.pause_write());
        let parts = ReassemblyMap::default();
        let mut buf = vec![0; 65536];
        loop {
            let (len, from) = relay.recv_from(&mut buf).await.unwrap();
            let packet = &buf[..len];
            let (head, chunk) = parse_fragment(packet).unwrap();
            if from == source {
                self.datagrams += 1;
                let Some(bytes) = accept_fragment(&parts, from, &head, chunk).await else {
                    continue;
                };
                let (msg_id, request, message): (u32, bool, RpcMessage) =
                    bincode::deserialize(&bytes).unwrap();
                let RpcMessage::Store {
                    sender_id,
                    key,
                    mut value,
                } = message
                else {
                    panic!("expected STORE")
                };
                assert!(request);
                assert_eq!(sender_id, [1; ID_LEN]);
                assert_eq!(key, owner.key);
                assert_eq!(value.as_slice(), record);
                self.store(msg_id, head.frag_id, replica, &key, record);
                if case == Case::Silent {
                    continue;
                }
                let payload = if case == Case::DamageRetry && self.requests.len() == 2 {
                    // The signature starts after the 12-byte algorithm field.
                    value[12] ^= 1;
                    bincode::serialize(&(
                        msg_id,
                        request,
                        RpcMessage::Store {
                            sender_id,
                            key,
                            value,
                        },
                    ))
                    .unwrap()
                } else {
                    bytes
                };
                for part in encode_fragments(head.frag_id, &payload) {
                    relay.send_to(&part, target).await.unwrap();
                }
            } else {
                assert_eq!(from, target);
                // Only relay answers to the publication. A welcome STORE
                // in the opposite direction is independent of this RPC.
                if head.total != 1 {
                    continue;
                }
                let (id, request, message): (u32, bool, RpcMessage) =
                    bincode::deserialize(chunk).unwrap();
                if request {
                    continue;
                }
                let index = self.requests.iter().position(|r| r.msg_id == id).unwrap();
                let rpc = &mut self.requests[index];
                match message {
                    RpcMessage::Received => {
                        rpc.receipts += 1;
                        if index == 0 && rpc.receipts == 1 + MAX_RESENDS {
                            if let Some((entered, release)) = gate.take() {
                                entered.await.unwrap();
                                release.send(()).unwrap();
                            }
                        }
                    }
                    RpcMessage::StoreResult { status } => {
                        rpc.answers.push(status);
                        if case == Case::LoseAll
                            || (index == 0 && matches!(case, Case::LoseFirst | Case::DamageRetry))
                        {
                            self.dropped += 1;
                            continue;
                        }
                    }
                    other => panic!("unexpected answer {other:?}"),
                }
                relay.send_to(packet, source).await.unwrap();
            }
        }
    }
}

fn address(server: &Server) -> SocketAddr {
    server
        .protocol
        .as_ref()
        .unwrap()
        .socket
        .local_addr()
        .unwrap()
}

async fn publish(case: Case) -> (SetOutcome, Vec<Request>) {
    let dir = TestDir::new();
    let open = || ForgetfulStorage::persistent(dir.path(), -1, DEFAULT_MAX_STORAGE_BYTES).unwrap();
    let handler = Arc::new(DIDSignatureVerifierHandler::new("unused"));
    let mut publisher = Server::try_from(crate::network::ServerConfig {
        node_id: Some([1; ID_LEN]),
        ..crate::network::ServerConfig::new(handler.clone())
    })
    .expect("valid server configuration");
    let mut replica = Server::try_from(crate::network::ServerConfig {
        node_id: Some([2; ID_LEN]),
        storage: Some(Arc::new(open())),
        ..crate::network::ServerConfig::new(handler)
    })
    .expect("valid server configuration");
    publisher.listen(0, "127.0.0.1").await.unwrap();
    replica.listen(0, "127.0.0.1").await.unwrap();
    let source = address(&publisher);
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let lookup = LookupNodes {
        nodes: vec![Node::new(
            [2; ID_LEN],
            Some("127.0.0.1".into()),
            Some(relay.local_addr().unwrap().port()),
        )],
        unresponsive: 0,
        cut_short: false,
    };
    let owner = TreeOwner::new(1);
    let record = owner.record(0, None);
    let mut trace = Trace::default();
    let started = Instant::now();
    let outcome = tokio::select! {
        outcome = publisher.set_digest_detailed(&owner.did, owner.key, record.clone(), lookup) => outcome,
        () = trace.forward(case, &relay, source, &replica, &owner, &record) => unreachable!(),
        _ = tokio::time::sleep(Duration::from_secs(10)) => panic!("publication did not finish"),
    };
    let elapsed = started.elapsed();
    let Trace {
        requests,
        datagrams,
        dropped,
    } = trace;
    match case {
        Case::Normal | Case::Silent => assert_eq!(dropped, 0),
        Case::LoseFirst | Case::DamageRetry => assert_eq!(dropped, 1),
        Case::LoseAll => assert!(dropped >= 2),
    }
    let expected = (case != Case::Silent).then_some(record.clone());
    assert_eq!(publisher.storage.get(&owner.key), Some(record.clone()));
    assert_eq!(replica.storage.get(&owner.key), expected);
    assert_eq!(
        replica.storage.record_writes(),
        usize::from(expected.is_some())
    );
    let report = outcome.report();
    assert_eq!(report.expected_replicas, 2);
    assert_eq!(
        report.stored_replicas,
        if case == Case::Normal { 2 } else { 1 }
    );
    assert_eq!(report.already_present, usize::from(case == Case::LoseFirst));
    assert_eq!(
        report.unavailable_nodes,
        usize::from(matches!(case, Case::Silent | Case::LoseAll))
    );
    assert_eq!(
        report.invalid_rejections,
        usize::from(case == Case::DamageRetry)
    );
    eprintln!(
        "{case:?} {elapsed:?} confirmed={} copies={} STORE datagrams={datagrams} dropped answers={dropped} {requests:?}",
        report.acknowledged_replicas(), 1 + usize::from(expected.is_some())
    );
    publisher.stop().await;
    replica.stop().await;
    drop(replica);
    assert_eq!(open().get(&owner.key), expected);
    (outcome, requests)
}

#[tokio::test]
async fn a_normal_answer_needs_only_one_store_request() {
    let (outcome, requests) = publish(Case::Normal).await;
    assert!(matches!(outcome, SetOutcome::Complete(_)));
    assert_eq!(requests.len(), 1);
    assert!(requests[0].receipts > 0);
    assert_eq!(requests[0].answers, [StoreStatus::Stored]);
}

#[tokio::test]
async fn a_replica_that_sent_nothing_is_not_asked_again() {
    let (outcome, requests) = publish(Case::Silent).await;
    assert!(matches!(outcome, SetOutcome::Degraded(_)));
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].copies, 1 + MAX_RESENDS);
    assert_eq!(requests[0].receipts, 0);
    assert!(requests[0].answers.is_empty());
}

#[tokio::test]
async fn a_replica_whose_answer_was_lost_after_its_receipt_counts() {
    let (outcome, requests) = publish(Case::LoseFirst).await;
    assert!(matches!(outcome, SetOutcome::Complete(_)));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].receipts, 1 + MAX_RESENDS);
    assert_eq!(requests[1].answers, [StoreStatus::AlreadyStored]);
}

#[tokio::test]
async fn receipts_alone_never_confirm_a_replica_or_start_a_third_store() {
    let (outcome, requests) = publish(Case::LoseAll).await;
    assert!(matches!(outcome, SetOutcome::Degraded(_)));
    assert_eq!(requests.len(), 2);
    assert!(requests[1].receipts > 0);
    assert!(!requests[1].answers.is_empty());
    assert!(requests[1]
        .answers
        .iter()
        .all(|s| *s == StoreStatus::AlreadyStored));
}

#[tokio::test]
async fn an_invalid_signature_on_the_retry_cannot_confirm_or_replace_the_copy() {
    let (outcome, requests) = publish(Case::DamageRetry).await;
    assert!(matches!(outcome, SetOutcome::Degraded(_)));
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[1].answers, [StoreStatus::InvalidRecord]);
}
