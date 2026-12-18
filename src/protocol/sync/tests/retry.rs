//! The second pass uses the current contacts, rechecks local records and
//! shares the first pass's lifetime. Advance only the delay between passes.

use super::*;
use crate::durable::test_dir::TestDir;
use crate::fragmentation::encode_fragments;
use crate::storage::DEFAULT_MAX_STORAGE_BYTES;
use tokio::time::{advance, pause, resume, timeout};

/// Deliver a response directly to the waiting protocol. There is no
/// server maintenance, welcome traffic or independent read loop in these tests.
async fn answer(
    node: &Arc<AuthKademliaProtocol>,
    peer: &UdpSocket,
    reply: RpcMessage,
) -> RpcMessage {
    let (frame, _) = read_frame(peer).await;
    assert!(frame.is_request);
    let response = Frame {
        msg_id: frame.msg_id,
        is_request: false,
        message: reply,
    };
    for part in encode_fragments(frame.msg_id, &bincode::serialize(&response).unwrap()) {
        node.handle_datagram(part, peer.local_addr().unwrap()).await;
    }
    tokio::task::yield_now().await;
    frame.message
}

async fn start() -> (Arc<AuthKademliaProtocol>, UdpSocket) {
    let node = test_protocol(Arc::new(CountingDidHandler::new()), false).await;
    let (peer, contact) = raw_peer([2; ID_LEN]).await;
    node.router.write().await.add_contact(contact);
    node.start_synchronization(&[]).await;
    (node, peer)
}

async fn wait_for_end(node: &AuthKademliaProtocol) {
    let mut tasks = node.take_tasks().unwrap();
    timeout(Duration::from_secs(3), async {
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap();
        }
    })
    .await
    .expect("synchronization did not end");
}

fn incomplete_page() -> RpcMessage {
    // No cursor to advance despite the promise of another page.
    RpcMessage::KeyList {
        entries: vec![],
        more: true,
    }
}

/// One known holder misses every copy of the first list request. Let the
/// server's maintenance tick rediscover it before the second pass.
#[cfg(feature = "testbed")]
#[tokio::test]
async fn a_holder_back_after_a_timeout_supplies_the_record_on_the_second_pass() {
    use crate::network::Server;
    use tokio::time::sleep;

    let owner = TreeOwner::new(1);
    let record = owner.record(0, None);
    let (socket, contact) = raw_peer([2; ID_LEN]).await;
    let mut replica = Server::try_from(crate::network::ServerConfig {
        protocol: crate::network::AuthKademliaConfig { ksize: 3, alpha: 3 },
        node_id: Some([1; ID_LEN]),
        ..crate::network::ServerConfig::new(Arc::new(CountingDidHandler::new()))
    })
    .expect("valid server configuration");
    replica.listen(0, "127.0.0.1").await.unwrap();
    let protocol = replica.protocol.as_ref().unwrap();
    protocol.router.write().await.add_contact(contact.clone());
    protocol.start_synchronization(&[]).await;
    let (frame, _) = read_frame(&socket).await;
    assert!(matches!(frame.message, RpcMessage::ListKeys { .. }));
    timeout(RPC_TIMEOUT + Duration::from_secs(2), async {
        while protocol.synchronization_trace()["passes"][0]["result"].is_null() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("first pass did not time out");
    let first = protocol.synchronization_trace();
    assert_eq!(first["passes"][0]["result"]["end"], "partial");
    assert_eq!(first["passes"][0]["result"]["taken"], 0);
    assert!(protocol.router.read().await.has_failures(&contact.id));
    assert!(!replica.storage.contains_live(&owner.key));

    // Discard the unanswered copies. Start serving on the same endpoint
    // with an existing record, so there is no welcome STORE.
    while socket.try_recv(&mut [0; 1500]).is_ok() {}
    let storage = Arc::new(ForgetfulStorage::new(-1));
    storage.set(owner.key.to_vec(), record.clone());
    let holder = Arc::new(
        AuthKademliaProtocol::new(
            contact.clone(),
            Arc::new(socket),
            storage,
            crate::protocol::AuthKademliaConfig { ksize: 3, alpha: 3 },
            Arc::new(CountingDidHandler::new()),
            None,
        )
        .expect("valid protocol configuration"),
    );
    serve(&holder);
    timeout(Duration::from_secs(12), async {
        while protocol.router.read().await.live_contacts() == 0 {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("maintenance did not restore the contact");
    assert!(!replica.storage.contains_live(&owner.key));
    // Both the RPC timeout and the recovery probe ran in real time.
    // Skip only the remainder of the 30–35 second retry delay.
    pause();
    advance(Duration::from_secs(36)).await;
    resume();
    timeout(Duration::from_secs(5), async {
        while protocol.synchronization_trace()["finished"] != true {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("retry did not end");
    let trace = protocol.synchronization_trace();
    assert_eq!(trace["passes"].as_array().unwrap().len(), 2);
    assert_eq!(trace["passes"][1]["result"]["end"], "complete");
    assert_eq!(trace["passes"][1]["result"]["taken"], 1);
    assert_eq!(replica.storage.get(&owner.key).as_ref(), Some(&record));
    assert_eq!(protocol.record_origin(&record)["pass"], 2);
    assert_eq!(
        protocol.record_origin(&record)["peer"],
        hex::encode(contact.id)
    );
    replica.stop().await;
}

#[tokio::test]
async fn the_retry_asks_current_neighbours_and_fetches_only_missing_records() {
    let held = TreeOwner::new(1);
    let missing = TreeOwner::new(2);
    let a = held.record(0, None);
    let b = missing.record(0, None);
    let (node, peer) = start().await;
    let list = RpcMessage::KeyList {
        entries: vec![entry(held.key, 0, &a)],
        more: true,
    };
    assert!(matches!(
        answer(&node, &peer, list).await,
        RpcMessage::ListKeys { after: None, .. }
    ));
    assert!(
        matches!(answer(&node, &peer, incomplete_page()).await, RpcMessage::ListKeys { after: Some(k), .. } if k == held.key)
    );
    assert!(matches!(
        answer(&node, &peer, RpcMessage::FindNodeResult { nodes: vec![] }).await,
        RpcMessage::FindNode { key, .. } if key == held.key
    ));
    assert!(
        matches!(answer(&node, &peer, RpcMessage::FindValueHit {value: a.clone()}).await, RpcMessage::FindValue {key, ..} if key == held.key)
    );
    timeout(Duration::from_secs(2), async {
        while !node.storage.contains_live(&held.key) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    let (next, contact) = raw_peer([3; ID_LEN]).await;
    {
        let mut router = node.router.write().await;
        router.remove_contact(&contact_at([2; ID_LEN], peer.local_addr().unwrap().port()));
        router.add_contact(contact);
    }
    node.start_synchronization(&[]).await;
    pause();
    advance(Duration::from_secs(29)).await;
    tokio::task::yield_now().await;
    assert!(next.try_recv(&mut [0; 1500]).is_err());
    #[cfg(feature = "testbed")]
    {
        let trace = node.synchronization_trace();
        assert_eq!(trace["finished"], false);
        assert_eq!(trace["passes"][0]["result"]["end"], "partial");
    }
    advance(Duration::from_secs(7)).await;
    resume();
    let mut entries = vec![entry(held.key, 0, &a), entry(missing.key, 0, &b)];
    entries.sort_by_key(|e| e.key);
    assert!(matches!(
        answer(
            &node,
            &next,
            RpcMessage::KeyList {
                entries,
                more: false
            }
        )
        .await,
        RpcMessage::ListKeys { after: None, .. }
    ));
    assert!(matches!(
        answer(&node, &next, RpcMessage::FindNodeResult { nodes: vec![] }).await,
        RpcMessage::FindNode { key, .. } if key == missing.key
    ));
    assert!(
        matches!(answer(&node, &next, RpcMessage::FindValueHit {value:b.clone()}).await, RpcMessage::FindValue {key,..} if key == missing.key)
    );
    wait_for_end(&node).await;
    assert_eq!(node.storage.get(&held.key).as_ref(), Some(&a));
    assert_eq!(node.storage.get(&missing.key).as_ref(), Some(&b));
    #[cfg(feature = "testbed")]
    {
        let trace = node.synchronization_trace();
        assert_eq!(node.record_origin(&a)["pass"], 1);
        assert_eq!(node.record_origin(&b)["pass"], 2);
        assert_eq!(node.record_origin(&b)["peer"], hex::encode([3; ID_LEN]));
        assert!(node.record_origin(b"untracked").is_null());
        assert_eq!(trace["finished"], true);
        let passes = &trace["passes"];
        assert_eq!(passes[0]["neighbours"][0], hex::encode([2; ID_LEN]));
        assert_eq!(passes[1]["neighbours"][0], hex::encode([3; ID_LEN]));
        assert_eq!(passes[1]["result"]["end"], "complete");
        assert_eq!(passes[1]["result"]["taken"], 1);
    }
    assert!(next.try_recv(&mut [0; 1500]).is_err());
}

#[cfg(feature = "testbed")]
#[tokio::test]
async fn a_store_and_its_renewal_are_not_a_pull() {
    use crate::protocol::StoreStatus;
    let node = test_protocol(Arc::new(CountingDidHandler::new()), false).await;
    let owner = TreeOwner::new(1);
    let record = owner.record(0, None);
    let (peer, _) = raw_peer([2; ID_LEN]).await;
    let port = peer.local_addr().expect("address").port();
    for (id, status) in [(2, StoreStatus::Stored), (3, StoreStatus::AlreadyStored)] {
        let result = node
            .rpc_store(
                [id; ID_LEN],
                ("127.0.0.1".into(), port),
                owner.key,
                record.clone(),
            )
            .await;
        assert_eq!(result, Some(status));
    }
    let origin = node.record_origin(&record);
    assert_eq!(origin["peer"], hex::encode([2; ID_LEN]));
    assert_eq!(origin["pass"], serde_json::Value::Null);
    node.shutdown_tasks().await;
}

#[tokio::test]
async fn a_second_partial_pass_ends_the_pull() {
    let (node, peer) = start().await;
    answer(&node, &peer, incomplete_page()).await;
    pause();
    advance(Duration::from_secs(36)).await;
    resume();
    assert!(matches!(
        answer(&node, &peer, incomplete_page()).await,
        RpcMessage::ListKeys { after: None, .. }
    ));
    wait_for_end(&node).await;
    assert!(node.synchronization_started());
    #[cfg(feature = "testbed")]
    assert!(node.trace().finished);
}

#[tokio::test]
async fn shutdown_cancels_the_pending_retry() {
    let (node, peer) = start().await;
    answer(&node, &peer, incomplete_page()).await;
    node.shutdown_tasks().await;
    pause();
    advance(Duration::from_secs(40)).await;
    tokio::task::yield_now().await;
    assert!(peer.try_recv(&mut [0; 1500]).is_err());
}

#[tokio::test]
async fn an_empty_final_list_completes_the_first_pass() {
    let (node, peer) = start().await;
    answer(
        &node,
        &peer,
        RpcMessage::KeyList {
            entries: vec![],
            more: false,
        },
    )
    .await;
    wait_for_end(&node).await;
    #[cfg(feature = "testbed")]
    assert!(node.trace().finished);
}

#[tokio::test]
async fn a_durable_write_error_blocks_the_pull() {
    let dir = TestDir::new();
    let storage = ForgetfulStorage::persistent(dir.path(), -1, DEFAULT_MAX_STORAGE_BYTES).unwrap();
    let node = node_with_storage([1; ID_LEN], &[], storage).await;
    let owner = TreeOwner::new(1);
    let source = super::node([2; ID_LEN], &[(owner.key, owner.record(0, None))]).await;
    // A directory in the record file's place makes rename fail even as root.
    std::fs::create_dir(dir.path().join(format!("{}.rec", hex::encode(owner.key)))).unwrap();
    let end = node
        .pull_once(std::slice::from_ref(&source.source_node))
        .await;
    assert_eq!(end, End::WriteFailed);
    assert_eq!(node.storage.record_writes(), 1);
    assert!(node.storage.is_empty());
}

#[tokio::test(start_paused = true)]
async fn contention_for_one_key_is_temporary() {
    let dir = TestDir::new();
    let storage = ForgetfulStorage::persistent(dir.path(), -1, DEFAULT_MAX_STORAGE_BYTES).unwrap();
    let node = test_protocol_with_storage(
        Arc::new(CountingDidHandler::new()),
        false,
        Arc::new(storage),
    )
    .await;
    let owner = TreeOwner::new(1);
    let first = owner.record(0, None);
    let next = owner.record(1, Some(&first));
    let (entered, release) = node.storage.pause_write();
    let mut write = Box::pin(node.storage.insert_async(owner.key.to_vec(), first));
    assert!(futures::poll!(&mut write).is_pending());
    entered.await.unwrap();
    assert_eq!(
        node.write_pulled(&owner.key, next.clone()).await,
        Taken::Busy
    );
    release.send(()).unwrap();
    assert_eq!(write.await, StorageWriteStatus::Stored);
    assert_eq!(
        node.write_pulled(&owner.key, next.clone()).await,
        Taken::Written
    );
    assert_eq!(node.storage.get(&owner.key), Some(next));
}

#[tokio::test]
async fn a_second_pass_takes_the_rotation_after_contention() {
    let dir = TestDir::new();
    let storage = ForgetfulStorage::persistent(dir.path(), -1, DEFAULT_MAX_STORAGE_BYTES).unwrap();
    let node = node_with_storage([1; ID_LEN], &[], storage).await;
    let owner = TreeOwner::new(1);
    let first = owner.record(0, None);
    let next = owner.record(1, Some(&first));
    let source = super::node([2; ID_LEN], &[(owner.key, next.clone())]).await;
    let neighbours = std::slice::from_ref(&source.source_node);
    let (entered, release) = node.storage.pause_write();
    let mut write = Box::pin(node.storage.insert_async(owner.key.to_vec(), first));
    assert!(futures::poll!(&mut write).is_pending());
    entered.await.unwrap();
    assert_eq!(node.pull_once(neighbours).await, End::Partial);
    assert!(node.storage.writing(&owner.key));
    release.send(()).unwrap();
    assert_eq!(write.await, StorageWriteStatus::Stored);
    assert_eq!(node.pull_once(neighbours).await, End::Complete);
    assert_eq!(node.storage.get(&owner.key), Some(next));
}

#[test]
fn a_late_timeout_cannot_turn_a_blocked_pass_into_a_retry() {
    for end in [End::Full, End::WriteFailed] {
        let mut progress = Progress {
            end,
            ..Progress::default()
        };
        progress.partial();
        assert!(progress.blocked());
    }
}
