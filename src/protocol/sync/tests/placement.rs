//! Receiver-side placement after ListKeys.
use super::*;

fn at(mut key: [u8; ID_LEN], distance: u8) -> [u8; ID_LEN] {
    key[ID_LEN - 1] ^= distance;
    key
}

#[tokio::test]
async fn exclusion_requires_a_complete_lookup_with_k_closer_responders() {
    let key = [0; ID_LEN];
    let replica = node(at(key, 21), &[]).await;
    let target = Node::from_id(key);
    let mut found = LookupNodes {
        nodes: (1..=20).map(|d| Node::from_id(at(key, d))).collect(),
        ..Default::default()
    };
    assert!(replica.outside_replica_set(&target, found.clone()));
    found.cut_short = true;
    assert!(!replica.outside_replica_set(&target, found.clone()));
    found.cut_short = false;
    found.unresponsive = 1;
    assert!(!replica.outside_replica_set(&target, found.clone()));
    found.unresponsive = 0;
    found.nodes.pop();
    assert!(!replica.outside_replica_set(&target, found.clone()));
    found.nodes.push(Node::from_id(at(key, 22)));
    assert!(!replica.outside_replica_set(&target, found));
}

#[tokio::test]
async fn rank_twenty_one_skips_a_new_replica_but_takes_a_rotation() {
    let owner = TreeOwner::new(1);
    let first = owner.record(0, None);
    let next = owner.record(1, Some(&first));
    let replica = node(at(owner.key, 21), &[]).await;
    for d in 1..=20 {
        let closer = node(at(owner.key, d), &[]).await;
        replica
            .router
            .write()
            .await
            .add_contact(closer.source_node.clone());
    }
    let (socket, peer) = raw_peer(at(owner.key, 22)).await;
    let fetches = Arc::new(AtomicUsize::new(0));
    scripted_neighbour(
        socket,
        vec![entry(owner.key, 1, &next)],
        HashMap::from([(owner.key, next.clone())]),
        fetches.clone(),
    );
    assert_eq!(
        replica.pull_once(std::slice::from_ref(&peer)).await,
        End::Complete
    );
    assert_eq!(fetches.load(Ordering::Relaxed), 0);
    assert!(!replica.storage.contains_live(&owner.key));
    replica.storage.set(owner.key.to_vec(), first);
    assert_eq!(replica.pull_once(&[peer]).await, End::Complete);
    assert_eq!(fetches.load(Ordering::Relaxed), 1);
    assert_eq!(replica.storage.get(&owner.key), Some(next));
}

#[tokio::test]
async fn disk_only_updates_and_status_lists_skip_placement() {
    use crate::durable::test_dir::TestDir;
    use crate::storage::{DEFAULT_MAX_STORAGE_BYTES, DEFAULT_TTL};
    let owner = TreeOwner::new(1);
    let first = owner.large_record(5, b"4");
    let next = owner.record(6, Some(&first));
    let dir = TestDir::new();
    let open = |limit| ForgetfulStorage::persistent(dir.path(), DEFAULT_TTL, limit).unwrap();
    open(DEFAULT_MAX_STORAGE_BYTES).set(owner.key.to_vec(), first);
    let replica = node_with_storage([1; ID_LEN], &[], open(owner.key.len() + next.len())).await;
    assert!(replica.storage.snapshot(&owner.key).1.unwrap().on_disk);
    let list = vec![
        entry(owner.key, 6, &next),
        entry(digest(STATUS_LIST_KEY), 0, b"status"),
    ];
    let items = merge(&[list]);
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|w| !replica.needs_placement_check(w)));
    let source = node([2; ID_LEN], &[(owner.key, next.clone())]).await;
    assert_eq!(
        synchronize(&replica, std::slice::from_ref(&source.source_node)).await,
        1
    );
    assert_eq!(replica.storage.get(&owner.key), Some(next));
}

#[tokio::test]
async fn a_silent_lookup_still_fetches_the_listed_record() {
    let owner = TreeOwner::new(1);
    let record = owner.record(0, None);
    let replica = node(at(owner.key, 21), &[]).await;
    // The local table alone would wrongly exclude the receiver if the
    // twentieth contact left. Only nineteen of the closer contacts reply.
    for d in 1..20 {
        let closer = node(at(owner.key, d), &[]).await;
        replica
            .router
            .write()
            .await
            .add_contact(closer.source_node.clone());
    }
    let (silent, contact) = raw_peer(at(owner.key, 20)).await;
    replica.router.write().await.add_contact(contact);
    let source = node(at(owner.key, 22), &[(owner.key, record.clone())]).await;
    assert_eq!(
        replica
            .pull_once(std::slice::from_ref(&source.source_node))
            .await,
        End::Complete
    );
    assert!(
        matches!(read_frame(&silent).await.0.message, RpcMessage::FindNode { key, .. } if key == owner.key)
    );
    assert_eq!(replica.storage.get(&owner.key), Some(record));
}

#[tokio::test(start_paused = true)]
async fn budget_leaves_unchecked_keys_eligible_and_limits_concurrency() {
    use tokio::time::{advance, Instant};
    let replica = node([1; ID_LEN], &[]).await;
    let (silent, contact) = raw_peer([2; ID_LEN]).await;
    replica.router.write().await.add_contact(contact);
    let entries = (3..=42)
        .map(|i| entry([i; ID_LEN], 0, b"new"))
        .collect::<Vec<_>>();
    let items = merge(&[entries.clone(), entries]);
    let start = Instant::now();
    let mut batch = Box::pin(replica.check_placement(&items));
    assert!(futures::poll!(&mut batch).is_pending());
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert_eq!(replica.pending.lock().await.len(), PLACEMENT_LOOKUPS);
    advance(PLACEMENT_TIMEOUT).await;
    let excluded = batch.await;
    assert!(excluded.is_empty());
    assert!(start.elapsed() >= PLACEMENT_BUDGET);
    assert!(start.elapsed() <= PLACEMENT_BUDGET + Duration::from_millis(20));
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    assert!(replica.pending.lock().await.is_empty());
    drop(silent);
}

/// The lister knows only itself and the receiver. A local V0 at rank
/// 21 would hide V1 from GET after publication updates the closest 20.
#[tokio::test]
async fn an_extra_offer_does_not_leave_a_stale_local_read_after_rotation() {
    use crate::network::Server;

    let owner = TreeOwner::new(1);
    let first = owner.record(0, None);
    let next = owner.record(1, Some(&first));
    let mut receiver = Server::try_from(crate::network::ServerConfig {
        node_id: Some(at(owner.key, 21)),
        ..crate::network::ServerConfig::new(Arc::new(CountingDidHandler::new()))
    })
    .expect("valid server configuration");
    receiver.listen(0, "127.0.0.1").await.unwrap();
    receiver.skip_synchronization();
    let protocol = receiver.protocol.as_ref().unwrap();
    let mut holders = Vec::new();
    for d in 1..=20 {
        let holder = node(at(owner.key, d), &[(owner.key, first.clone())]).await;
        protocol
            .router
            .write()
            .await
            .add_contact(holder.source_node.clone());
        holders.push(holder);
    }
    let mut progress = Progress::default();
    protocol
        .synchronize(std::slice::from_ref(&holders[0].source_node), &mut progress)
        .await;
    assert_eq!(progress.listed, 1);
    assert_eq!(progress.taken, 0);
    assert!(!receiver.storage.contains_live(&owner.key));
    assert_eq!(receiver.set(&owner.did, next.clone()).await, Some(true));
    for holder in holders {
        assert_eq!(holder.storage.get(&owner.key).as_ref(), Some(&next));
    }
    assert_eq!(receiver.get(&owner.did).await, Some(next));
    assert!(!receiver.storage.contains_live(&owner.key));
    receiver.stop().await;
}
