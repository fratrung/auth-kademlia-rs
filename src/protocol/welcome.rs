//! Nodes met through a message (Kademlia §2.2, §2.5). They enter the routing
//! table at once; sending them the records they should hold waits in a
//! bounded queue that runs one replication at a time.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use futures::stream::{self, StreamExt};

use crate::node::Node;
use crate::protocol::contacts::RETURNED_AFTER;
use crate::utils::ID_LEN;

use super::AuthKademliaProtocol;

/// Replications to new nodes that run at once. Each one scans the whole
/// storage.
pub(super) const WELCOME_CONCURRENCY: usize = 1;

/// Nodes waiting for, or receiving, the records they should hold. A node met
/// beyond this still enters the routing table, and gets its records from the
/// daily republication.
const MAX_WELCOME_QUEUE: usize = 256;

/// Records whose neighbours are computed under one read lock of the routing
/// table, while scanning the storage for a new node.
pub(super) const WELCOME_SCAN_CHUNK: usize = 256;

const REPLICATION_CONCURRENCY: usize = 4;

/// The closest existing holder sends the record. The sorted neighbours
/// exclude both the sender and the recipient, so count the sender too
/// when deciding whether the recipient is among the k closest.
fn should_replicate(
    sender: &Node,
    recipient: &Node,
    key: &Node,
    neighbors: &[Node],
    k: usize,
) -> bool {
    let own = sender.distance_to(key);
    if neighbors
        .first()
        .is_some_and(|first| first.distance_to(key) <= own)
    {
        return false;
    }
    let distance = recipient.distance_to(key);
    let closer = neighbors.partition_point(|peer| peer.distance_to(key) < distance);
    closer + usize::from(own < distance) < k
}

/// A node's place in the replication queue (`take_place`), given back when
/// dropped: once its replication is over, and also when it panics or its
/// task is aborted.
struct Place {
    protocol: Arc<AuthKademliaProtocol>,
    id: [u8; ID_LEN],
}

impl Drop for Place {
    fn drop(&mut self) {
        self.protocol.welcome_in_flight.remove(&self.id);
    }
}

impl AuthKademliaProtocol {
    /// A node made contact: add it to the routing table at once (Kademlia
    /// §2.2), and queue the records it should hold (§2.5). Only the records
    /// are bounded, because finding them scans the whole storage: one scan
    /// runs at a time and at most `MAX_WELCOME_QUEUE` nodes wait for it. A
    /// node that started with records queues nothing until it has joined
    /// (`note_joined`); the nodes met before then get their records from
    /// the republication.
    pub(super) async fn schedule_welcome_if_new(self: &Arc<Self>, node: Node) {
        let returned = self
            .note_alive(&node)
            .await
            .is_some_and(|silent_for| silent_for >= RETURNED_AFTER);
        if !returned && !self.router.read().await.is_new_node(&node) {
            return;
        }
        self.add_contact(node.clone()).await;

        if !self.has_joined() {
            log::debug!(
                "{} sends nothing to {} until it has joined the network",
                self.source_node,
                node
            );
            return;
        }
        let Some(place) = self.take_place(&node) else {
            return;
        };
        self.spawn_task(async move {
            let protocol = &place.protocol;
            if let Ok(_permit) = Arc::clone(&protocol.welcome_permits).acquire_owned().await {
                protocol.replicate_to(&node).await;
            }
        });
    }

    /// A place in the replication queue for `node`: `None` if it holds one
    /// already or the queue is full. The place is given back when dropped,
    /// so a replication that panics or is aborted does not keep it: kept,
    /// the node would never be queued again, and `MAX_WELCOME_QUEUE` such
    /// places would leave every node met afterwards to the republication.
    fn take_place(self: &Arc<Self>, node: &Node) -> Option<Place> {
        if self.welcome_in_flight.contains_key(&node.id) {
            return None;
        }
        if self.welcome_in_flight.len() >= MAX_WELCOME_QUEUE {
            log::debug!(
                "Replication queue full: {} gets its records from the next republication",
                node
            );
            return None;
        }
        if self.welcome_in_flight.insert(node.id, ()).is_some() {
            return None;
        }
        Some(Place {
            protocol: Arc::clone(self),
            id: node.id,
        })
    }

    /// A lookup of this node's own id is over, from at least one contact
    /// that answered (`Server::bootstrap`, or the maintenance tick once a
    /// contact answers): its table now holds the nodes closest to it, and
    /// the nodes it meets from now on are sent the records they should hold.
    pub(crate) fn note_joined(&self) {
        if !self.joined.swap(true, Ordering::AcqRel) {
            log::info!("Joined the network: new nodes are sent the records they should hold");
        }
    }

    /// Whether new nodes are sent the records they should hold
    /// (`note_joined`).
    pub(crate) fn has_joined(&self) -> bool {
        self.joined.load(Ordering::Acquire)
    }

    /// Send a node that just joined or just came back the records it should
    /// hold according to this node's routing table.
    async fn replicate_to(self: &Arc<Self>, node: &Node) {
        log::info!("Discovered or returning node: {}", node);

        // Compact the list in place. No record bytes are needed to choose
        // a recipient, and later sends may need a newer position.
        let mut keys = self.storage.replication_keys(0);
        let mut selected = 0;
        for start in (0..keys.len()).step_by(WELCOME_SCAN_CHUNK) {
            // One read lock per chunk, so that a node making contact meanwhile
            // does not wait for the whole scan to enter the routing table.
            let router = self.router.read().await;
            for i in start..(start + WELCOME_SCAN_CHUNK).min(keys.len()) {
                let key = keys[i];
                let key_node = Node::from_id(key);

                let neighbors = router.find_neighbors(&key_node, Some(node));

                if should_replicate(&self.source_node, node, &key_node, &neighbors, self.ksize) {
                    keys[selected] = key;
                    selected += 1;
                }
            }
        }

        keys.truncate(selected);
        stream::iter(keys)
            .for_each_concurrent(REPLICATION_CONCURRENCY, |key| async move {
                if let Some(value) = self.storage.current_due(&key, 0).await {
                    self.call_store_rpc(node, key, value).await;
                }
            })
            .await;
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::Duration;

    use tokio::net::UdpSocket;

    use crate::protocol::messages::{rpc_message_name, RpcMessage};
    use crate::protocol::test_support::*;
    use crate::protocol::transport::RPC_TIMEOUT;
    use crate::storage::{ForgetfulStorage, IStorage};

    use super::*;

    /// Hold the first four STOREs, then replace, renew and expire the three
    /// records still waiting. The next free slots must read the current bytes.
    #[tokio::test]
    async fn welcome_reads_each_record_when_a_send_slot_opens() {
        use crate::protocol::StoreStatus;
        use std::sync::atomic::AtomicU64;
        let now = Arc::new(AtomicU64::new(0));
        let clock = Arc::clone(&now);
        let store = Arc::new(ForgetfulStorage::in_memory(
            100,
            usize::MAX,
            Arc::new(move || clock.load(Ordering::Relaxed)),
        ));
        let mut waiting = (1..=7).map(|i| [i; ID_LEN]).collect::<Vec<_>>();
        for key in &waiting {
            store.set(key.to_vec(), b"six".to_vec());
        }
        let holder = test_protocol_with_storage(
            Arc::new(TestHandler::new(true, true)),
            false,
            Arc::clone(&store),
        )
        .await;
        serve(&holder);
        let (socket, peer) = raw_peer([9; ID_LEN]).await;
        let run = holder.replicate_to(&peer);
        tokio::pin!(run);
        let mut first = vec![];
        for _ in 0..REPLICATION_CONCURRENCY {
            let (frame, from) = tokio::select! {
                _ = &mut run => panic!("missing STORE"),
                frame = read_frame(&socket) => frame,
            };
            let RpcMessage::Store { key, .. } = frame.message else {
                panic!("expected STORE")
            };
            assert!(waiting.contains(&key));
            waiting.retain(|other| *other != key);
            first.push((frame.msg_id, from));
        }
        assert_eq!(holder.pending.lock().await.len(), 4);
        now.store(50_000, Ordering::Relaxed);
        store.set(waiting[0].to_vec(), b"seven".to_vec());
        store.set(waiting[1].to_vec(), b"six".to_vec());
        now.store(100_000, Ordering::Relaxed);
        let ack = RpcMessage::StoreResult {
            status: StoreStatus::Stored,
        };
        for (id, from) in first {
            send_raw(&socket, from, id, false, ack.clone()).await;
        }
        let mut sent = HashSet::new();
        loop {
            tokio::select! {
                _ = &mut run => break,
                frame = read_frame(&socket) => {
                    let (frame, from) = frame;
                    let RpcMessage::Store { key, value, .. } = frame.message else {
                        panic!("expected STORE")
                    };
                    assert!(sent.insert((key, value)));
                    send_raw(&socket, from, frame.msg_id, false, ack.clone()).await;
                }
            }
        }
        assert_eq!(
            sent,
            HashSet::from([
                (waiting[0], b"seven".to_vec()),
                (waiting[1], b"six".to_vec())
            ])
        );
    }

    /// Key of the record used by the welcome tests. This node (`[1; ID_LEN]`)
    /// is at XOR distance 1 from it, closer than any `id_at_distance`.
    fn welcome_key() -> [u8; ID_LEN] {
        let mut key = [1; ID_LEN];
        key[ID_LEN - 1] = 0;
        key
    }

    fn id_at_distance(distance: u8) -> [u8; ID_LEN] {
        assert!(distance > 1);
        let mut id = welcome_key();
        id[ID_LEN - 1] = distance;
        id
    }

    #[test]
    fn welcome_matches_xor_placement_even_with_fewer_than_k_contacts() {
        let key = Node::from_id(welcome_key());
        let peers: Vec<_> = (2..=24).map(|d| Node::from_id(id_at_distance(d))).collect();
        for k in [1, 3, 5, 20] {
            for count in 0..=k {
                for (sender, recipient) in [(&peers[0], &peers[22]), (&peers[22], &peers[0])] {
                    let others = &peers[1..1 + count];
                    let mut candidates = others.to_vec();
                    candidates.push(recipient.clone());
                    let (_, selected) =
                        crate::node::select_responsible_nodes(sender, &key, candidates, k);
                    let closest = others
                        .iter()
                        .all(|p| sender.distance_to(&key) < p.distance_to(&key));
                    assert_eq!(
                        should_replicate(sender, recipient, &key, others, k),
                        closest && selected.contains(recipient),
                        "k={k}, contacts={count}, sender={:?}",
                        sender.id
                    );
                }
            }
        }
    }

    /// A node that holds the record of `welcome_key`, serving.
    async fn node_with_record() -> Arc<AuthKademliaProtocol> {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        protocol
            .storage
            .set(welcome_key().to_vec(), b"record".to_vec());
        serve(&protocol);
        protocol
    }

    /// With the sender at distance one and a contact at distance 22,
    /// either candidate beats the farthest of the 20 other contacts.
    /// Only the first belongs in the 20 closest including the sender.
    #[tokio::test]
    async fn welcome_sends_to_rank_twenty_but_not_twenty_one() {
        let protocol = node_with_record().await;
        let (twentieth, inside) = raw_peer(id_at_distance(20)).await;
        let (twenty_first, outside) = raw_peer(id_at_distance(21)).await;
        {
            let mut router = protocol.router.write().await;
            for d in (2..=19).chain([22]) {
                router.add_contact(Node::from_id(id_at_distance(d)));
            }
            router.add_contact(inside.clone());
            router.add_contact(outside.clone());
            for peer in [&inside, &outside] {
                let contacts = router.find_neighbors(&Node::from_id(welcome_key()), Some(peer));
                assert_eq!(contacts.len(), 20);
                assert_eq!(contacts.last().unwrap().id, id_at_distance(22));
            }
        }

        let ack = async {
            let (frame, from) = read_frame(&twentieth).await;
            assert!(matches!(frame.message, RpcMessage::Store { key, .. } if key == welcome_key()));
            let reply = RpcMessage::StoreResult {
                status: crate::protocol::StoreStatus::Stored,
            };
            send_raw(&twentieth, from, frame.msg_id, false, reply).await;
        };
        tokio::join!(protocol.replicate_to(&inside), ack);
        tokio::select! {
            _ = protocol.replicate_to(&outside) => {}
            _ = read_frame(&twenty_first) => panic!("sent a record to the 21st node"),
        }
    }

    /// A peer at `distance` from the key makes contact and is sent the record,
    /// which it never acknowledges: sending it records lasts until the RPC
    /// timeout.
    async fn start_slow_replication(
        protocol: &Arc<AuthKademliaProtocol>,
        distance: u8,
    ) -> UdpSocket {
        let (peer, contact) = raw_peer(id_at_distance(distance)).await;
        let to = protocol.socket.local_addr().unwrap();
        send_raw(
            &peer,
            to,
            1,
            true,
            RpcMessage::Ping {
                sender_id: contact.id,
            },
        )
        .await;
        let (store, _) = read_frame_of_kind(&peer, true).await;
        assert!(matches!(store.message, RpcMessage::Store { .. }));
        peer
    }

    /// A peer at `distance` from the key pings `protocol` and gets its Pong.
    async fn meet(protocol: &Arc<AuthKademliaProtocol>, distance: u8) -> (UdpSocket, Node) {
        let (peer, contact) = raw_peer(id_at_distance(distance)).await;
        let to = protocol.socket.local_addr().unwrap();
        send_raw(
            &peer,
            to,
            1,
            true,
            RpcMessage::Ping {
                sender_id: contact.id,
            },
        )
        .await;
        let (pong, _) = read_frame(&peer).await;
        assert!(matches!(pong.message, RpcMessage::Pong { .. }));
        (peer, contact)
    }

    /// Nodes that make contact while this node is sending records to another
    /// one all enter its routing table at once (Kademlia §2.2).
    #[tokio::test]
    async fn nodes_met_during_a_replication_enter_the_table_at_once() {
        let protocol = node_with_record().await;
        let _slow = start_slow_replication(&protocol, 0x40).await;

        let mut met = Vec::new();
        for distance in [0x10, 0x20, 0x30, 0x50] {
            met.push(meet(&protocol, distance).await);
        }

        let router = protocol.router.read().await;
        for (_, contact) in &met {
            assert!(
                router.get_contact(&contact.id).is_some(),
                "{} is not in the routing table",
                contact
            );
        }
    }

    /// A node met while this node is sending records to another one still
    /// receives the records it should hold, once that replication is over
    /// (Kademlia §2.5).
    #[tokio::test]
    async fn a_node_met_during_a_replication_still_receives_its_records() {
        let protocol = node_with_record().await;
        let _slow = start_slow_replication(&protocol, 0x40).await;

        // Closer to the key than the slow peer, so the record is due to it.
        let (peer, _) = meet(&protocol, 0x10).await;
        let store = loop {
            let (frame, _) = try_read_frame(&peer, RPC_TIMEOUT * 2)
                .await
                .expect("the record never arrived");
            if frame.is_request {
                break frame;
            }
        };
        match store.message {
            RpcMessage::Store { key, value, .. } => {
                assert_eq!(key, welcome_key());
                assert_eq!(value, b"record");
            }
            other => panic!("expected a Store, got {}", rpc_message_name(&other)),
        }
    }

    /// A node that starts with records, as one restarted from its data
    /// directory, sends them to no node it meets until it has looked up its
    /// own id: with a sparse table it takes itself for one of the closest
    /// nodes to any key. The nodes it meets still enter its table.
    #[tokio::test]
    async fn a_node_that_starts_with_records_sends_them_only_once_it_has_joined() {
        let storage = Arc::new(ForgetfulStorage::new(-1));
        storage.set(welcome_key().to_vec(), b"record".to_vec());
        let protocol =
            test_protocol_with_storage(Arc::new(TestHandler::new(true, true)), false, storage)
                .await;
        serve(&protocol);

        let (early, contact) = meet(&protocol, 0x20).await;
        assert!(
            try_read_frame(&early, Duration::from_millis(500))
                .await
                .is_none(),
            "a node met before joining was sent something"
        );
        assert!(protocol
            .router
            .read()
            .await
            .get_contact(&contact.id)
            .is_some());

        protocol.note_joined();
        // Closer to the key than the node met before, so the record is due to it.
        let (late, contact) = raw_peer(id_at_distance(0x10)).await;
        let to = protocol.socket.local_addr().unwrap();
        send_raw(
            &late,
            to,
            1,
            true,
            RpcMessage::Ping {
                sender_id: contact.id,
            },
        )
        .await;
        let (store, _) = read_frame_of_kind(&late, true).await;
        assert!(matches!(store.message, RpcMessage::Store { .. }));
    }

    /// Nodes met while a replication is under way wait for their records in
    /// a queue, up to its bound; beyond it they are not queued.
    #[tokio::test]
    async fn nodes_met_in_a_flood_wait_in_a_bounded_queue() {
        let protocol = node_with_record().await;
        let _slow = start_slow_replication(&protocol, 0x40).await;

        let (flood, _) = raw_peer([0; ID_LEN]).await;
        let to = protocol.socket.local_addr().unwrap();
        for i in 0..(MAX_WELCOME_QUEUE + 50) as u32 {
            let mut id = [0xAA; ID_LEN];
            id[..4].copy_from_slice(&i.to_be_bytes());
            send_raw(&flood, to, i, true, RpcMessage::Ping { sender_id: id }).await;
            read_frame_of_kind(&flood, false).await;
        }

        // The slow replication is still under way: the queue is full.
        assert_eq!(protocol.welcome_in_flight.len(), MAX_WELCOME_QUEUE);
    }

    /// A replication that panics gives its node's place in the queue back:
    /// the node can be queued again, and such places cannot fill the queue.
    #[tokio::test]
    async fn a_replication_that_panics_gives_its_place_back() {
        let protocol = test_protocol(Arc::new(TestHandler::new(true, true)), false).await;
        let node = Node::new([9; ID_LEN], Some("127.0.0.1".to_string()), Some(9300));
        let place = protocol.take_place(&node).expect("a free place");
        assert!(protocol.take_place(&node).is_none(), "one place per node");
        let replication = tokio::spawn(async move {
            let _place = place;
            panic!("a replication that fails");
        });
        assert!(replication.await.unwrap_err().is_panic());
        assert!(protocol.take_place(&node).is_some());
    }

    /// New nodes falling into a full bucket ping its oldest contact once at a
    /// time, not once each (Kademlia §2.2).
    #[tokio::test]
    async fn a_full_bucket_pings_its_oldest_contact_once_at_a_time() {
        // k = 2: two contacts fill the bucket away from this node's id. They
        // share their first 5 bits, a multiple of 5, so it does not split (§4.2).
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let protocol = Arc::new(
            AuthKademliaProtocol::new(
                Node::from_id([1; ID_LEN]),
                socket,
                Arc::new(ForgetfulStorage::new(-1)),
                crate::protocol::AuthKademliaConfig { ksize: 2, alpha: 3 },
                Arc::new(TestHandler::new(true, true)),
                None,
            )
            .expect("valid protocol configuration"),
        );
        serve(&protocol);
        let with_first_byte = |first: u8| {
            let mut id = [0; ID_LEN];
            id[0] = first;
            id
        };
        let (oldest, contact) = raw_peer(with_first_byte(0x80)).await;
        let (_other, other_contact) = raw_peer(with_first_byte(0x84)).await;
        protocol.router.write().await.add_contact(contact);
        protocol.router.write().await.add_contact(other_contact);

        let (newcomers, _) = raw_peer([0; ID_LEN]).await;
        let to = protocol.socket.local_addr().unwrap();
        for i in 1..=10u8 {
            let mut id = with_first_byte(0x86);
            id[ID_LEN - 1] = i;
            send_raw(
                &newcomers,
                to,
                i as u32,
                true,
                RpcMessage::Ping { sender_id: id },
            )
            .await;
            let (pong, _) = read_frame_of_kind(&newcomers, false).await;
            assert!(matches!(pong.message, RpcMessage::Pong { .. }));
        }

        let mut pings = HashSet::new();
        while let Some((frame, _)) = try_read_frame(&oldest, Duration::from_millis(1000)).await {
            if matches!(frame.message, RpcMessage::Ping { .. }) {
                pings.insert(frame.msg_id);
            }
        }
        assert_eq!(
            pings.len(),
            1,
            "the oldest contact was pinged {} times",
            pings.len()
        );
    }
}
