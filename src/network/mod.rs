//! The public API of a node: `Server`.
//!
//! This file holds the struct, its constructor, `listen`, `stop` and
//! `bootstrap`; its other methods are split by operation:
//! - `publish.rs`: SET of a record at any position, and its report;
//! - `read.rs`: GET;
//! - `repair.rs`: repair of a served record that failed the caller's check;
//! - `status_list.rs`: UPDATE of the Status List, signed by the issuer;
//! - `maintenance.rs`: refresh, republication, recovery, stats and saved state.

mod maintenance;
mod publish;
mod read;
mod repair;
mod status_list;

pub use maintenance::ServerStats;
pub use publish::{SetOutcome, SetRejection, SetReport};
use std::sync::Arc;

use read::read_quorum;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::error::TrySendError;

use crate::auth_handler::did::key_of_did;
use crate::auth_handler::{verify_record, SignatureVerifierHandler};
use crate::crawling::NodeSpiderCrawl;
use crate::node::Node;
use crate::protocol::KademliaProtocol;
use crate::signature_cache::SignatureCache;
use crate::storage::{ForgetfulStorage, DEFAULT_TTL};
use crate::utils::{digest, digest_bytes, ID_LEN, STATUS_LIST_KEY};

/// The smallest `alpha` a node listens with. A lookup asks an id at no more
/// than `alpha` addresses besides the one its routing table holds, and the
/// Status List quorum is a strict majority of `alpha`: with 1, one answer
/// decides both. 3 is Kademlia's value and the smallest one measured.
pub const MIN_ALPHA: usize = 3;

pub struct Server {
    pub ksize: usize,
    pub alpha: usize,
    pub storage: Arc<ForgetfulStorage>,
    pub node: Node,
    pub protocol: Option<Arc<KademliaProtocol>>,
    signature_handler: Arc<dyn SignatureVerifierHandler>,
    /// Shared with `KademliaProtocol` so a cache hit at the network layer
    /// (rpc_store) is visible at the API layer (get/set) and vice versa.
    /// `None` when the cache is disabled.
    sig_cache: Option<Arc<SignatureCache>>,
}

/// The DHT key of `name`: the decoded suffix of a DID, or the
/// fixed key of the Status List. `None` for any other text.
pub fn dht_key(name: &str) -> Option<[u8; ID_LEN]> {
    if name == STATUS_LIST_KEY {
        Some(digest(STATUS_LIST_KEY))
    } else {
        key_of_did(name)
    }
}

impl Server {
    /// Create a new server instance.
    ///
    /// - `signature_handler` — pluggable signature verification strategy.
    /// - `ksize`             — Kademlia k parameter (bucket size).
    /// - `alpha`             — lookup concurrency factor.
    /// - `node_id`           — reuse the device's 32-byte id after restart.
    ///                         `None` generates a new id per server. Each
    ///                         listen starts with an empty routing table.
    /// - `storage`           — custom storage; `None` uses the default TTL store.
    /// - `use_cache`         — enable the ML-DSA verification cache
    pub fn new(
        signature_handler: Arc<dyn SignatureVerifierHandler>,
        ksize: usize,
        alpha: usize,
        node_id: Option<[u8; ID_LEN]>,
        storage: Option<Arc<ForgetfulStorage>>,
        use_cache: bool,
    ) -> Self {
        let storage = storage.unwrap_or_else(|| Arc::new(ForgetfulStorage::new(DEFAULT_TTL)));

        let node = match node_id {
            Some(id) => Node::from_id(id),
            None => {
                use rand::RngCore;
                let mut b = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut b);
                Node::from_id(digest_bytes(&b))
            }
        };

        let sig_cache = use_cache.then(|| Arc::new(SignatureCache::new(4096)));

        Self {
            ksize,
            alpha,
            storage,
            node,
            protocol: None,
            signature_handler,
            sig_cache,
        }
    }

    /// Bind to `interface:port` and start the receive loop.
    ///
    /// Datagrams are round-robin dispatched to `available_parallelism()` workers,
    /// each backed by a dedicated `mpsc::channel(256)`. When all channels are
    /// full the receive loop blocks on the base worker rather than dropping.
    ///
    /// `AlreadyExists` while the server listens, before anything is bound:
    /// `stop` it first. A second protocol in its place left the first one's
    /// tasks running with their socket, beyond the reach of `stop` and drop.
    ///
    /// `InvalidInput` when `alpha` is below `MIN_ALPHA`, also before anything
    /// is bound.
    pub async fn listen(&mut self, port: u16, interface: &str) -> tokio::io::Result<()> {
        if self.protocol.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "already listening: stop the server first",
            ));
        }
        if self.alpha < MIN_ALPHA {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("alpha is {}, at least {} is needed", self.alpha, MIN_ALPHA),
            ));
        }
        let addr = format!("{}:{}", interface, port);
        let socket = Arc::new(UdpSocket::bind(&addr).await?);
        log::info!("Node {} listening on {}", self.node.long_id, addr);

        let protocol = Arc::new(KademliaProtocol::new(
            self.node.clone(),
            Arc::clone(&socket),
            Arc::clone(&self.storage),
            self.ksize,
            self.alpha,
            Arc::clone(&self.signature_handler),
            self.sig_cache.clone(),
        ));
        protocol
            .router
            .write()
            .await
            .set_min_lookup_contacts(read_quorum(self.alpha));
        self.protocol = Some(Arc::clone(&protocol));

        const WORKER_QUEUE_DEPTH: usize = 256;
        let num_workers = std::thread::available_parallelism()
            .map(|p| p.get())
            .unwrap_or(4);

        let mut senders = Vec::with_capacity(num_workers);
        for _ in 0..num_workers {
            let (tx, mut rx) =
                tokio::sync::mpsc::channel::<(Vec<u8>, std::net::SocketAddr)>(WORKER_QUEUE_DEPTH);
            senders.push(tx);
            let proto = Arc::clone(&protocol);
            protocol.spawn_task(async move {
                while let Some((data, peer)) = rx.recv().await {
                    proto.handle_datagram(data, peer).await;
                }
            });
        }

        protocol.spawn_task(async move {
            let mut buf = vec![0u8; 65_536];
            let mut idx = 0usize;
            'receive: loop {
                match socket.recv_from(&mut buf).await {
                    Ok((len, peer)) => {
                        let mut job = (buf[..len].to_vec(), peer);
                        let base = idx;
                        for i in 0..num_workers {
                            let w = (base + i) % num_workers;
                            match senders[w].try_send(job) {
                                Ok(()) => {
                                    idx = (w + 1) % num_workers;
                                    continue 'receive;
                                }
                                Err(TrySendError::Full(returned))
                                | Err(TrySendError::Closed(returned)) => {
                                    job = returned;
                                }
                            }
                        }
                        let w = base % num_workers;
                        let _ = senders[w].send(job).await;
                        idx = (w + 1) % num_workers;
                    }
                    Err(e) => log::error!("UDP recv error: {}", e),
                }
            }
        });

        self.schedule_refresh();
        self.schedule_republish();
        self.schedule_maintenance();
        self.schedule_stats_log();
        self.schedule_flush();
        Ok(())
    }

    /// Notify neighbours of departure, cancel all background tasks and wait
    /// for them to end, drain admitted writes, flush pending renewals,
    /// and release the socket. Stored records are kept, and `listen` may be
    /// called again. The socket stays bound if the caller still holds a
    /// clone of `protocol`. The renewals are written once no task runs:
    /// until then the node still answers STOREs, and a renewal it
    /// acknowledged after the write stayed in memory only.
    pub async fn stop(&mut self) {
        let Some(proto) = self.protocol.take() else {
            return;
        };
        let neighbors = proto.router.read().await.find_neighbors(&self.node, None);
        log::info!("Notifying {} neighbours of departure", neighbors.len());
        futures::future::join_all(
            neighbors
                .iter()
                .map(|neighbor| proto.call_leave_rpc(neighbor)),
        )
        .await;
        proto.shutdown_tasks().await;
        self.storage.drain_writes().await;
        let storage = Arc::clone(&self.storage);
        if let Err(error) = tokio::task::spawn_blocking(move || storage.flush_renewals()).await {
            log::error!("stop: the renewals were not written: {error}");
        }
    }

    /// Ping each address in `addrs`, then run a `NodeSpiderCrawl` of this
    /// node's own id to populate the routing table. Returns the k-closest
    /// nodes discovered. Once that lookup is over, from at least one address
    /// that answered, the node looks up a random id in each bucket further
    /// away than its closest neighbour, as a Kademlia join ends (§2.3); then a
    /// node that started with records sends new nodes the records they should
    /// hold (`KademliaProtocol::note_joined`), and the node asks some of the
    /// closest ones for the records it should hold itself
    /// (`KademliaProtocol::start_synchronization`).
    pub async fn bootstrap(&self, addrs: Vec<(String, u16)>) -> Vec<Node> {
        log::debug!("Bootstrapping with {} initial contacts", addrs.len());
        let _running = self.protocol.as_ref().map(|proto| {
            proto.remember_seeds(&addrs);
            proto.start_bootstrap()
        });
        let mut futs = vec![];
        for addr in addrs {
            futs.push(self.bootstrap_node(addr));
        }
        let nodes: Vec<Node> = futures::future::join_all(futs)
            .await
            .into_iter()
            .flatten()
            .collect();

        match &self.protocol {
            Some(proto) => {
                let reached = !nodes.is_empty();
                let closest = NodeSpiderCrawl::new(
                    Arc::clone(proto),
                    self.node.clone(),
                    nodes,
                    self.ksize,
                    self.alpha,
                )
                .find()
                .await;
                if reached {
                    maintenance::finish_join(proto, &closest, self.ksize, self.alpha).await;
                }
                closest
            }
            None => vec![],
        }
    }

    async fn bootstrap_node(&self, addr: (String, u16)) -> Option<Node> {
        let proto = self.protocol.as_ref()?;
        let (ok, id_bytes) = proto.call_ping_addr(&addr).await;
        if !ok || id_bytes.len() != ID_LEN {
            return None;
        }
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&id_bytes);
        Some(Node::new(id, Some(addr.0), Some(addr.1)))
    }

    /// Verify `value` for `key` (`auth_handler::verify_record`).
    async fn verify_value(&self, key: &str, value: &[u8]) -> bool {
        let Some(dkey) = dht_key(key) else {
            return false;
        };
        verify_record(
            &self.signature_handler,
            self.sig_cache.as_deref(),
            &dkey,
            value,
        )
        .await
    }

    /// Return the addresses of known neighbours suitable for bootstrapping.
    pub async fn bootstrappable_neighbors(&self) -> Vec<(String, u16)> {
        match &self.protocol {
            Some(proto) => proto
                .router
                .read()
                .await
                .find_neighbors(&self.node, None)
                .into_iter()
                .filter_map(|n| n.address())
                .collect(),
            None => vec![],
        }
    }
}

impl Drop for Server {
    /// Background tasks own the protocol and its socket, so they must not
    /// outlive the server. Unlike `stop`, this sends no `Leave` and does not
    /// wait, so the socket closes shortly after the tasks are cancelled.
    fn drop(&mut self) {
        if let Some(proto) = &self.protocol {
            proto.abort_tasks();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use super::*;
    use crate::auth_handler::DIDSignatureVerifierHandler;
    use crate::durable::test_dir::TestDir;
    use crate::storage::IStorage;

    /// A task of the node renews a held record, as a worker answering
    /// STOREs of its exact bytes does, while `stop` waits for the routing
    /// table to notify the neighbours: once `stop` returns, no renewal is
    /// left to write. Each renewal reads a later time, so it is one the
    /// file of renewals must hold.
    #[test]
    fn a_renewal_made_while_the_node_stops_is_written_by_stop() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let dir = TestDir::new();
            let time = Arc::new(AtomicU64::new(1_700_000_000_000));
            let read = Arc::clone(&time);
            let storage = Arc::new(
                ForgetfulStorage::open(
                    dir.path().to_path_buf(),
                    DEFAULT_TTL,
                    1 << 20,
                    Arc::new(move || read.load(Ordering::Relaxed)),
                )
                .expect("data dir"),
            );
            let handler = Arc::new(DIDSignatureVerifierHandler::new(Path::new("unused")));
            let mut node = Server::new(
                handler,
                20,
                3,
                Some([1; ID_LEN]),
                Some(Arc::clone(&storage)),
                false,
            );
            node.listen(16071, "127.0.0.1").await.expect("listen");
            storage.set(b"k".to_vec(), b"record".to_vec());
            let proto = node.protocol.clone().expect("listening");
            let renewing = Arc::clone(&storage);
            proto.spawn_task(async move {
                loop {
                    time.fetch_add(1, Ordering::Relaxed);
                    renewing.set(b"k".to_vec(), b"record".to_vec());
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });

            let router = proto.router.write().await;
            let stopping = tokio::spawn(async move {
                node.stop().await;
                node
            });
            // Wherever `stop` writes the renewals, the task renews again
            // before the routing table lets it go on.
            let renewals = dir.path().join("renewals");
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                while !renewals.exists() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(router);
            let node = stopping.await.expect("stop");

            assert_eq!(storage.flush_renewals(), 0);
            drop((node, proto));
        });
    }

    /// A replica restarted from its data directory, holding a record, joins
    /// through a seed far from the key: it sends the seed nothing, since it
    /// had not joined when it met it. Once it has joined, a node close to
    /// the key joins through it and receives the record. Neither of the two
    /// asks for records itself, so what reaches them was pushed (Kademlia,
    /// section 2.5): the whole path of a restarted replica, from its files
    /// to the end of its join and the push. With the joiner pulling, as in
    /// `tests/persistence_tests.rs`, its own synchronization brings the
    /// record whether or not the replica pushes it.
    #[test]
    fn a_restarted_replica_pushes_its_records_once_its_bootstrap_has_joined() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let owner = crate::auth_handler::test_tree::TreeOwner::new(7);
            let record = owner.record(0, None);
            let near = |distance: u8| {
                let mut id = owner.key;
                id[ID_LEN - 1] ^= distance;
                id
            };
            let mut far = owner.key;
            far[0] ^= 0x80;
            let dir = TestDir::new();
            ForgetfulStorage::persistent(dir.path(), DEFAULT_TTL, 1 << 20)
                .expect("data dir")
                .set(owner.key.to_vec(), record.clone());

            let start = |id: [u8; ID_LEN], storage: Option<Arc<ForgetfulStorage>>, port: u16| async move {
                let handler = Arc::new(DIDSignatureVerifierHandler::new(Path::new("unused")));
                let mut node = Server::new(handler, 20, 3, Some(id), storage, false);
                node.listen(port, "127.0.0.1").await.expect("listen");
                assert!(node.skip_synchronization());
                node
            };
            let seed = start(far, None, 16076).await;
            let restarted = Arc::new(
                ForgetfulStorage::persistent(dir.path(), DEFAULT_TTL, 1 << 20).expect("data dir"),
            );
            let replica = start(near(0x01), Some(restarted), 16077).await;
            assert!(!replica
                .bootstrap(vec![("127.0.0.1".to_string(), 16076)])
                .await
                .is_empty());

            let joiner = start(near(0x10), None, 16078).await;
            assert!(!joiner
                .bootstrap(vec![("127.0.0.1".to_string(), 16077)])
                .await
                .is_empty());
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while joiner.storage.get(&owner.key).is_none() && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(joiner.storage.get(&owner.key), Some(record));
            assert_eq!(seed.storage.get(&owner.key), None, "the seed was sent the record");
        });
    }

    /// A second `listen` while the first runs is refused before it binds:
    /// it replaced the protocol the server holds, and the first one's tasks
    /// kept running with its socket after `stop` and after the server was
    /// dropped. The first keeps listening, and `stop` releases its port.
    #[test]
    fn a_second_listen_while_listening_is_refused() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let handler = Arc::new(DIDSignatureVerifierHandler::new(Path::new("unused")));
            let mut node = Server::new(handler, 20, 3, Some([2; ID_LEN]), None, false);
            node.listen(16072, "127.0.0.1").await.expect("listen");

            let second = node.listen(16073, "127.0.0.1").await;
            assert_eq!(
                second.err().map(|error| error.kind()),
                Some(std::io::ErrorKind::AlreadyExists)
            );
            assert!(std::net::UdpSocket::bind("127.0.0.1:16073").is_ok());
            assert!(node.protocol.is_some());

            node.stop().await;
            assert!(std::net::UdpSocket::bind("127.0.0.1:16072").is_ok());
        });
    }

    /// A node with `alpha` below 3 does not start, and binds nothing; with 3
    /// it listens.
    #[test]
    fn listen_refuses_an_alpha_below_three() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let handler = Arc::new(DIDSignatureVerifierHandler::new(Path::new("unused")));
            for alpha in 0..MIN_ALPHA {
                let mut node = Server::new(handler.clone(), 20, alpha, None, None, false);
                let refused = node.listen(16092, "127.0.0.1").await;
                assert_eq!(
                    refused.err().map(|error| error.kind()),
                    Some(std::io::ErrorKind::InvalidInput),
                    "alpha {alpha}"
                );
                assert!(node.protocol.is_none());
                assert!(std::net::UdpSocket::bind("127.0.0.1:16092").is_ok());
            }

            let mut node = Server::new(handler, 20, MIN_ALPHA, None, None, false);
            node.listen(16092, "127.0.0.1").await.expect("listen");
            node.stop().await;
        });
    }
}
