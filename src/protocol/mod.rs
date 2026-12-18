//! Kademlia protocol over UDP.
//!
//! `AuthKademliaProtocol` owns a node's socket, routing table and storage. This
//! file holds the struct, its constructor and its tasks; its methods are split
//! by what they do:
//! - `messages.rs`: the messages and their wire format;
//! - `transport.rs`: sending, resends, receiving and reassembly;
//! - `handlers.rs`: the answer to each request except STORE;
//! - `store_check.rs`: STORE and the network check of an empty replica;
//! - `client.rs`: the requests this node sends;
//! - `contacts.rs`: failing and returning contacts, refresh ids;
//! - `welcome.rs`: nodes met through a message, and their records;
//! - `sync.rs`: what a node that has just started asks its neighbours, and
//!   the lists they answer.

#[cfg(test)]
mod acceptance_tests;
mod client;
mod config;
pub use config::{AuthKademliaConfig, DEFAULT_ALPHA, DEFAULT_KSIZE, MIN_ALPHA};
mod contacts;
mod handlers;
mod messages;
mod republish;
mod store_check;
mod sync;
#[cfg(test)]
pub(crate) mod test_support;
mod transport;
mod welcome;

pub use handlers::FindValueResult;
pub use messages::{record_hash, RpcMessage, StoreStatus, WireNode, RECORD_HASH_LEN};
use transport::{PendingMap, RequestKey};
use welcome::WELCOME_CONCURRENCY;

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex, PoisonError};

use dashmap::DashMap;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tokio::task::JoinSet;

use crate::auth_handler::SignatureVerifierHandler;
use crate::counters::Counters;
use crate::fragmentation::ReassemblyMap;
use crate::node::Node;
use crate::retransmit::RoundTrips;
use crate::routing::RoutingTable;
use crate::signature_cache::SignatureCache;
use crate::storage::ForgetfulStorage;
use crate::utils::ID_LEN;

pub struct AuthKademliaProtocol {
    pub router: Arc<RwLock<RoutingTable>>,
    pub storage: Arc<ForgetfulStorage>,
    pub source_node: Node,
    pub socket: Arc<UdpSocket>,
    pub signature_handler: Arc<dyn SignatureVerifierHandler>,
    /// Lookup parameters, for the lookups this node makes on its own.
    ksize: usize,
    alpha: usize,
    /// Record handlers that may wait for a lookup or disk (`MAX_STORE_LOOKUPS`).
    store_lookups: Arc<AtomicUsize>,
    /// Persistent reads can wait for a write. Bound these tasks separately
    /// so a wave of STOREs cannot consume all the read permits.
    disk_reads: Arc<Semaphore>,
    /// Shared with `Server` so a verification result cached in one layer is
    /// immediately reused by the other. `None` when the cache is disabled.
    sig_cache: Option<Arc<SignatureCache>>,
    /// False while this node holds records from before it started listening
    /// and has not finished a lookup of its own id (`note_joined`): its
    /// table is still sparse, so it would take itself for one of the closest
    /// nodes to keys it is far from, and send records, possibly superseded
    /// while it was down, to nodes outside the `k` closest, which keep them.
    /// The nodes it meets meanwhile enter its table but are sent nothing.
    joined: AtomicBool,
    /// Set once this node has started asking its neighbours for the records
    /// it should hold, after a lookup of its own id (`start_synchronization`):
    /// once per `listen`.
    sync_started: AtomicBool,
    #[cfg(feature = "testbed")]
    sync_trace: StdMutex<sync::SyncTrace>,
    /// Set while this node builds a page of keys for a neighbour that asked
    /// (`rpc_list_keys`): one at a time.
    building_page: AtomicBool,
    /// Nodes waiting for, or receiving, the records they should hold.
    welcome_in_flight: DashMap<[u8; ID_LEN], ()>,
    /// Bounds whole-storage scans caused by newly discovered peers.
    welcome_permits: Arc<Semaphore>,
    /// Oldest contacts of full buckets being pinged (Kademlia §2.2).
    oldest_pings_in_flight: DashMap<[u8; ID_LEN], ()>,
    pending: PendingMap,
    /// Round trips to the peers this node asks, to know when a request or
    /// its answer was lost.
    round_trips: RoundTrips,
    /// Requests carrying a record being handled (`InProgress`).
    requests_in_progress: Arc<DashMap<RequestKey, ()>>,
    /// What this node sent (feature `counters`; empty without it).
    counters: Counters,
    /// Starts from a random value, not 0, so that after `stop` and `listen` a
    /// fragment meant for the old protocol does not match a message of the
    /// new one. Message ids are drawn at random for each request
    /// (`next_id`, `fresh_id`).
    next_frag_id: AtomicU32,
    reassembly: ReassemblyMap,
    /// Every task that keeps this protocol and its socket alive. `None` once
    /// the node has stopped, so no task can start during or after shutdown.
    tasks: StdMutex<Option<JoinSet<()>>>,
    /// Bootstrap addresses, kept so that an isolated node can rejoin.
    seeds: StdMutex<Vec<(String, u16)>>,
    /// Bootstraps running (`Server::bootstrap`): each ends the join itself
    /// when a seed answers, so the maintenance tick leaves the join to it.
    bootstraps: AtomicUsize,
    /// Wake application reads waiting for a route during a background join.
    pub(crate) contact_added: tokio::sync::Notify,
    /// Testbed only: how this node lies in `FindHash` (`set_lying`, a `Lie`
    /// as a number). Not in any other build.
    #[cfg(feature = "testbed")]
    lie: std::sync::atomic::AtomicU8,
}

/// Testbed only: how a node answers `FindHash` (`AuthKademliaProtocol::set_lying`).
#[cfg(feature = "testbed")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lie {
    /// The position and hash of the record it holds, as every node.
    Honest = 0,
    /// A position far ahead and a made-up hash, for any key, with no record
    /// to show for it.
    LaterVersion = 1,
    /// Position 0 and a made-up hash, for any key, with no record to show
    /// for it.
    OtherVersionZero = 2,
    /// Honest in `FindHash`; in `ListKeys`, the keys it holds at a position
    /// far ahead under made-up hashes, then made-up keys, page after page,
    /// always saying more follow, with no record to show for any of them.
    MadeUpKeys = 3,
}

impl AuthKademliaProtocol {
    pub fn new(
        source_node: Node,
        socket: Arc<UdpSocket>,
        storage: Arc<ForgetfulStorage>,
        config: AuthKademliaConfig,
        signature_handler: Arc<dyn SignatureVerifierHandler>,
        sig_cache: Option<Arc<SignatureCache>>,
    ) -> std::io::Result<Self> {
        config.validate()?;
        let AuthKademliaConfig { ksize, alpha } = config;
        let router = RoutingTable::new(source_node.clone(), ksize);
        let joined = AtomicBool::new(storage.is_empty());
        Ok(Self {
            router: Arc::new(RwLock::new(router)),
            storage,
            source_node,
            socket,
            signature_handler,
            ksize,
            alpha,
            store_lookups: Arc::new(AtomicUsize::new(0)),
            disk_reads: Arc::new(Semaphore::new(256)),
            sig_cache,
            joined,
            sync_started: AtomicBool::new(false),
            #[cfg(feature = "testbed")]
            sync_trace: StdMutex::default(),
            building_page: AtomicBool::new(false),
            welcome_in_flight: DashMap::new(),
            welcome_permits: Arc::new(Semaphore::new(WELCOME_CONCURRENCY)),
            oldest_pings_in_flight: DashMap::new(),
            pending: Arc::new(Mutex::new(HashMap::new())),
            round_trips: RoundTrips::default(),
            requests_in_progress: Arc::new(DashMap::new()),
            counters: Counters::default(),
            next_frag_id: AtomicU32::new(rand::random()),
            reassembly: ReassemblyMap::default(),
            tasks: StdMutex::new(Some(JoinSet::new())),
            seeds: StdMutex::new(Vec::new()),
            bootstraps: AtomicUsize::new(0),
            contact_added: tokio::sync::Notify::new(),
            #[cfg(feature = "testbed")]
            lie: std::sync::atomic::AtomicU8::new(Lie::Honest as u8),
        })
    }

    /// Run `task` until it finishes or the node stops. Finished tasks are
    /// reaped here so the set stays bounded by the tasks actually running.
    pub(crate) fn spawn_task<F>(&self, task: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut tasks = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tasks) = tasks.as_mut() {
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
    }

    pub(crate) fn remember_seeds(&self, addrs: &[(String, u16)]) {
        let mut seeds = self.seeds.lock().unwrap_or_else(PoisonError::into_inner);
        for addr in addrs {
            if !seeds.contains(addr) {
                seeds.push(addr.clone());
            }
        }
    }

    pub(crate) fn seeds(&self) -> Vec<(String, u16)> {
        self.seeds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Count a bootstrap as running until the guard returned is dropped,
    /// also when the bootstrap is cancelled.
    pub(crate) fn start_bootstrap(&self) -> Bootstrapping<'_> {
        self.bootstraps.fetch_add(1, Ordering::AcqRel);
        Bootstrapping(&self.bootstraps)
    }

    /// Whether a bootstrap is running.
    pub(crate) fn is_bootstrapping(&self) -> bool {
        self.bootstraps.load(Ordering::Acquire) > 0
    }

    fn take_tasks(&self) -> Option<JoinSet<()>> {
        self.tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Cancel every task and wait until each one has released the protocol.
    pub(crate) async fn shutdown_tasks(&self) {
        if let Some(mut tasks) = self.take_tasks() {
            tasks.shutdown().await;
        }
    }

    /// Cancel every task without waiting. Dropping a `JoinSet` aborts its tasks.
    pub(crate) fn abort_tasks(&self) {
        drop(self.take_tasks());
    }

    /// What this node has sent since it started (feature `counters`).
    #[cfg(feature = "counters")]
    pub fn counters(&self) -> crate::counters::CounterSnapshot {
        self.counters.snapshot()
    }

    /// The lookups this node ended and the most requests it had waiting at
    /// one time, since the last take, which this one starts again (feature
    /// `counters`). Taken under the lock of the requests waiting, which
    /// every new request takes to enter them.
    #[cfg(feature = "counters")]
    pub async fn take_lookups(&self) -> crate::counters::LookupLog {
        let pending = self.pending.lock().await;
        self.counters.take_lookups(pending.len())
    }

    /// Testbed and the crate's own tests only: this node never asks its
    /// neighbours for its records, as before the synchronization at start,
    /// so that a replica restarted empty stays empty until a STORE reaches
    /// it, and the check of an empty replica can be measured on it, or a
    /// test can tell a record pushed to it from one it pulled.
    #[cfg(any(test, feature = "testbed"))]
    pub fn skip_synchronization(&self) {
        self.sync_started.store(true, Ordering::Release);
    }

    /// Testbed only: from now on, answer every `FindHash`, for any key, with
    /// `lie`: a position far ahead, or position 0, under a made-up hash this
    /// node never serves, to measure what nodes that lie in `FindHash` can
    /// block; or answer `ListKeys` with keys it cannot show
    /// (`Lie::MadeUpKeys`), to measure what they can keep from a node that
    /// starts. Records are stored and served as usual.
    #[cfg(feature = "testbed")]
    pub fn set_lying(&self, lie: Lie) {
        self.lie.store(lie as u8, Ordering::Relaxed);
    }

    #[cfg(feature = "testbed")]
    pub(crate) fn lie(&self) -> Lie {
        match self.lie.load(Ordering::Relaxed) {
            1 => Lie::LaterVersion,
            2 => Lie::OtherVersionZero,
            3 => Lie::MadeUpKeys,
            _ => Lie::Honest,
        }
    }
}

/// A bootstrap running (`AuthKademliaProtocol::start_bootstrap`); dropped, it is
/// over.
pub(crate) struct Bootstrapping<'a>(&'a AtomicUsize);

impl Drop for Bootstrapping<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use super::test_support::{test_protocol, TestHandler};

    /// A node that listens again does not start from the same fragment ids, so
    /// a fragment sent to it before it stopped does not match a message of
    /// the new one. Message ids are drawn at random for each request.
    #[tokio::test]
    async fn a_new_protocol_does_not_start_from_the_same_ids() {
        let handler = Arc::new(TestHandler::new(true, true));
        let first = test_protocol(handler.clone(), false).await;
        let second = test_protocol(handler, false).await;
        assert_ne!(first.next_id(), second.next_id());
        assert_ne!(
            first.next_frag_id.load(Ordering::Relaxed),
            second.next_frag_id.load(Ordering::Relaxed)
        );
    }
}
