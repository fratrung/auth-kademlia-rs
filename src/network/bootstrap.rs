//! The same join runs inline or as a task owned by this listen.
use std::io;
use std::sync::Arc;
use tokio::sync::watch;

use super::{maintenance, AuthKademliaProtocol, Node, Server, ID_LEN};
use crate::crawling::NodeSpiderCrawl;

impl Server {
    /// Ping each address in `addrs`, then run a `NodeSpiderCrawl` of this
    /// node's own id to populate the routing table. Returns the k-closest
    /// nodes discovered. Once that lookup is over, from at least one address
    /// that answered, the node looks up a random id in each bucket further
    /// away than its closest neighbour, as a Kademlia join ends (§2.3); then a
    /// node that started with records sends new nodes the records they should
    /// hold (`AuthKademliaProtocol::note_joined`), and the node asks some of the
    /// closest ones for the records it should hold itself
    /// (`AuthKademliaProtocol::start_synchronization`).
    pub async fn bootstrap(&self, addrs: Vec<(String, u16)>) -> Vec<Node> {
        let Some(proto) = &self.protocol else {
            return vec![];
        };
        join(proto, addrs, self.ksize, self.alpha).await
    }

    /// Start a join and return immediately. DID GETs can use the first live
    /// contact. Call wait_bootstrap before work that needs the completed join.
    pub fn bootstrap_background(&mut self, addrs: Vec<(String, u16)>) -> io::Result<()> {
        let proto = self.protocol.as_ref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "listen before bootstrap")
        })?;
        if self.bootstrap_pending() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "bootstrap already running",
            ));
        }
        let (tx, rx) = watch::channel(None);
        self.background = Some(rx);
        let owner = Arc::clone(proto);
        let (k, alpha) = (self.ksize, self.alpha);
        proto.spawn_task(async move {
            let peers = join(&owner, addrs, k, alpha).await;
            tx.send_replace(Some(!peers.is_empty()));
        });
        Ok(())
    }

    /// Whether the background bootstrap of this listen is still running.
    pub fn bootstrap_pending(&self) -> bool {
        self.background
            .as_ref()
            .is_some_and(|rx| rx.has_changed().is_ok() && rx.borrow().is_none())
    }

    /// Whether the last background join of this listen found responding
    /// peers. False if no such join was started or its task was cancelled.
    /// This does not wait for synchronization or later maintenance retries.
    pub fn wait_bootstrap(&self) -> impl std::future::Future<Output = bool> + Send + 'static {
        let background = self.background.clone();
        async move {
            let Some(mut rx) = background else {
                return false;
            };
            let result = rx.wait_for(Option::is_some).await;
            result.is_ok_and(|v| *v == Some(true))
        }
    }
}

async fn join(
    proto: &Arc<AuthKademliaProtocol>,
    addrs: Vec<(String, u16)>,
    k: usize,
    alpha: usize,
) -> Vec<Node> {
    log::debug!("Bootstrapping with {} initial contacts", addrs.len());
    proto.remember_seeds(&addrs);
    let _running = proto.start_bootstrap();
    let seeds = addrs.into_iter().map(|addr| bootstrap_node(proto, addr));
    let nodes: Vec<Node> = futures::future::join_all(seeds)
        .await
        .into_iter()
        .flatten()
        .collect();
    let reached = !nodes.is_empty();
    let closest = NodeSpiderCrawl::new(
        Arc::clone(proto),
        proto.source_node.clone(),
        nodes,
        k,
        alpha,
    )
    .find()
    .await;
    if reached {
        maintenance::finish_join(proto, &closest, k, alpha).await;
    }
    closest
}

async fn bootstrap_node(proto: &AuthKademliaProtocol, addr: (String, u16)) -> Option<Node> {
    let (ok, id_bytes) = proto.call_ping_addr(&addr).await;
    if !ok || id_bytes.len() != ID_LEN {
        return None;
    }
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&id_bytes);
    Some(Node::new(id, Some(addr.0), Some(addr.1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_handler::{test_tree::TreeOwner, DIDSignatureVerifierHandler};
    use crate::storage::IStorage;
    use tokio::net::UdpSocket;
    use tokio::time::{timeout, Duration};

    const HOST: &str = "127.0.0.1";

    fn server(tag: u8) -> Server {
        Server::try_from(crate::network::ServerConfig {
            node_id: Some([tag; ID_LEN]),
            ..crate::network::ServerConfig::new(Arc::new(DIDSignatureVerifierHandler::new(
                "unused",
            )))
        })
        .expect("valid server configuration")
    }

    fn endpoint(socket: &UdpSocket) -> (String, u16) {
        (HOST.into(), socket.local_addr().unwrap().port())
    }

    #[tokio::test]
    async fn early_read_uses_a_live_seed_while_another_is_silent() {
        let owner = TreeOwner::new(42);
        let record = owner.record(0, None);
        let mut seed = server(1);
        seed.storage.set(owner.key.to_vec(), record.clone());
        seed.listen(0, HOST).await.unwrap();
        let addr = endpoint(&seed.protocol.as_ref().unwrap().socket);
        let silent = UdpSocket::bind((HOST, 0)).await.unwrap();
        let mut reader = server(2);
        reader.listen(0, HOST).await.unwrap();
        reader.skip_synchronization();
        reader
            .bootstrap_background(vec![addr, endpoint(&silent)])
            .unwrap();
        let read = timeout(Duration::from_secs(2), reader.get(&owner.did))
            .await
            .unwrap();
        assert_eq!(read, Some(record));
        assert!(reader.bootstrap_pending());
        assert_eq!(reader.storage.get(&owner.key), None);
        let cancelled = reader.wait_bootstrap();
        reader.stop().await;
        assert!(!cancelled.await);
        seed.stop().await;
    }

    #[tokio::test]
    async fn background_join_lifetime_and_multiple_observers() {
        let mut node = server(3);
        assert_eq!(
            node.bootstrap_background(vec![]).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
        node.listen(0, HOST).await.unwrap();
        let mut seed = server(4);
        seed.listen(0, HOST).await.unwrap();
        let addr = endpoint(&seed.protocol.as_ref().unwrap().socket);
        node.bootstrap_background(vec![addr]).unwrap();
        assert_eq!(
            node.bootstrap_background(vec![]).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        let a = node.wait_bootstrap();
        let b = node.wait_bootstrap();
        assert_eq!(tokio::join!(a, b), (true, true));
        assert!(!node.bootstrap_pending());
        assert!(node.wait_bootstrap().await);
        node.stop().await;
        node.listen(0, HOST).await.unwrap();
        assert!(!node.wait_bootstrap().await);
        node.bootstrap_background(vec![]).unwrap();
        assert!(!node.wait_bootstrap().await);
        node.stop().await;
        seed.stop().await;
    }

    #[tokio::test]
    async fn waiting_for_a_route_releases_the_slot_and_rechecks_storage() {
        let mut node = server(5);
        node.set_max_concurrent_gets(1).unwrap();
        node.listen(0, HOST).await.unwrap();
        let owner = TreeOwner::new(15);
        let record = owner.record(0, None);
        let (tx, rx) = watch::channel(None);
        node.background = Some(rx);
        let mut read = Box::pin(node.get(&owner.did));
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(node.get_slots.available_permits(), 1);
        node.storage.set(owner.key.to_vec(), record.clone());
        assert_eq!(node.get(&owner.did).await, Some(record.clone()));
        tx.send_replace(Some(false));
        assert_eq!(read.await, Some(record));
        node.stop().await;
    }

    #[tokio::test]
    async fn a_provisional_miss_releases_its_permit_then_retries() {
        let mut node = server(8);
        node.set_max_concurrent_gets(1).unwrap();
        node.listen(0, HOST).await.unwrap();
        node.skip_synchronization();
        let mut seed = server(9);
        seed.listen(0, HOST).await.unwrap();
        let addr = endpoint(&seed.protocol.as_ref().unwrap().socket);
        assert_eq!(node.bootstrap(vec![addr]).await.len(), 1);
        let owner = TreeOwner::new(29);
        let record = owner.record(0, None);

        // Hold the completion event until the first real UDP lookup has missed.
        let (tx, rx) = watch::channel(None);
        node.background = Some(rx);
        let mut read = Box::pin(node.get(&owner.did));
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(node.get_slots.available_permits(), 0);
        timeout(Duration::from_secs(2), async {
            while node.get_slots.available_permits() == 0 {
                tokio::select! {
                    _ = &mut read => panic!("a provisional miss escaped"),
                    _ = tokio::task::yield_now() => {}
                }
            }
        })
        .await
        .unwrap();
        seed.storage.set(owner.key.to_vec(), record.clone());
        tx.send_replace(Some(true));
        assert_eq!(read.await, Some(record));
        assert!(node.storage.get(&owner.key).is_none());
        node.stop().await;
        seed.stop().await;
    }

    #[tokio::test]
    async fn no_seed_unblocks_all_waiters_without_a_retry() {
        let mut node = server(10);
        node.set_max_concurrent_gets(1).unwrap();
        node.listen(0, HOST).await.unwrap();
        let socket = UdpSocket::bind((HOST, 0)).await.unwrap();
        let owner = TreeOwner::new(37);
        node.bootstrap_background(vec![endpoint(&socket)]).unwrap();
        let batch = futures::future::join_all((0..8).map(|_| node.get(&owner.did)));
        let results = timeout(Duration::from_secs(5), batch).await.unwrap();
        assert!(results.iter().all(Option::is_none));
        assert!(!node.wait_bootstrap().await);
        assert_eq!(node.get_slots.available_permits(), 1);
        node.stop().await;
    }

    #[tokio::test]
    async fn active_and_queued_cancellation_return_capacity() {
        let mut node = server(6);
        assert_eq!(node.get_slots.available_permits(), 4);
        assert!(node.set_max_concurrent_gets(0).is_err());
        assert!(node.set_max_concurrent_gets(usize::MAX).is_err());
        node.set_max_concurrent_gets(1).unwrap();
        node.listen(0, HOST).await.unwrap();
        let socket = UdpSocket::bind((HOST, 0)).await.unwrap();
        let (host, port) = endpoint(&socket);
        let peer = Node::new([7; ID_LEN], Some(host), Some(port));
        node.protocol
            .as_ref()
            .unwrap()
            .router
            .write()
            .await
            .add_contact(peer);
        let owner = TreeOwner::new(19);
        let mut first = Box::pin(node.get(&owner.did));
        assert!(futures::poll!(&mut first).is_pending());
        assert_eq!(node.get_slots.available_permits(), 0);
        let mut queued = Box::pin(node.get(&owner.did));
        assert!(futures::poll!(&mut queued).is_pending());
        drop(queued);
        drop(first);
        assert_eq!(node.get_slots.available_permits(), 1);
        node.stop().await;
    }
}
