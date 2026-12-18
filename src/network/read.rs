//! GET: the first copy that passes the DID binding and signature checks, or
//! for the Status List a quorum of identical copies.

use std::sync::Arc;

use crate::auth_handler::tree::tree_form;
use crate::crawling::ValueSpiderCrawl;
use crate::node::Node;
use crate::storage::{Remembered, Turn};
use crate::utils::{digest_bytes, ID_LEN, STATUS_LIST_KEY};

use super::{dht_key, Server};

/// Byte-identical responses a Status List GET needs, derived from `alpha`.
pub(super) fn read_quorum(alpha: usize) -> usize {
    alpha.max(1) / 2 + 1
}

impl Server {
    /// Set the per-server limit on active GETs. Excess callers wait in
    /// arrival order. Changing it needs exclusive access to the server.
    pub fn set_max_concurrent_gets(&mut self, limit: usize) -> std::io::Result<()> {
        super::config::validate_get_limit(limit)?;
        self.get_slots = tokio::sync::Semaphore::new(limit);
        Ok(())
    }

    /// Look up `key` in the DHT. A DID record comes from local storage if
    /// this node holds one, without asking the network, read from its file
    /// when it is held on disk beyond the storage budget; otherwise from the
    /// first remote record whose key is the tree's at its position and whose
    /// signature verifies. It is the owner's record, not necessarily its
    /// current position: the caller compares its key with the credential, and
    /// `repair` fetches the one the credential names. The Status List is read
    /// through a quorum. Returns `None` if no record is found or none passes
    /// verification. Also returns `None` if a local write of the key has
    /// not settled within one second. In that case no lookup runs.
    pub async fn get(&self, key: &str) -> Option<Vec<u8>> {
        log::info!("get({})", key);
        let dkey = dht_key(key)?;
        let is_status_list = key == STATUS_LIST_KEY;
        let mut retried = false;
        loop {
            let slot = self.get_slots.acquire().await.ok()?;
            // Repeat this check after any wait. A timed-out write must never
            // turn into a network miss, including on the second attempt.
            let (local_value, floor) = self.storage.current_served(&dkey, Turn::Wait).await?;
            if !is_status_list {
                if let Some(record) = local_value {
                    return self.verify_value(key, &record).await.then_some(record);
                }
            }

            let proto = self.protocol.as_ref()?;
            let provisional = !is_status_list && !retried && self.bootstrap_pending();
            if provisional {
                // Register before inspecting the table so the first contact
                // cannot race the transition to waiting.
                let contact = proto.contact_added.notified();
                if proto.router.read().await.live_contacts() == 0 {
                    drop(slot);
                    tokio::select! {
                        _ = contact => {},
                        _ = self.wait_bootstrap() => {},
                    }
                    continue;
                }
            }

            let result = self.remote_get(key, dkey, local_value, floor).await;
            if result.is_some() || !provisional {
                return result;
            }
            drop(slot);
            if !self.wait_bootstrap().await {
                return None;
            }
            retried = true;
        }
    }

    async fn remote_get(
        &self,
        key: &str,
        dkey: [u8; ID_LEN],
        local_value: Option<Vec<u8>>,
        floor: Option<Remembered>,
    ) -> Option<Vec<u8>> {
        let proto = self.protocol.as_ref()?;
        let is_status_list = key == STATUS_LIST_KEY;
        let nearest: Vec<Node> = proto
            .router
            .read()
            .await
            .find_neighbors(&Node::from_id(dkey), None);

        if nearest.is_empty() {
            log::warn!("get({}): no known neighbours", key);
            return None;
        }

        let crawl = ValueSpiderCrawl::new(
            Arc::clone(proto),
            Node::from_id(dkey),
            nearest,
            self.ksize,
            self.alpha,
        );

        if !is_status_list {
            // A position below one this node remembers is superseded, and
            // another record at it is refused by the SHA-256 remembered.
            return crawl
                .find_first_valid(|value| async move {
                    let above_floor = floor.is_none_or(|floor| {
                        tree_form(&dkey, &value)
                            .is_ok_and(|form| floor.accepts(form.seq, || digest_bytes(&value)))
                    });
                    (above_floor && self.verify_value(key, &value).await).then_some(value)
                })
                .await;
        }

        let initial_values = local_value.into_iter().collect::<Vec<_>>();
        let result = crawl
            .find_quorum(initial_values, read_quorum(self.alpha), self.alpha.max(1))
            .await;

        match result {
            Some(v) if self.verify_value(key, &v).await => Some(v),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::auth_handler::test_tree::TreeOwner;
    use crate::auth_handler::DIDSignatureVerifierHandler;
    use crate::storage::{ForgetfulStorage, IStorage, DEFAULT_MAX_STORAGE_BYTES};
    use crate::utils::ID_LEN;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_persistent_get_waits_for_the_rotation_and_stop_drains_it() {
        use crate::durable::test_dir::TestDir;
        let dir = TestDir::new();
        let store = Arc::new(
            ForgetfulStorage::persistent(dir.path(), -1, DEFAULT_MAX_STORAGE_BYTES).unwrap(),
        );
        let owner = TreeOwner::new(1);
        let v6 = owner.record(6, Some(b"5"));
        let v7 = owner.record(7, Some(&v6));
        store.set(owner.key.to_vec(), v6.clone());
        let mut node = Server::try_from(crate::network::ServerConfig {
            node_id: Some([1; ID_LEN]),
            storage: Some(store.clone()),
            ..crate::network::ServerConfig::new(Arc::new(DIDSignatureVerifierHandler::new(
                "unused",
            )))
        })
        .expect("valid server configuration");
        node.listen(0, "127.0.0.1").await.unwrap();
        assert_eq!(node.get(&owner.did).await, Some(v6.clone()));
        let (entered, release) = store.pause_write();
        let mut write = Box::pin(store.replace_async(&owner.key, &v6, v7.clone()));
        assert!(futures::poll!(&mut write).is_pending());
        entered.await.unwrap();
        drop(write);
        let mut read = Box::pin(node.get(&owner.did));
        assert!(futures::poll!(&mut read).is_pending());
        assert_eq!(read.await, None);
        let mut stop = Box::pin(node.stop());
        assert!(futures::poll!(&mut stop).is_pending());
        release.send(()).unwrap();
        stop.await;
        assert!(!store.writing(&owner.key));
        assert_eq!(node.get(&owner.did).await, Some(v7));
    }

    /// A reader whose 6 expired returns nothing for the 5 a node serves, and
    /// the 7 it serves next. Ports 16040-16041.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_get_returns_nothing_below_the_position_remembered() {
        let owner = TreeOwner::new(1);
        let v5 = owner.record(5, Some(b"4"));
        let v6 = owner.record(6, Some(&v5));
        let v7 = owner.record(7, Some(&v6));
        let time = Arc::new(AtomicU64::new(0));
        let now = Arc::clone(&time);
        let storage = ForgetfulStorage::in_memory(
            100,
            DEFAULT_MAX_STORAGE_BYTES,
            Arc::new(move || now.load(Ordering::Relaxed)),
        );
        storage.set(owner.key.to_vec(), v6);
        time.store(100_000, Ordering::Relaxed);

        let handler = Arc::new(DIDSignatureVerifierHandler::new("unused"));
        let mut reader = Server::try_from(crate::network::ServerConfig {
            node_id: Some([1; ID_LEN]),
            storage: Some(Arc::new(storage)),
            ..crate::network::ServerConfig::new(handler.clone())
        })
        .expect("valid server configuration");
        reader.listen(16040, "127.0.0.1").await.unwrap();
        let mut peer = Server::try_from(crate::network::ServerConfig {
            node_id: Some([2; ID_LEN]),
            ..crate::network::ServerConfig::new(handler)
        })
        .expect("valid server configuration");
        peer.listen(16041, "127.0.0.1").await.unwrap();
        assert!(!reader
            .bootstrap(vec![("127.0.0.1".to_string(), 16041)])
            .await
            .is_empty());

        peer.storage.set(owner.key.to_vec(), v5);
        assert_eq!(reader.get(&owner.did).await, None);
        peer.storage.set(owner.key.to_vec(), v7.clone());
        assert_eq!(reader.get(&owner.did).await, Some(v7));
        reader.stop().await;
        peer.stop().await;
    }
}
