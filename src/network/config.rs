//! Node construction and validation before opening a UDP socket.
use super::Server;
use crate::auth_handler::SignatureVerifierHandler;
use crate::node::Node;
use crate::protocol::AuthKademliaConfig;
use crate::signature_cache::SignatureCache;
use crate::storage::{ForgetfulStorage, DEFAULT_TTL};
use crate::utils::{digest_bytes, ID_LEN};
use std::{io, sync::Arc};
use tokio::sync::Semaphore;

/// Maximum concurrent application reads unless configured otherwise.
pub const DEFAULT_MAX_CONCURRENT_GETS: usize = 4;
/// Entries in the shared verification cache when enabled.
pub const DEFAULT_SIGNATURE_CACHE_CAPACITY: u64 = 4096;

/// Settings for one server. The verifier is required even with an empty store.
pub struct ServerConfig {
    pub signature_handler: Arc<dyn SignatureVerifierHandler>,
    pub protocol: AuthKademliaConfig,
    /// Reuse a device ID across restarts. None generates a fresh ID.
    pub node_id: Option<[u8; ID_LEN]>,
    /// None selects an in-memory store with the default TTL.
    pub storage: Option<Arc<ForgetfulStorage>>,
    /// None disables caching. A positive capacity counts verified records.
    pub signature_cache_capacity: Option<u64>,
    pub max_concurrent_gets: usize,
}

impl ServerConfig {
    pub fn new(signature_handler: Arc<dyn SignatureVerifierHandler>) -> Self {
        Self {
            signature_handler,
            protocol: AuthKademliaConfig::default(),
            node_id: None,
            storage: None,
            signature_cache_capacity: None,
            max_concurrent_gets: DEFAULT_MAX_CONCURRENT_GETS,
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        self.protocol.validate()?;
        if self.signature_cache_capacity == Some(0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "signature cache capacity must be positive",
            ));
        }
        validate_get_limit(self.max_concurrent_gets)
    }
}

pub(super) fn validate_get_limit(limit: usize) -> io::Result<()> {
    if !(1..=Semaphore::MAX_PERMITS).contains(&limit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_concurrent_gets is outside the semaphore range",
        ));
    }
    Ok(())
}

impl TryFrom<ServerConfig> for Server {
    type Error = io::Error;

    fn try_from(config: ServerConfig) -> io::Result<Self> {
        config.validate()?;
        let id = config.node_id.unwrap_or_else(|| {
            use rand::RngCore;
            let mut bytes = [0; ID_LEN];
            rand::thread_rng().fill_bytes(&mut bytes);
            digest_bytes(&bytes)
        });
        Ok(Self {
            get_slots: Semaphore::new(config.max_concurrent_gets),
            background: None,
            ksize: config.protocol.ksize,
            alpha: config.protocol.alpha,
            storage: config
                .storage
                .unwrap_or_else(|| Arc::new(ForgetfulStorage::new(DEFAULT_TTL))),
            node: Node::from_id(id),
            protocol: None,
            signature_handler: config.signature_handler,
            sig_cache: config
                .signature_cache_capacity
                .map(|n| Arc::new(SignatureCache::new(n))),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_handler::DIDSignatureVerifierHandler;

    fn config() -> ServerConfig {
        ServerConfig::new(Arc::new(DIDSignatureVerifierHandler::new("unused")))
    }

    #[test]
    fn defaults_match_the_b4_server() {
        let server = Server::try_from(config()).expect("server");
        assert_eq!((server.ksize, server.alpha), (20, 3));
        assert_eq!(server.get_slots.available_permits(), 4);
        assert!(server.sig_cache.is_none());
        assert!(server.protocol.is_none());
        assert_eq!(DEFAULT_SIGNATURE_CACHE_CAPACITY, 4096);
    }

    #[test]
    fn invalid_options_fail_at_construction() {
        let invalid: [fn(&mut ServerConfig); 5] = [
            |c| c.protocol.ksize = 0,
            |c| c.protocol.alpha = 2,
            |c| c.max_concurrent_gets = 0,
            |c| c.max_concurrent_gets = usize::MAX,
            |c| c.signature_cache_capacity = Some(0),
        ];
        for change in invalid {
            let mut c = config();
            change(&mut c);
            assert_eq!(
                Server::try_from(c).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput)
            );
        }
    }

    #[tokio::test]
    async fn custom_settings_survive_relisten() {
        let store = Arc::new(ForgetfulStorage::new(DEFAULT_TTL));
        let mut server = Server::try_from(ServerConfig {
            protocol: AuthKademliaConfig { ksize: 7, alpha: 5 },
            node_id: Some([9; ID_LEN]),
            storage: Some(store.clone()),
            max_concurrent_gets: 2,
            signature_cache_capacity: Some(32),
            ..config()
        })
        .expect("server");
        for _ in 0..2 {
            server.listen(0, "127.0.0.1").await.expect("listen");
            let protocol = server.protocol.as_ref().expect("listening");
            assert_eq!(protocol.source_node.id, [9; ID_LEN]);
            assert_eq!((server.ksize, server.alpha), (7, 5));
            assert!(Arc::ptr_eq(&protocol.storage, &store));
            assert_eq!(server.get_slots.available_permits(), 2);
            assert!(server.sig_cache.is_some());
            server.stop().await;
        }
    }
}
