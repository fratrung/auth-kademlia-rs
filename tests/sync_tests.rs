//! A node that starts asks its neighbours for the records it should hold,
//! over real UDP: after a restart with nothing on disk, after a restart from
//! its data directory that missed a rotation, and as a seed that never
//! bootstraps. The neighbours never noticed it was gone, so none of them
//! sends it its records on its own. Each node of a test has its own loopback
//! address (Linux routes all of 127.0.0.0/8 to loopback), so that the node
//! that starts asks more than one of them. Ports: 16049-16057, 16065-16068,
//! 16079-16082.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use auth_kademlia_rs::auth_handler::DIDSignatureVerifierHandler;
use auth_kademlia_rs::network::{Server, ServerConfig};
use auth_kademlia_rs::storage::{ForgetfulStorage, IStorage, DEFAULT_TTL};
use auth_kademlia_rs::utils::ID_LEN;
use tokio::time::sleep;

use common::Chain;

/// How long a node that starts may take to hold its records again: a
/// synchronization takes milliseconds on loopback, and a node with no seeds
/// starts it at the next maintenance tick, once a second.
const REFILLED_WITHIN: Duration = Duration::from_secs(5);

async fn start(ip: &str, port: u16, tag: u8, storage: ForgetfulStorage) -> Server {
    let handler = Arc::new(DIDSignatureVerifierHandler::new(Path::new("unused")));
    let mut server = Server::try_from(ServerConfig {
        node_id: Some([tag; ID_LEN]),
        storage: Some(Arc::new(storage)),
        ..ServerConfig::new(handler)
    })
    .expect("valid server configuration");
    // The port of a node just dropped is released once its tasks end.
    for _ in 0..100 {
        if server.listen(port, ip).await.is_ok() {
            return server;
        }
        sleep(Duration::from_millis(20)).await;
    }
    panic!("cannot listen on {ip}:{port}");
}

fn in_memory() -> ForgetfulStorage {
    ForgetfulStorage::new(DEFAULT_TTL)
}

/// A fresh directory, removed when dropped.
struct DataDir(PathBuf);

impl DataDir {
    fn new(port: u16) -> Self {
        let name = format!(
            "akrs-sync-{}-{port}-{}",
            std::process::id(),
            rand::random::<u32>()
        );
        Self(std::env::temp_dir().join(name))
    }

    /// Its store. Like its port, the directory of a node just dropped is
    /// released once the node's tasks end.
    async fn storage(&self) -> ForgetfulStorage {
        for _ in 0..100 {
            match ForgetfulStorage::persistent(&self.0, DEFAULT_TTL, 1 << 20) {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    sleep(Duration::from_millis(20)).await
                }
                opened => return opened.expect("data dir"),
            }
        }
        panic!("{} is still held", self.0.display());
    }
}

impl Drop for DataDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn hold(server: &Server, records: &[([u8; ID_LEN], Vec<u8>)]) {
    for (key, record) in records {
        server.storage.set(key.to_vec(), record.clone());
    }
}

/// Whether `server` holds exactly `records` before `wait` is over.
async fn holds_within(
    server: &Server,
    records: &[([u8; ID_LEN], Vec<u8>)],
    wait: Duration,
) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        if records
            .iter()
            .all(|(key, record)| server.storage.get(key).as_ref() == Some(record))
        {
            return true;
        }
        if Instant::now() > deadline {
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
}

fn first_positions(count: usize) -> Vec<([u8; ID_LEN], Vec<u8>)> {
    (0..count)
        .map(|_| {
            let chain = Chain::new();
            (chain.key, chain.version(0))
        })
        .collect()
}

fn seed(port: u16) -> Vec<(String, u16)> {
    vec![("127.0.0.1".to_string(), port)]
}

/// C crashes, without telling anyone, and starts again at once with nothing:
/// it holds the records of A and B again without a republication.
#[tokio::test]
async fn a_node_that_restarts_empty_at_once_holds_its_records_again() {
    let a = start("127.0.0.1", 16049, 1, in_memory()).await;
    let b = start("127.0.0.2", 16050, 2, in_memory()).await;
    let c = start("127.0.0.3", 16051, 3, in_memory()).await;
    b.bootstrap(seed(16049)).await;
    c.bootstrap(seed(16049)).await;
    let records = first_positions(3);
    hold(&a, &records);
    hold(&b, &records);

    drop(c);
    let c = start("127.0.0.3", 16051, 3, in_memory()).await;
    c.bootstrap(seed(16049)).await;

    assert!(holds_within(&c, &records, REFILLED_WITHIN).await);
}

/// C holds position 0 on disk and crashes; position 1 reaches A and B
/// meanwhile. Started again from its directory, C holds position 1 without
/// a republication.
#[tokio::test]
async fn a_node_restarted_from_its_data_directory_takes_the_rotation_it_missed() {
    let dir = DataDir::new(16054);
    let mut chain = Chain::new();
    let a = start("127.0.0.1", 16052, 4, in_memory()).await;
    let b = start("127.0.0.2", 16053, 5, in_memory()).await;
    let c = start("127.0.0.3", 16054, 6, dir.storage().await).await;
    b.bootstrap(seed(16052)).await;
    c.bootstrap(seed(16052)).await;
    let first = [(chain.key, chain.version(0))];
    hold(&a, &first);
    hold(&b, &first);
    hold(&c, &first);

    drop(c);
    let rotated = [(chain.key, chain.grow())];
    hold(&a, &rotated);
    hold(&b, &rotated);
    let c = start("127.0.0.3", 16054, 6, dir.storage().await).await;
    assert!(holds_within(&c, &first, Duration::ZERO).await);
    c.bootstrap(seed(16052)).await;

    assert!(holds_within(&c, &rotated, REFILLED_WITHIN).await);
}

/// The seed A restarts empty and never bootstraps: once a node reaches it,
/// it looks itself up and holds the records of B and C again.
#[tokio::test]
async fn a_seed_that_restarts_empty_holds_its_records_once_a_node_reaches_it() {
    let a = start("127.0.0.1", 16055, 7, in_memory()).await;
    let b = start("127.0.0.2", 16056, 8, in_memory()).await;
    let c = start("127.0.0.3", 16057, 9, in_memory()).await;
    b.bootstrap(seed(16055)).await;
    c.bootstrap(seed(16055)).await;
    let records = first_positions(3);
    hold(&b, &records);
    hold(&c, &records);

    drop(a);
    let a = start("127.0.0.1", 16055, 7, in_memory()).await;
    b.bootstrap(seed(16055)).await;

    assert!(holds_within(&a, &records, REFILLED_WITHIN).await);
}

/// C crashes and starts again with nothing, while its seed is silent: its
/// bootstrap reaches nobody, but B, which never noticed C was gone,
/// bootstraps through it. Once its own bootstrap is over, C looks itself up
/// from B and holds the records of A and B again.
#[tokio::test]
async fn a_node_whose_seed_is_silent_holds_its_records_once_another_reaches_it() {
    let a = start("127.0.0.1", 16065, 10, in_memory()).await;
    let b = start("127.0.0.2", 16066, 11, in_memory()).await;
    let c = start("127.0.0.3", 16067, 12, in_memory()).await;
    b.bootstrap(seed(16065)).await;
    c.bootstrap(seed(16065)).await;
    let records = first_positions(3);
    hold(&a, &records);
    hold(&b, &records);

    drop(c);
    let silent = std::net::UdpSocket::bind("127.0.0.1:16068").expect("silent seed");
    let c = start("127.0.0.3", 16067, 12, in_memory()).await;
    let through_c = vec![("127.0.0.3".to_string(), 16067)];
    let (reached, _) = tokio::join!(c.bootstrap(seed(16068)), b.bootstrap(through_c));
    assert!(reached.is_empty());

    assert!(holds_within(&c, &records, REFILLED_WITHIN).await);
    drop(silent);
}

/// The `ListKeys` C has sent since it last started listening.
#[cfg(feature = "counters")]
fn list_keys_sent(server: &Server) -> u64 {
    server
        .counters()
        .and_then(|counters| counters.sent.get("ListKeys").map(|sent| sent.datagrams))
        .unwrap_or(0)
}

/// Once per `listen`: C, whose seed is silent, synchronizes once B reaches
/// it, then sends no more `ListKeys` while it stays up; after `stop` and
/// `listen` on the same endpoint it synchronizes once more. Its
/// `ListKeys` are counted, since B may push it the records as well.
#[cfg(feature = "counters")]
#[tokio::test]
async fn a_node_synchronizes_once_per_listen() {
    let a = start("127.0.0.1", 16079, 13, in_memory()).await;
    let b = start("127.0.0.2", 16080, 14, in_memory()).await;
    b.bootstrap(seed(16079)).await;
    let records = first_positions(3);
    hold(&a, &records);
    hold(&b, &records);
    let silent = std::net::UdpSocket::bind("127.0.0.1:16082").expect("silent seed");
    let mut c = start("127.0.0.3", 16081, 15, in_memory()).await;

    for listen in 0..2 {
        if listen == 1 {
            c.stop().await;
            c.listen(16081, "127.0.0.3").await.expect("listen again");
        }
        let through_c = vec![("127.0.0.3".to_string(), 16081)];
        let (reached, _) = tokio::join!(c.bootstrap(seed(16082)), b.bootstrap(through_c));
        assert!(reached.is_empty());
        assert!(holds_within(&c, &records, REFILLED_WITHIN).await);
        let deadline = Instant::now() + REFILLED_WITHIN;
        while list_keys_sent(&c) == 0 && Instant::now() < deadline {
            sleep(Duration::from_millis(50)).await;
        }
        assert!(
            list_keys_sent(&c) > 0,
            "listen {listen}: no synchronization"
        );
        // The synchronization of a few records is over well within this.
        sleep(Duration::from_secs(1)).await;
        let asked = list_keys_sent(&c);
        sleep(Duration::from_secs(3)).await;
        assert_eq!(
            list_keys_sent(&c),
            asked,
            "listen {listen}: synchronized again"
        );
    }
    drop(silent);
}
