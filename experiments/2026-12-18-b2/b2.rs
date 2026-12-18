// Compiled only in an isolated copy as protocol::b2.
use super::test_support::{contact_at, serve, TestHandler};
use super::KademliaProtocol;
use crate::network::Server;
use crate::node::Node;
use crate::storage::ForgetfulStorage;
use crate::utils::digest;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::net::UdpSocket;

struct Watch {
    peer: Node,
    start: Instant,
    phase: &'static str,
    events: Vec<serde_json::Value>,
    returning: Option<Arc<KademliaProtocol>>,
}

static WATCH: Mutex<Option<Watch>> = Mutex::new(None);

pub(crate) fn phase(name: &'static str) {
    WATCH.lock().unwrap().as_mut().unwrap().phase = name;
}

pub(crate) fn event(port: Option<u16>, action: &str) {
    let mut guard = WATCH.lock().unwrap();
    let Some(w) = guard.as_mut() else { return };
    if port != w.peer.port {
        return;
    }
    w.events.push(serde_json::json!([
        w.start.elapsed().as_micros(),
        w.phase,
        action
    ]));
    if action == "ping_miss" {
        if let Some(p) = w.returning.take() {
            // Discard the datagrams that arrived while this peer was offline.
            let mut buf = [0; 65536];
            while p.socket.try_recv_from(&mut buf).is_ok() {}
            serve(&p);
        }
    }
}

pub(crate) fn refresh(bucket: &crate::routing::KBucket) -> [u8; 32] {
    let w = WATCH.lock().unwrap();
    let id = w.as_ref().unwrap().peer.id;
    // Force a valid target in the silent peer's bucket, or across the
    // adjacent boundary for node-105. Never refresh the local bucket.
    for prefix in [id[0], id[0] ^ 0x20] {
        let mut target = [0; 32];
        target[0] = prefix;
        if bucket.covers(Node::from_id(target).long_id) {
            return target;
        }
    }
    let mut target = [0; 32];
    bucket.range.start().to_big_endian(&mut target);
    target
}

async fn run(receiver: usize, silent: usize, control: &str) {
    let id = |i: usize| digest(&format!("testbed:node-{i}"));
    let handler = Arc::new(TestHandler::new(true, true));
    let mut joiner = Server::new(handler.clone(), 20, 3, Some(id(receiver)), None, false);
    joiner.listen(0, "127.0.0.1").await.unwrap();
    assert!(joiner.skip_synchronization());
    let protocol = joiner.protocol.as_ref().unwrap();
    let mut peers = Vec::new();
    for i in 1..=127 {
        if i == receiver {
            continue;
        }
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let node = contact_at(id(i), socket.local_addr().unwrap().port());
        let p = Arc::new(KademliaProtocol::new(
            node,
            socket,
            Arc::new(ForgetfulStorage::new(-1)),
            20,
            3,
            handler.clone(),
            None,
        ));
        if i != silent {
            serve(&p);
        }
        peers.push(p);
    }
    for p in &peers {
        let mut table = p.router.write().await;
        for other in &peers {
            table.add_contact(other.source_node.clone());
        }
    }
    let off = peers
        .iter()
        .find(|p| p.source_node.id == id(silent))
        .unwrap();
    let peer = off.source_node.clone();
    if control == "known" {
        protocol.router.write().await.add_contact(peer.clone());
    }
    let seeds = peers[..3]
        .iter()
        .map(|p| p.source_node.address().unwrap())
        .collect();
    *WATCH.lock().unwrap() = Some(Watch {
        start: Instant::now(),
        peer: peer.clone(),
        phase: "seeds",
        events: vec![],
        returning: (control == "return").then(|| off.clone()),
    });
    let nearest = joiner.bootstrap(seeds).await;
    let w = WATCH.lock().unwrap().take().unwrap();
    let table = protocol.router.read().await;
    let row = serde_json::json!({"receiver":receiver,"silent":silent,"control":control,
        "duration_us":w.start.elapsed().as_micros(),"events":w.events,
        "held":table.holds(&peer),"failing":table.has_failures(&peer.id),
        "nearest":nearest.len(),"included":nearest.iter().any(|n|n.id==peer.id)});
    println!("B2 {row}");
    drop(table);
    joiner.stop().await;
}

#[test]
fn diagnose_b2() {
    for (receiver, silent, control) in [
        (13, 2, "empty"),
        (84, 2, "empty"),
        (105, 82, "empty"),
        (105, 82, "known"),
        (13, 2, "return"),
    ] {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(run(receiver, silent, control));
    }
}
