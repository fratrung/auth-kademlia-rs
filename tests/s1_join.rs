//! Revisit the ten S1 ids with honest, reachable peers and no records.
//! Inspect discovery and selection separately. Join refresh targets vary,
//! so never require a particular neighbour to be missed.

#![cfg(all(feature = "testbed", target_os = "linux"))]

use std::sync::Arc;
use std::time::Duration;

use auth_kademlia_rs::auth_handler::DIDSignatureVerifierHandler;
use auth_kademlia_rs::counters::Sent;
use auth_kademlia_rs::crawling::NodeSpiderCrawl;
use auth_kademlia_rs::network::{AuthKademliaConfig, Server, ServerConfig};
use auth_kademlia_rs::node::Node;
use auth_kademlia_rs::utils::{digest, ID_LEN};

fn id(n: u16) -> [u8; ID_LEN] {
    digest(&format!("testbed:node-{n}"))
}

fn endpoint(n: u16) -> (String, u16) {
    (format!("127.0.0.{n}"), 16097 + n)
}

async fn start(n: u16) -> Server {
    let handler = Arc::new(DIDSignatureVerifierHandler::new("unused"));
    let mut server = Server::try_from(ServerConfig {
        protocol: AuthKademliaConfig { ksize: 3, alpha: 3 },
        node_id: Some(id(n)),
        ..ServerConfig::new(handler)
    })
    .expect("valid server configuration");
    let (ip, port) = endpoint(n);
    server.listen(port, &ip).await.unwrap();
    server
}

struct Contacts {
    healthy: Vec<u16>,
    registered_seven: bool,
    local_depth: usize,
}

#[derive(Debug, Default)]
struct Measurements {
    joins: usize,
    healthy: usize,
    registered_seven: usize,
    healthy_seven: usize,
    sent: Sent,
}

impl Measurements {
    async fn observe(&mut self, server: &Server, previous: Sent) -> Sent {
        let peers = contacts(server).await;
        self.joins += 1;
        self.healthy += peers.healthy.len();
        self.registered_seven += usize::from(peers.registered_seven);
        self.healthy_seven += usize::from(peers.healthy.contains(&7));
        let current = sent(server);
        self.sent.datagrams += current.datagrams - previous.datagrams;
        self.sent.bytes += current.bytes - previous.bytes;
        current
    }
}

// Test only. Search the half of the local bucket opposite our own id.
// The suffix varies by trial and uses no knowledge of the missing node.
async fn local_lookup(server: &Server, trial: usize) {
    let depth = contacts(server).await.local_depth;
    assert!(depth < ID_LEN * 8);
    let mut target = digest(&format!("S1 local lookup {trial}"));
    let byte = depth / 8;
    let bit = 0x80_u8 >> (depth % 8);
    target[..byte].copy_from_slice(&server.node.id[..byte]);
    target[byte] = ((server.node.id[byte] ^ bit) & !(bit - 1)) | (target[byte] & (bit - 1));
    let target = Node::from_id(target);
    let protocol = server.protocol.as_ref().unwrap();
    let initial = protocol.router.read().await.find_neighbors(&target, None);
    let result = NodeSpiderCrawl::new(
        protocol.clone(),
        target,
        initial,
        server.ksize,
        server.alpha,
    )
    .find_lookup_nodes()
    .await;
    assert!(!result.cut_short);
}

async fn contacts(server: &Server) -> Contacts {
    let protocol = server.protocol.as_ref().unwrap();
    let table = protocol.router.read().await;
    let closest = table.healthy_closest(&server.node, 10);
    let healthy = (1..=9)
        .filter(|&n| closest.iter().any(|peer| peer.id == id(n)))
        .collect();
    let local_depth = table
        .buckets()
        .iter()
        .find(|bucket| bucket.covers(server.node.long_id))
        .unwrap()
        .depth();
    Contacts {
        healthy,
        registered_seven: table.get_contact(&id(7)).is_some(),
        local_depth,
    }
}

fn sent(server: &Server) -> Sent {
    server
        .counters()
        .unwrap()
        .sent
        .values()
        .fold(Sent::default(), |mut total, msg| {
            total.datagrams += msg.datagrams;
            total.bytes += msg.bytes;
            total
        })
}

async fn join(seeds: u16) -> Server {
    let joining = start(10).await;
    assert_eq!(joining.node.id, id(10));
    assert_eq!(joining.stats().await.routing_nodes, 0);
    joining.bootstrap((1..=seeds).map(endpoint).collect()).await;
    let protocol = joining.protocol.as_ref().unwrap();
    let trace = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let trace = protocol.synchronization_trace();
            if trace["finished"] == true {
                return trace;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("synchronization did not finish");
    let pass = &trace["passes"][0];
    assert_eq!(pass["result"]["end"], "complete");
    let selected = pass["neighbours"].as_array().unwrap();
    let known = contacts(&joining).await.healthy;
    assert!(!known.is_empty());
    assert_eq!(known.len(), selected.len());
    for &n in &known {
        assert!(selected.iter().any(|value| *value == hex::encode(id(n))));
    }
    joining
}

#[tokio::test]
async fn the_ten_node_join_selects_all_healthy_contacts_it_found() {
    let mut peers = Vec::new();
    for n in 1..=9 {
        let server = start(n).await;
        // Only node-10 synchronizes. Other nodes still answer every request.
        assert!(server.skip_synchronization());
        if n > 1 {
            server
                .bootstrap((1..=3.min(n - 1)).map(endpoint).collect())
                .await;
        }
        peers.push(server);
    }

    // On each fresh server compare the same three seeds at the end of
    // the initial pull and after each of two additional bootstraps.
    let mut bootstraps: [Measurements; 3] = Default::default();
    let mut baseline = Measurements::default();
    let mut lookup = Measurements::default();
    for trial in 0..20 {
        let mut joining = join(3).await;
        let protocol = joining.protocol.as_ref().unwrap();
        let initial_trace = protocol.synchronization_trace();
        let lists = protocol.counters().sent["ListKeys"];
        assert!(lists.datagrams > 0);
        let mut previous = Sent::default();
        for (index, group) in bootstraps.iter_mut().enumerate() {
            if index > 0 {
                let reached = joining.bootstrap((1..=3).map(endpoint).collect()).await;
                assert!(!reached.is_empty());
                assert_eq!(protocol.synchronization_trace(), initial_trace);
                assert_eq!(protocol.counters().sent["ListKeys"], lists);
            }
            previous = group.observe(&joining, previous).await;
        }
        joining.stop().await;

        // Start empty again, so the lookup cannot use contacts from
        // the additional bootstraps. Measure discovery alone.
        let mut fresh = join(3).await;
        let before = baseline.observe(&fresh, Sent::default()).await;
        local_lookup(&fresh, trial).await;
        lookup.observe(&fresh, before).await;
        fresh.stop().await;
    }
    for (i, group) in bootstraps.iter().enumerate() {
        println!("bootstrap {} {group:?}", i + 1);
    }
    println!("before local lookup {baseline:?}");
    println!("after local lookup {lookup:?}");
    let mut control = join(9).await;
    let all = contacts(&control).await;
    assert!(all.registered_seven);
    assert_eq!(all.healthy, (1..=9).collect::<Vec<_>>());
    control.stop().await;
    for peer in &mut peers {
        peer.stop().await;
    }
}
