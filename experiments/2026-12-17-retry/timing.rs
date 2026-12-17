//! Only in the disposable test tree. Use real UDP, timers and maintenance.
use super::*;
use crate::network::Server;
use serde_json::{json, Value};
use std::time::Instant;
use tokio::time::{sleep, timeout};

fn traffic(peers: &[Arc<KademliaProtocol>]) -> Value {
    let mut totals = std::collections::BTreeMap::new();
    for peer in peers {
        for (kind, sent) in peer.counters().sent {
            let item = totals.entry(kind).or_insert([0u64; 2]);
            item[0] += sent.datagrams;
            item[1] += sent.bytes;
        }
    }
    json!(totals)
}

async fn run_case(base: u16, outage: u64, step: u16) -> Value {
    let delay = base * 1000 + 250 + 500 * step;
    let mut id = [1; ID_LEN];
    id[..2].copy_from_slice(&delay.to_be_bytes());
    let owner = TreeOwner::new(1);
    let record = owner.record(0, None);
    let mut replica = Server::new(
        Arc::new(CountingDidHandler::new()),
        20,
        3,
        Some(id),
        None,
        false,
    );
    replica.listen(0, "127.0.0.1").await.unwrap();
    let protocol = replica.protocol.as_ref().unwrap();
    protocol.note_joined();
    let mut peers = vec![Arc::clone(protocol)];
    for i in 2u8..=11 {
        let ip = format!("127.0.0.{i}");
        let socket = UdpSocket::bind((ip.as_str(), 0)).await.unwrap();
        let contact = Node::new(
            [i; ID_LEN],
            Some(ip),
            Some(socket.local_addr().unwrap().port()),
        );
        protocol.router.write().await.add_contact(contact.clone());
        let storage = Arc::new(ForgetfulStorage::new(-1));
        if i == 2 {
            storage.set(owner.key.to_vec(), record.clone());
        }
        let peer = Arc::new(KademliaProtocol::new(
            contact,
            Arc::new(socket),
            storage,
            20,
            3,
            Arc::new(CountingDidHandler::new()),
            None,
        ));
        if i != 2 {
            serve(&peer);
        }
        peers.push(peer);
    }
    let holder = &peers[1];
    let begin = Instant::now();
    protocol.start_synchronization(&[]).await;
    loop {
        if !protocol.synchronization_trace()["passes"][0]["result"].is_null() {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    let zero = Instant::now();
    let ms = || zero.elapsed().as_millis() as u64;
    let initial = protocol.synchronization_trace();
    assert_eq!(initial["passes"][0]["result"]["end"], "partial");
    assert_eq!(
        initial["passes"][0]["neighbours"].as_array().unwrap().len(),
        10
    );
    assert!(protocol
        .router
        .read()
        .await
        .has_failures(&holder.source_node.id));
    assert!(!replica.storage.contains_live(&owner.key));
    let first = traffic(&peers);
    let mut returned = None;
    let mut healthy = None;
    let mut finished = None;
    let mut fetched = None;
    let mut dropped = 0;
    while healthy.is_none() || finished.is_none() {
        if returned.is_none() && ms() >= outage * 1000 {
            // Discard all requests sent during the outage, including maintenance PINGs.
            while holder.socket.try_recv(&mut [0; 1500]).is_ok() {
                dropped += 1;
            }
            assert!(dropped > 0);
            serve(holder);
            returned = Some(ms());
        }
        if healthy.is_none()
            && !protocol
                .router
                .read()
                .await
                .has_failures(&holder.source_node.id)
        {
            assert!(returned.is_some());
            healthy = Some(ms());
        }
        if finished.is_none() && protocol.synchronization_trace()["finished"] == true {
            finished = Some(ms());
            if replica.storage.contains_live(&owner.key) {
                fetched = finished;
            }
        }
        sleep(Duration::from_millis(10)).await;
    }
    let trace = protocol.synchronization_trace();
    assert_eq!(trace["passes"].as_array().unwrap().len(), 2);
    assert_eq!(trace["passes"][1]["result"]["end"], "complete");
    let selected = trace["passes"][1]["neighbours"].as_array().unwrap().len();
    assert_eq!(selected, if fetched.is_some() { 10 } else { 9 });
    assert_eq!(
        trace["passes"][1]["result"]["taken"],
        usize::from(fetched.is_some())
    );
    if fetched.is_some() {
        assert_eq!(protocol.record_origin(&record)["pass"], 2);
        assert_eq!(replica.storage.get(&owner.key).as_ref(), Some(&record));
    } else {
        assert!(!replica.storage.contains_live(&owner.key));
    }
    let row = json!({"window":base,"outage":outage,"delay_ms":delay,
        "first_ms":zero.duration_since(begin).as_millis(),"returned_ms":returned,
        "healthy_ms":healthy,"finished_ms":finished,"fetched_ms":fetched,
        "discarded":dropped,"selected":selected,"first":first,"final":traffic(&peers)});
    replica.stop().await;
    row
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn measure_second_pass() {
    let mut jobs = tokio::task::JoinSet::new();
    for step in 0..10 {
        for outage in [2, 5, 10, 15, 25, 40] {
            for base in [5, 10, 30] {
                jobs.spawn(async move {
                    let row = timeout(Duration::from_secs(130), run_case(base, outage, step))
                        .await
                        .unwrap();
                    println!("TRIAL {row}");
                });
                sleep(Duration::from_millis(25)).await;
            }
        }
    }
    while let Some(done) = jobs.join_next().await {
        done.unwrap();
    }
}
