// Isolated test fixture compiled as protocol::b3.
use super::{test_support::serve, KademliaProtocol as Protocol};
use crate::{
    auth_handler::{test_tree::TreeOwner, DIDSignatureVerifierHandler},
    network::Server,
    node::Node,
    storage::{ForgetfulStorage, IStorage},
    utils::{digest, digest_bytes},
};
use serde_json::{json, Value};
use std::{
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};

type Id = [u8; 32];
fn id(i: usize) -> Id {
    digest(&format!("testbed:node-{i}"))
}
fn handler() -> Arc<DIDSignatureVerifierHandler> {
    Arc::new(DIDSignatureVerifierHandler::new("unused"))
}
fn run(f: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async { timeout(Duration::from_secs(30), f).await.unwrap() })
}
async fn peer(key: Id, index: usize) -> Arc<Protocol> {
    let ip = format!("127.0.1.{index}");
    let s = Arc::new(UdpSocket::bind((ip.as_str(), 0)).await.unwrap());
    Arc::new(Protocol::new(
        Node::new(key, Some(ip), Some(s.local_addr().unwrap().port())),
        s,
        Arc::new(ForgetfulStorage::new(-1)),
        20,
        3,
        handler(),
        None,
    ))
}
async fn fill(peers: &[Arc<Protocol>]) {
    for p in peers {
        let mut table = p.router.write().await;
        for q in peers {
            table.add_contact(q.source_node.clone());
        }
    }
}
async fn receiver(key: Id) -> Server {
    let mut a = Server::new(handler(), 20, 3, Some(key), None, false);
    a.listen(0, "127.0.0.1").await.unwrap();
    a
}
async fn synced(p: &Protocol) -> Value {
    loop {
        let t = p.synchronization_trace();
        if t["finished"] == true {
            return t;
        }
        sleep(Duration::from_millis(2)).await;
    }
}
fn mem() -> Value {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let kb = |key: &str| {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<usize>()
            .unwrap()
    };
    json!([kb("VmRSS:"), kb("VmHWM:")])
}

#[test]
#[ignore]
fn reader() {
    let config: Value = serde_json::from_str(&std::env::var("B3").unwrap()).unwrap();
    run(async {
        let initial = mem();
        let mut a = receiver(id(config["node"].as_u64().unwrap() as usize)).await;
        let p = a.protocol.as_ref().unwrap();
        let ready = mem();
        let did = config["did"].as_str().unwrap();
        let seeds = serde_json::from_value(config["seeds"].clone()).unwrap();
        let t = Instant::now();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let join = async {
            let peers = a.bootstrap(seeds).await;
            let joined = t.elapsed().as_micros();
            let _ = tx.send(());
            (joined, peers.len())
        };
        let get = async {
            if config["early"] == true {
                while p.router.read().await.live_contacts() == 0 {
                    tokio::task::yield_now().await;
                }
            } else {
                rx.await.unwrap();
            }
            let started = t.elapsed().as_micros();
            let during = p.is_bootstrapping();
            let data = a.get(did).await;
            let done = t.elapsed().as_micros();
            let correct = data
                .as_ref()
                .is_some_and(|v| config["hash"] == hex::encode(digest_bytes(v)));
            json!({"start":started,"end":done,"during":during,"ok":correct,"miss":data.is_none(),"memory":mem()})
        };
        let ((joined, n), probe) = tokio::join!(biased;join,get);
        let retry = if probe["miss"] == true {
            let again = a.get(did).await;
            Some(again.is_some_and(|v| config["hash"] == hex::encode(digest_bytes(&v))))
        } else {
            None
        };
        let trace = synced(p).await;
        let finished = t.elapsed().as_micros();
        let rpc = p.take_lookups().await;
        let key = crate::network::dht_key(did).unwrap();
        let row = json!({"case":config["case"],"early":config["early"],"node":config["node"],
          "trial":config["trial"],"retry":retry,"offline":config["offline"],"probe":probe,"joined":joined,
          "sync_end":finished,"nearest":n,"initial":initial,"listen":ready,"final":mem(),
          "peak_rpc":rpc.most_waiting,"local":a.storage.get(&key).is_some(),
          "cpus":std::thread::available_parallelism().unwrap().get(),"trace":trace});
        println!("B3 {row}");
        a.stop().await;
    });
}

async fn read_case(case: &str, early: bool, trial: usize, owner: &TreeOwner, record: &[u8]) {
    let mut ranks: Vec<_> = (1..=127).collect();
    let target = Node::from_id(owner.key);
    ranks.sort_by_key(|i| Node::from_id(id(*i)).distance_to(&target));
    let owners = &ranks[..20];
    let node = [13, 84, 105, 67, 30, 74, 60, 71, 96, 100]
        .into_iter()
        .filter(|n| !owners.contains(n))
        .nth(trial)
        .unwrap();
    let origin = Node::from_id(id(node));
    let near = (4..=127)
        .filter(|i| *i != node && !owners.contains(i))
        .min_by_key(|i| Node::from_id(id(*i)).distance_to(&origin))
        .unwrap();
    let isolated = (1..=3).find(|i| !owners.contains(i)).unwrap();
    let offline = match case {
        "seed" | "slow" => 2,
        "near" => near,
        _ => 0,
    };
    let mut peers = vec![];
    for i in 1..=127 {
        if i == node {
            continue;
        }
        let p = peer(id(i), i).await;
        if owners.contains(&i) {
            p.storage.set(owner.key.to_vec(), record.to_vec());
        }
        if (i == offline && case == "slow") || (case == "isolated" && i <= 3 && i != isolated) {
            let delayed = p.clone();
            tokio::spawn(async move {
                delayed.socket.readable().await.unwrap();
                sleep(Duration::from_millis(300)).await;
                serve(&delayed);
            });
        } else if i != offline {
            serve(&p);
        }
        peers.push(p);
    }
    if case == "isolated" {
        let rest: Vec<_> = peers
            .iter()
            .filter(|q| q.source_node.id != id(isolated))
            .cloned()
            .collect();
        fill(&rest).await;
    } else {
        fill(&peers).await;
    }
    let seeds: Vec<_> = peers[..3]
        .iter()
        .map(|p| p.source_node.address().unwrap())
        .collect();
    let config = json!({"seeds":seeds,"did":owner.did,"hash":hex::encode(digest_bytes(record)),
        "trial":trial,"case":case,"early":early,"node":node,"offline":offline});
    let out = tokio::task::spawn_blocking(move || {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "protocol::b3::reader",
                "--ignored",
                "--nocapture",
            ])
            .env("B3", config.to_string())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    println!("{}", stdout.lines().find(|l| l.starts_with("B3 ")).unwrap());
}

#[test]
fn availability() {
    let owner = TreeOwner::new(43);
    let record = owner.record(0, None);
    for trial in 0..3 {
        for case in ["healthy", "slow", "seed", "near", "isolated"] {
            for early in [trial % 2 == 0, trial % 2 != 0] {
                run(read_case(case, early, trial, &owner, &record));
            }
        }
    }
}

async fn recovery_case(case: &str, trial: usize, owner: &TreeOwner, record: &[u8]) {
    // Distances are strictly ordered by the first byte: A ranks second.
    let key = |rank: u8| {
        let mut x = owner.key;
        x[0] ^= rank * 10;
        x
    };
    let rank = if case == "other_closer" { 3 } else { 1 };
    let mut a = receiver(key(2)).await;
    let p = a.protocol.as_ref().unwrap();
    let a_node = Node::new(
        key(2),
        Some("127.0.0.1".into()),
        Some(p.socket.local_addr().unwrap().port()),
    );
    let b = peer(key(rank), rank as usize).await;
    b.storage.set(owner.key.to_vec(), record.to_vec());
    let mut others = vec![];
    for i in 1..=22 {
        if i == 2 || i == rank {
            continue;
        }
        let q = peer(key(i), i as usize).await;
        serve(&q);
        others.push(q);
    }
    fill(&others).await;
    let known = matches!(
        case,
        "join_known" | "done_known" | "refresh_known" | "returned"
    );
    {
        let mut rt = b.router.write().await;
        for q in &others {
            rt.add_contact(q.source_node.clone());
        }
        if known {
            rt.add_contact(a_node.clone());
        }
        if case == "returned" {
            rt.record_failure_at(&a_node, Instant::now() - Duration::from_secs(3));
        }
    }
    if case == "maintenance" {
        let mut rt = p.router.write().await;
        rt.add_contact(b.source_node.clone());
        rt.record_failure(&b.source_node);
    }
    let mut seeds: Vec<_> = others[..3]
        .iter()
        .map(|q| q.source_node.address().unwrap())
        .collect();
    if case == "silent_seed" {
        seeds[2] = b.source_node.address().unwrap();
    }
    let found = a.bootstrap(seeds).await;
    assert_eq!(found.len(), 20);
    if !case.starts_with("join_") {
        synced(p).await;
    }
    let finished = p.synchronization_trace()["finished"] == true;
    assert!(!a.storage.contains_live(&owner.key));
    let mut buf = [0; 65536];
    while b.socket.try_recv_from(&mut buf).is_ok() {}
    let start = Instant::now();
    serve(&b);
    let mut targets = 0;
    let mut quiet = None;
    match case {
        "refresh_new" | "refresh_known" => {
            // A learns B only via neighbours' FindNode replies.
            for q in &others {
                q.router.write().await.add_contact(b.source_node.clone());
            }
            targets = a.b3_refresh().await;
        }
        "maintenance" => {}
        "silent_seed" => {
            sleep(Duration::from_secs(7)).await;
            quiet = Some(json!({"knew":p.router.read().await.holds(&b.source_node),
                 "held":a.storage.contains_live(&owner.key)}));
            p.call_ping_node(&b.source_node).await;
        }
        _ => p.call_ping_node(&b.source_node).await,
    }
    let limit = Duration::from_millis(if case == "maintenance" { 9000 } else { 1200 });
    let observation = Instant::now();
    while !a.storage.contains_live(&owner.key) && observation.elapsed() < limit {
        sleep(Duration::from_millis(2)).await;
    }
    let observed = start.elapsed().as_micros();
    let trace = synced(p).await;
    let linked = p.router.read().await.holds(&b.source_node);
    let before = a.storage.get(&owner.key);
    if let Some(v) = &before {
        assert_eq!(v, record);
    }
    let read = a.get(&owner.did).await;
    let read_ok = read.as_deref() == Some(record);
    let after = a.storage.contains_live(&owner.key);
    let mut repub = None;
    if !after {
        let t = Instant::now();
        b.republish_due(0).await;
        repub = Some(t.elapsed().as_micros());
    }
    let final_ok = a.storage.get(&owner.key).as_deref() == Some(record);
    let origin = p.record_origin(record);
    let rpc = p.take_lookups().await;
    let row = json!({"case":case,"trial":trial,"rank":rank,"known":known,"finished_on_return":finished,
      "linked":linked,"observed_us":observed,"before_get":before.is_some(),"read_ok":read_ok,
      "after_get":after,"repub_us":repub,"final_ok":final_ok,"origin":origin,"b":hex::encode(key(rank)),
      "refresh_targets":targets,"quiet":quiet,"trace":trace,"peak_rpc":rpc.most_waiting});
    println!("B3 {row}");
    a.stop().await;
}

#[test]
fn recovery() {
    let owner = TreeOwner::new(44);
    let record = owner.record(0, None);
    for trial in 0..3 {
        for case in [
            "join_new",
            "join_known",
            "done_new",
            "done_known",
            "other_closer",
            "returned",
            "refresh_new",
            "refresh_known",
            "maintenance",
            "silent_seed",
        ] {
            run(recovery_case(case, trial, &owner, &record));
        }
    }
}
