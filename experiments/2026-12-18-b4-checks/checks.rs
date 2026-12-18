use futures::future::join_all;
use tokio::sync::watch;

// Per-socket Linux drops, measured before stop sends Leave.
fn drops(p: &Protocol) -> u64 {
    let port = format!(":{:04X}", p.socket.local_addr().unwrap().port());
    let table = std::fs::read_to_string("/proc/self/net/udp").unwrap();
    let line = table
        .lines()
        .find(|line| {
            line.split_whitespace()
                .nth(1)
                .is_some_and(|s| s == format!("0100007F{port}"))
        })
        .unwrap();
    line.split_whitespace().last().unwrap().parse().unwrap()
}

async fn burst(
    a: &Server,
    c: &Value,
    t: Instant,
    joined: watch::Receiver<bool>,
) -> Vec<Vec<Value>> {
    let batch = c["batch"].as_array().unwrap();
    join_all(batch.iter().map(|did| {
        let mut done = joined.clone();
        async move {
            let first = probe(a, did, t).await;
            let mut attempts = vec![first];
            if attempts[0]["miss"] == true
                && attempts[0]["during"] == true
                && done.wait_for(|x| *x).await.is_ok()
            {
                attempts.push(probe(a, did, t).await);
            }
            attempts
        }
    }))
    .await
}

#[test]
#[ignore]
fn reader() {
    let c: Value = serde_json::from_str(&std::env::var("B4").unwrap()).unwrap();
    run(async {
        let a = Arc::new(receiver(id(c["node"].as_u64().unwrap() as usize)).await);
        let p = a.protocol.as_ref().unwrap();
        let ready = mem();
        let seeds = serde_json::from_value(c["seeds"].clone()).unwrap();
        let t = Instant::now();
        let (tx, rx) = watch::channel(false);
        let mut reads = vec![];
        let (joined, n) = if c["early"] == true {
            let server = a.clone();
            let mut join = tokio::spawn(async move {
                let found = server.bootstrap(seeds).await;
                let finish = t.elapsed().as_micros();
                tx.send_replace(!found.is_empty());
                (finish, found.len())
            });
            loop {
                tokio::select! {
                    result=&mut join=>break result.unwrap(),
                    _=CONTACT.notified()=>{
                        if p.router.read().await.live_contacts()>0{
                            reads=burst(&a,&c,t,rx.clone()).await;
                            break join.await.unwrap();
                        }
                    }
                }
            }
        } else {
            let found = a.bootstrap(seeds).await;
            let finish = t.elapsed().as_micros();
            tx.send_replace(!found.is_empty());
            (finish, found.len())
        };
        let mut isolated = None;
        if n == 0 {
            let first = &c["batch"][0];
            let direct = probe(&a, first, t).await;
            isolated = Some(
                json!({"direct":direct,"live":a.stats().await.live_routing_nodes,
                "sync_started":p.synchronization_started(),"pending":p.pending.lock().await.len()}),
            );
            if c["case"] == "return" {
                timeout(Duration::from_secs(22), synced(p)).await.unwrap();
                reads = burst(&a, &c, t, rx).await;
            } else {
                sleep(Duration::from_millis(1500)).await;
            }
        } else {
            if reads.is_empty() {
                reads = burst(&a, &c, t, rx).await;
            }
            timeout(Duration::from_secs(8), synced(p)).await.unwrap();
        }
        sleep(Duration::from_millis(100)).await;
        let rpc = p.take_lookups().await;
        let mut row = json!({"case":c["case"],"trial":c["trial"],"node":c["node"],
             "early":c["early"],"same":c["same"],"width":c["batch"].as_array().unwrap().len(),
             "reads":reads,"joined":joined,"nearest":n,"initial_isolation":isolated,
             "live":a.stats().await.live_routing_nodes,"storage":a.storage.live_count(),
             "trace":p.synchronization_trace(),"peak_rpc":rpc.most_waiting,
             "pending":rpc.waiting,"drops":drops(p),"listen":ready,"final":mem(),
             "sent":p.counters().sent,"window":t.elapsed().as_micros()});
        let mut s = Arc::into_inner(a).unwrap();
        let p = s.protocol.clone().unwrap();
        let stop = Instant::now();
        timeout(Duration::from_secs(3), s.stop()).await.unwrap();
        row["stop_us"] = json!(stop.elapsed().as_micros());
        row["after_stop"] = json!(p.take_lookups().await.waiting);
        println!("B4 {row}");
    });
}

const RECEIVERS: [usize; 3] = [13, 105, 67];
struct Record {
    holders: Vec<usize>,
    key: Id,
    bytes: Vec<u8>,
    probe: Value,
}
fn records() -> Vec<Record> {
    let mut pool = vec![];
    for tag in 43..=255 {
        let owner = TreeOwner::new(tag);
        let target = Node::from_id(owner.key);
        let mut holders: Vec<_> = (1..=127).collect();
        holders.sort_by_key(|i| Node::from_id(id(*i)).distance_to(&target));
        holders.truncate(20);
        if holders.contains(&1) || RECEIVERS.iter().any(|i| holders.contains(i)) {
            continue;
        }
        let bytes = owner.record(0, None);
        let probe = json!({"did":owner.did,"hash":hex::encode(digest_bytes(&bytes))});
        pool.push(Record {
            holders,
            key: owner.key,
            bytes,
            probe,
        });
        if pool.len() == 32 {
            break;
        }
    }
    assert_eq!(pool.len(), 32);
    pool
}

async fn scenario(
    pool: &[Record],
    case: &str,
    trial: usize,
    early: bool,
    width: usize,
    same: bool,
) {
    let node = RECEIVERS[trial];
    let mut peers = vec![];
    for i in 1..=127 {
        if i == node {
            continue;
        }
        let p = peer(id(i), i).await;
        for r in pool {
            if r.holders.contains(&i) {
                p.storage.set(r.key.to_vec(), r.bytes.clone());
            }
        }
        let delay = match (case, i) {
            ("offline", 1..=3) | ("return", 2..=3) | ("seed", 2) => None,
            ("return", 1) => Some(4000),
            ("slow", 2) | ("isolated", 2..=3) => Some(300),
            _ => Some(0),
        };
        match delay {
            Some(0) => serve(&p),
            Some(ms) => {
                let q = p.clone();
                tokio::spawn(async move {
                    q.socket.readable().await.unwrap();
                    sleep(Duration::from_millis(ms)).await;
                    if ms == 4000 {
                        let mut buf = [0; 65536];
                        while q.socket.try_recv_from(&mut buf).is_ok() {}
                    }
                    serve(&q);
                });
            }
            None => {}
        }
        peers.push(p);
    }
    fill(if case == "isolated" {
        &peers[1..]
    } else {
        &peers
    })
    .await;
    let seeds: Vec<_> = peers[..3]
        .iter()
        .map(|q| q.source_node.address().unwrap())
        .collect();
    let batch: Vec<_> = (0..width)
        .map(|i| &pool[if same { 0 } else { i }].probe)
        .collect();
    let config = json!({"node":node,"seeds":seeds,"trial":trial,"batch":batch,
        "same":same,"case":case,"early":early});
    let out = tokio::task::spawn_blocking(move || {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "protocol::b4::reader",
                "--ignored",
                "--nocapture",
            ])
            .env("B4", config.to_string())
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(out.status.success(), "{out:?}");
    report(&String::from_utf8(out.stdout).unwrap(), &peers);
}

#[test]
fn checks() {
    let pool = records();
    for trial in 0..3 {
        for case in ["healthy", "slow", "isolated", "seed", "offline", "return"] {
            for (width, same) in [(1, false), (4, false), (16, false), (32, false), (32, true)] {
                if matches!(case, "seed" | "offline" | "return") && width != 16 {
                    continue;
                }
                for early in [trial % 2 == 0, trial % 2 != 0] {
                    run(scenario(&pool, case, trial, early, width, same));
                }
            }
        }
    }
}
