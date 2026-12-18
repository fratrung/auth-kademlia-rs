// Included in the B3 loopback fixture by prepare.py. One reader per process.
pub(crate) static CONTACT: tokio::sync::Notify = tokio::sync::Notify::const_new();

async fn probe(a: &Server, config: &Value, t: Instant) -> Value {
    let p = a.protocol.as_ref().unwrap();
    let did = config["did"].as_str().unwrap();
    let during = p.is_bootstrapping();
    let started = t.elapsed().as_micros();
    let data = a.get(did).await;
    let done = t.elapsed().as_micros();
    let correct = data
        .as_ref()
        .is_some_and(|v| config["hash"] == hex::encode(digest_bytes(v)));
    json!({"start":started,"end":done,"during":during,"ok":correct,"miss":data.is_none()})
}

#[test]
#[ignore]
fn reader() {
    let config: Value = serde_json::from_str(&std::env::var("B4").unwrap()).unwrap();
    run(async {
        let initial = mem();
        let a = Arc::new(receiver(id(config["node"].as_u64().unwrap() as usize)).await);
        let p = a.protocol.as_ref().unwrap();
        let ready = mem();
        let seeds = serde_json::from_value(config["seeds"].clone()).unwrap();
        let early = config["early"] == true;
        let t = Instant::now();
        let mut probes = Vec::with_capacity(2);
        let (joined, n) = if early {
            let server = a.clone();
            let mut join = tokio::spawn(async move {
                let found = server.bootstrap(seeds).await;
                (t.elapsed().as_micros(), found.len())
            });
            // Wake on contact insertion or completion (including no live seed).
            loop {
                tokio::select! {
                    result=&mut join => break result.unwrap(),
                    _=CONTACT.notified()=> {
                        if p.router.read().await.live_contacts()>0 {
                            probes.push(probe(&a,&config,t).await);
                            break join.await.unwrap();
                        }
                    }
                }
            }
        } else {
            let found = a.bootstrap(seeds).await;
            (t.elapsed().as_micros(), found.len())
        };
        // A provisional miss gets at most one retry after a successful join.
        if n > 0
            && (probes.is_empty() || (probes[0]["during"] == true && probes[0]["miss"] == true))
        {
            probes.push(probe(&a, &config, t).await);
        }
        let trace = synced(p).await;
        let finished = t.elapsed().as_micros();
        sleep(Duration::from_millis(50)).await;
        let rpc = p.take_lookups().await;
        let key = crate::network::dht_key(config["did"].as_str().unwrap()).unwrap();
        let row = json!({"case":config["case"],"early":early,"node":config["node"],
          "trial":config["trial"],"offline":config["offline"],"probes":probes,"joined":joined,
          "sync_end":finished,"nearest":n,"initial":initial,"listen":ready,"final":mem(),
          "peak_rpc":rpc.most_waiting,"pending":rpc.waiting,"local":a.storage.get(&key).is_some(),
          "cpus":std::thread::available_parallelism().unwrap().get(),"trace":trace,
          "sent":p.counters().sent});
        println!("B4 {row}");
        let mut server = Arc::into_inner(a).unwrap();
        server.stop().await;
    });
}

fn report(stdout: &str, peers: &[Arc<Protocol>]) {
    let raw = stdout.lines().find_map(|l| l.strip_prefix("B4 ")).unwrap();
    let mut row: Value = serde_json::from_str(raw).unwrap();
    let mut totals = std::collections::BTreeMap::new();
    for peer in peers {
        for (kind, sent) in peer.counters().sent {
            let e = totals.entry(kind).or_insert([0u64; 2]);
            e[0] += sent.bytes;
            e[1] += sent.datagrams;
        }
    }
    row["peers_sent"] = json!(totals);
    println!("B4 {row}");
}
