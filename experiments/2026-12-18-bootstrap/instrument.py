"""Add timing probes to an isolated archive of 6b3e7b0."""
from pathlib import Path
import sys
tree = Path(sys.argv[1])
def edit(file, first, end, new):
    path = tree/file
    text = path.read_text()
    i = text.index(first)
    j = text.index(end,i+len(first)) if end else i+len(first)
    path.write_text(text[:i]+new+text[j:])


sync = "src/protocol/sync.rs"
edit(sync,"        let Progress { end, listed, taken } = progress;",None,"""
        eprintln!("PASS {}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map(|x| x.as_micros()).unwrap_or_default());
        let Progress { end, listed, taken } = progress;""")
# Seed 1 answers the bootstrap ping normally and sends a real ping back.
edit("src/protocol/handlers.rs","                let resp_id = self.rpc_ping",None,"""
                if self.source_node.id == crate::utils::digest("testbed:node-1") {
                    let protocol = Arc::clone(self);
                    let addr = sender_addr.clone();
                    self.spawn_task(async move {
                        let (ok, id) = protocol.call_ping_addr(&addr).await;
                        if ok && id.as_slice() == sender_id {
                            eprintln!("PONG {} {}", hex::encode(id),
                                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                                .map(|x| x.as_micros()).unwrap_or_default());
                        }
                    });
                }
                let resp_id = self.rpc_ping""")
node = "testbed/node.rs"
edit(node,"    let discovered = server.bootstrap(seeds).await;",None,"""
    let listening = unix_ms();
    let discovered = server.bootstrap(seeds).await;
    let joined = unix_ms();""")
edit(node,"    let reporter = tokio::spawn(log_stats_regularly",None,"""
    if let Ok(input) = std::fs::read_to_string("/tmp/targets") {
        let reader = Arc::clone(&node);
        tokio::spawn(async move {
            let mut lines = input.lines();
            let Some(did) = lines.next() else { return };
            let due: Vec<_> = lines.map(str::to_owned).collect();
            let watch = async {
                loop {
                    {
                        let server = reader.server.read().await;
                        if due.iter().all(|d| holds(&server,d)) {
                            eprintln!("ALIGNED {}", unix_ms());
                            break;
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
            };
            let resolve = async {
                let started = unix_ms();
                let answer = get(&reader,did).await;
                let done = unix_ms();
                eprintln!("RESOLVE {}", json!({"started":started,"done":done,
                    "listen":listening,"join":joined,"answer":answer}));
            };
            tokio::join!(watch,resolve);
        });
    }
    let reporter = tokio::spawn(log_stats_regularly""")

network = "src/network/mod.rs"
maintenance = "src/network/maintenance.rs"
transport = "src/protocol/transport.rs"
clock = "std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros()"


def before(file, marker, code):
    edit(file, marker, None, code.replace("CLOCK", clock) + "\n" + marker)


before(network, "        let mut futs = vec![];\n        for addr in addrs", """
        eprintln!("BEGIN {}", CLOCK);""")
before(network, "        let (ok, id_bytes) = proto.call_ping_addr", """
        let start = std::time::Instant::now();""")
before(network, "        if !ok || id_bytes.len()", """
        eprintln!("SEED {}", serde_json::json!({"us":start.elapsed().as_micros(),
            "ip":addr.0,"ok":ok}));""")
before(network, "                let reached = !nodes.is_empty();", """
                eprintln!("OWN {}", CLOCK);""")
snapshot = """
    {
        let ts = CLOCK;
        let table = proto.router.read().await;
        let ids: Vec<_> = table.buckets().iter().flat_map(|b| b.nodes())
            .filter(|n| !table.has_failures(&n.id)).map(|n| hex::encode(n.id)).collect();
        eprintln!("TAG {}", serde_json::json!({"ts":ts, "ids":ids, "targets":TARGETS}));
    }"""
before(network, "                if reached {\n                    maintenance::finish_join",
       snapshot.replace("TAG","REFRESH").replace("TARGETS","closest.len()"))
before(maintenance, "    look_up(proto, far, ksize, alpha).await;", "    let count = far.len();")
before(maintenance, "    proto.note_joined();\n    proto.start_synchronization",
       snapshot.replace("TAG","END").replace("TARGETS","count"))
before(transport, '                        log::debug!("RPC timeout', """
                        eprintln!("TIMEOUT {}", serde_json::json!({"ts":CLOCK,
                            "addr":format!("{:?}",addr),"kind":request.kind}));""")
