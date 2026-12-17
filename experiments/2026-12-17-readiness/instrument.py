"""Measure application readiness without the synchronization barrier of 2D."""
from pathlib import Path
import subprocess
import sys

tree = Path(sys.argv[1])
budget = Path(__file__).resolve().parents[1] / "2026-12-17-budget"
subprocess.run([sys.executable,budget/"instrument.py",tree],check=True)


def edit(file, first, end, new):
    path = tree/file
    text = path.read_text()
    i = text.index(first)
    j = text.index(end,i+len(first)) if end else i+len(first)
    path.write_text(text[:i]+new+text[j:])


sync = "src/protocol/sync.rs"
edit(sync,"            // Pause the selected","            let start = tokio", """
            let mut excluded = HashSet::new();
""")
edit(sync,"            let mut keys: Vec<_>",'            if mode != "base"', """
            let keys: Vec<_> = wanted.iter().map(|item| item.key).collect();
""")
edit(sync,"            let after = self.counters();","        let sources: Vec<Source>", """
            for row in &rows {
                if row["decision"] == "exclude" {
                    excluded.insert(row["key"].clone());
                }
            }
            eprintln!("FILTER {}", serde_json::json!({"us":us,"rows":rows,"mode":mode}));
            wanted.retain(|w| !excluded.contains(&serde_json::Value::String(hex::encode(w.key))));
        }
""")
edit(sync,"        let wanted = merge(&lists);",None,"        let mut wanted = merge(&lists);")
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
