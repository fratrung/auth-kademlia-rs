"""Diagnostic code in a disposable 2B tree. No fetch is suppressed."""
from pathlib import Path
import subprocess
import sys

tree = Path(sys.argv[1])
previous = Path(__file__).resolve().parents[1] / "2026-12-16-rotation"
subprocess.run([sys.executable, previous/"instrument.py", tree, "--welcome"], check=True)
sync = tree / "src/protocol/sync.rs"
text = sync.read_text()
anchor = "        progress.listed = wanted.len();"
if text.count(anchor) != 1:
    raise ValueError(anchor)
sync.write_text(text.replace(anchor, anchor + """
        if let Ok(mode) = std::fs::read_to_string("/tmp/mode") {
            // Pause the selected contact only after all lists have arrived.
            let gate = std::time::Instant::now();
            let ready = std::fs::write("/tmp/ready", b"yes").is_ok();
            while !std::path::Path::new("/tmp/go").exists() && gate.elapsed().as_secs() < 4 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let gated = ready && std::path::Path::new("/tmp/go").exists();
            let wait = gate.elapsed().as_micros();
            let before = self.counters();
            let start = tokio::time::Instant::now();
            let deadline = start + Duration::from_secs(2);
            let mut rows = Vec::new();
            let mut keys: Vec<_> = wanted.iter().map(|item| item.key).collect();
            if let Ok(history) = std::fs::read_to_string("/tmp/history") {
                for line in history.lines() {
                    let mut key = [0u8; ID_LEN];
                    if hex::decode_to_slice(line, &mut key).is_ok() {
                        keys.push(key);
                    }
                }
            }
            if mode != "base" {
                let jobs = futures::stream::iter(keys)
                    .map(|key| {
                        let local_first = mode == "hybrid";
                        async move {
                            let target = Node::from_id(key);
                            let distance = self.source_node.distance_to(&target);
                            let nearest = self.router.read().await.find_neighbors(&target, None);
                            let closer = nearest.iter().filter(|n| n.distance_to(&target) < distance).count();
                            let mut row = serde_json::json!({"key":hex::encode(key),"local":closer});
                            let now = tokio::time::Instant::now();
                            if local_first && closer >= self.ksize {
                                row["decision"] = "local".into();
                            } else if now >= deadline {
                                row["decision"] = "budget".into();
                            } else {
                                let lookup = crate::crawling::NodeSpiderCrawl::new(
                                    Arc::clone(self), target.clone(), nearest, self.ksize, self.alpha
                                ).find_lookup_nodes();
                                let until = deadline.min(now + Duration::from_millis(350));
                                let decision = match tokio::time::timeout_at(until, lookup).await {
                                    Err(_) => "timeout",
                                    Ok(found) => {
                                        let count = found.nodes.iter().filter(|p| p.distance_to(&target) < distance).count();
                                        row["closer"] = count.into();
                                        if found.cut_short || found.unresponsive > 0 || found.nodes.len() < self.ksize {
                                            "incomplete"
                                        } else if count >= self.ksize { "exclude" } else { "keep" }
                                    }
                                };
                                row["decision"] = decision.into();
                            }
                            row
                        }
                    }).buffer_unordered(if mode == "serial" { 1 } else { 3 });
                rows = jobs.collect::<Vec<_>>().await;
            }
            let us = start.elapsed().as_micros();
            let after = self.counters();
            eprintln!("BATCH {}", serde_json::json!({"mode":mode,"rows":rows,"us":us,
                "before":before,"after":after,"wait":wait,"gated":gated,
                "keys":wanted.iter().map(|w| hex::encode(w.key)).collect::<Vec<_>>() }));
        }"""))
