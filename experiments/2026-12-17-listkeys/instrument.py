"""Add read-only placement decisions to the disposable 2B welcome build."""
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
        // Diagnostic build only. Keep the queue of fetches unchanged.
        if !wanted.is_empty() {
            let before = self.counters();
            let start = std::time::Instant::now();
            let mut rows = Vec::new();
            for item in &wanted {
                let target = Node::from_id(item.key);
                let nearest = self.router.read().await.find_neighbors(&target, None);
                let distance = self.source_node.distance_to(&target);
                let local = nearest.iter().filter(|n| n.distance_to(&target) < distance).count();
                let tick = std::time::Instant::now();
                let found = crate::crawling::NodeSpiderCrawl::new(
                    Arc::clone(self), target, nearest, self.ksize, self.alpha
                ).find_lookup_nodes().await;
                rows.push(serde_json::json!({
                    "key": hex::encode(item.key), "local": local,
                    "us": tick.elapsed().as_micros(), "cut": found.cut_short,
                    "silent": found.unresponsive,
                    "ids": found.nodes.iter().map(|n| hex::encode(n.id)).collect::<Vec<_>>()
                }));
            }
            let us = start.elapsed().as_micros();
            let after = self.counters();
            for row in rows {
                eprintln!("FILTER {}", row);
            }
            eprintln!("COST {}", serde_json::json!({"us":us, "before":before, "after":after}));
        }"""))

if "--replay" in sys.argv:
    # Each restarted container gets only its historical key list, via docker cp.
    text = sync.read_text()
    start = text.index("        if !wanted.is_empty() {", text.index("// Diagnostic build"))
    end = text.index("            let before = self.counters();", start)
    text = text[:start] + """
        if let Ok(keys) = std::fs::read_to_string("/tmp/replay-keys") {
""" + text[end:]
    text = text.replace("for item in &wanted {\n                let target = Node::from_id(item.key);",
                        """for line in keys.lines() {
                let mut key = [0u8; ID_LEN];
                if hex::decode_to_slice(line, &mut key).is_err() {
                    continue;
                }
                let target = Node::from_id(key);""")
    text = text.replace('"key": hex::encode(item.key)', '"key": hex::encode(key)')
    if "for line in keys.lines()" not in text:
        raise ValueError("Missing replay loop")
    sync.write_text(text)
