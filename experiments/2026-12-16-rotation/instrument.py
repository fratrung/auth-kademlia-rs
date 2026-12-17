"""Make a disposable instrumented testbed tree from the reference revision."""
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
root.mkdir()
revision = "bf87ed7cae4195f7c2e1bf0d73aa7b9558dd48ee"
paths = ["src", "testbed", "Cargo.toml", "examples", "scripts", "tests"]
files = subprocess.check_output(["git", "archive", revision, *paths])
subprocess.run(["tar", "-x", "-C", root], input=files, check=True)
shutil.copy("Cargo.lock", root / "Cargo.lock")


def change(file, anchor, code):
    path = root / file
    source = path.read_text()
    if source.count(anchor) != 1:
        raise ValueError(anchor)
    path.write_text(source.replace(anchor, code))


sync = "src/protocol/sync.rs"
if "--placement" in sys.argv:
    shutil.copy(sync, root / sync)
    change(sync, "        let excluded = self.check_placement(&wanted).await;",
           """        let started = std::time::Instant::now();
        let excluded = self.check_placement(&wanted).await;
        if !wanted.is_empty() {
            eprintln!("PLACEMENT {}", serde_json::json!({
                "us": started.elapsed().as_micros(),
                "listed": wanted.iter().map(|w| hex::encode(w.key)).collect::<Vec<_>>(),
                "excluded": excluded.iter().map(hex::encode).collect::<Vec<_>>()
            }));
        }""")
change(sync, "    closer_contacts + usize::from(router.node.distance_to(&target) < distance) < k",
       """    let count = closer_contacts + usize::from(router.node.distance_to(&target) < distance);
    if count < k {
        eprintln!("OBS list {} {} {}", hex::encode(node.id), hex::encode(key), count);
    }
    count < k""")

welcome = "src/protocol/welcome.rs"
if "--welcome" in sys.argv:
    shutil.copy(welcome, root / welcome)
    change(welcome, "                if should_replicate(&self.source_node, node, &key_node, &neighbors, self.ksize) {",
           """                let selected_here = should_replicate(&self.source_node, node, &key_node, &neighbors, self.ksize);
                let dist = node.distance_to(&key_node);
                let own = self.source_node.distance_to(&key_node);
                let previous = neighbors.first().is_none_or(|p| own < p.distance_to(&key_node))
                    && neighbors.last().is_none_or(|p| dist < p.distance_to(&key_node));
                if selected_here || previous {
                    let count = neighbors.iter().filter(|p| p.distance_to(&key_node) < dist).count()
                        + usize::from(own < dist);
                    let event = if !selected_here { "blocked" } else if !previous { "added" } else { "both" };
                    eprintln!("DEC {} {} {} {}", event, hex::encode(node.id), hex::encode(key), count);
                    if selected_here {
                        eprintln!("OBS welcome {} {} {}", hex::encode(node.id), hex::encode(key), count);
                    }
                }
                if selected_here {""")
else:
    change(welcome, "                if new_node_close && this_closest {",
           """                if new_node_close && this_closest {
                    let dist = node.distance_to(&key_node);
                    let count = neighbors.iter().filter(|p| p.distance_to(&key_node) < dist).count()
                        + usize::from(self_node.distance_to(&key_node) < dist);
                    eprintln!("OBS welcome {} {} {}", hex::encode(node.id), hex::encode(key), count);""")

# Count primary contacts without touching lookup timers. Observe before writing.
change(sync, "                        let taken = self.write_pulled(&key, record).await;",
       """                        let count = {
                            let target = Node::from_id(key);
                            let distance = self.source_node.distance_to(&target);
                            let table = self.router.read().await;
                            table.buckets().iter().flat_map(|b| b.nodes())
                                .filter(|n| n.distance_to(&target) < distance).count()
                        };
                        eprintln!("OBS receive {} {} {}", hex::encode(source.node.id), hex::encode(key), count);
                        let taken = self.write_pulled(&key, record).await;""")

# The controller uses the owner's public key hash as the expected credential.
node = "testbed/node.rs"
change(node, '        "update" => update(node).await,', """
        "update" => update(node).await,
        "expected" => {
            let identity = node.identity.lock().await;
            let Some(id) = identity.as_ref() else { return json!({"error":"no owner"}) };
            let Some(key) = key_of_did(&id.did) else { return json!({"error":"invalid DID"}) };
            let Ok(form) = auth_kademlia_rs::auth_handler::tree::tree_form(&key, id.current()) else {
                return json!({"error":"no record"});
            };
            json!({"hash":hex::encode(form.key_hash), "record":describe(id.current())})
        },
        "repair" => {
            let Some(did) = words.next() else { return json!({"error":"missing DID"}) };
            let Some(key) = key_of_did(did) else { return json!({"error":"invalid DID"}) };
            let Some(seq) = words.next().and_then(|x|x.parse::<u64>().ok()) else {
                return json!({"error":"missing seq"});
            };
            let Some(hash) = words.next().and_then(|x|hex::decode(x).ok())
                .and_then(|v| <[u8;32]>::try_from(v).ok()) else { return json!({"error":"hash"}) };
            let server = node.server.read().await;
            let Some(failed) = server.get(did).await else { return json!({"error":"missing record"}) };
            if server.storage.get(&key).as_deref() != Some(failed.as_slice()) {
                return json!({"error":"no matching local copy"});
            }
            let started = Instant::now();
            let found = server.repair(did, &failed, seq, &hash).await;
            json!({"failed":describe(&failed), "record":found.as_deref().map(describe),
                   "ms":elapsed_ms(started)})
        },""")
