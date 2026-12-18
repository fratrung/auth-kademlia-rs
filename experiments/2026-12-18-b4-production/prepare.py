"""Install the local B4 fixture against the actual Server API in an isolated tree."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
src = Path(sys.argv[1]).resolve() / "src/protocol"
if src == here.parents[1] / "src/protocol":
    raise ValueError("use a disposable tree")
base = (here.parent / "2026-12-18-b3/b3.rs").read_text()
reader = (here.parent / "2026-12-18-b4/reader.rs").read_text()
checks = (here.parent / "2026-12-18-b4-checks/checks.rs").read_text()
prefix = base[:base.index("#[test]")].replace("protocol::b3", "protocol::b4")
prefix = prefix.replace("KademliaProtocol as Protocol", "AuthKademliaProtocol as Protocol")
# Keep the historical B3 fixture tied to its original revision.
prefix = prefix.replace("        20,\n        3,\n        handler(),",
                        "        crate::protocol::AuthKademliaConfig::default(),\n        handler(),")
prefix = prefix.replace("        None,\n    ))", '        None,\n    ).expect("protocol"))')
prefix = prefix.replace("Server::new(handler(), 20, 3, Some(key), None, false)",
                        'Server::try_from(crate::network::ServerConfig { node_id: Some(key), '
                        '..crate::network::ServerConfig::new(handler()) }).expect("server")')
probe = reader[reader.index("async fn probe"):reader.index("#[test]")].replace(
    "p.is_bootstrapping()", "a.bootstrap_pending()").replace(
    "    let p = a.protocol.as_ref().unwrap();", "")
report = reader[reader.index("fn report("):]
code = checks[:checks.index("async fn burst")].replace("use tokio::sync::watch;", "")
# Record only API-level calls. Both admission and retry are inside Server::get.
code += """
async fn burst(a: &Server, c: &Value, t: Instant) -> Vec<Vec<Value>> {
    join_all(c["batch"].as_array().unwrap().iter().map(|did| async move {
        vec![probe(a, did, t).await]
    })).await
}
"""
code += checks[checks.index("#[test]"):checks.index("        let (tx, rx)")].replace(
    "let a = Arc::new(receiver(id(c[\"node\"].as_u64().unwrap() as usize)).await);",
    "let mut s = receiver(id(c[\"node\"].as_u64().unwrap() as usize)).await;").replace(
    "        let p = a.protocol.as_ref().unwrap();", "")
code += """
        let mut reads = vec![];
        let (joined, ok) = if c["early"]==true {
            s.bootstrap_background(seeds).unwrap();
            let join = async {
                let found = s.wait_bootstrap().await;
                (t.elapsed().as_micros(),found)
            };
            let (result,batch) = tokio::join!(join,burst(&s,&c,t));
            reads=batch;
            result
        } else {
            let peers = s.bootstrap(seeds).await;
            let end=t.elapsed().as_micros();
            reads=burst(&s,&c,t).await;
            (end,!peers.is_empty())
        };
        let p=s.protocol.as_ref().unwrap();
        let recovered = if c["case"]=="offline" {
            vec![]
        } else {
            timeout(Duration::from_secs(22),synced(p)).await.unwrap();
            if c["case"]=="return" { burst(&s,&c,t).await } else {vec![]}
        };
"""
code += checks[checks.index("        sleep(Duration::from_millis(100))"):].replace(
    '"nearest":n,"initial_isolation":isolated', '"ok":ok,"recovered":recovered').replace(
    '"live":a.stats()', '"live":s.stats()').replace('"storage":a.storage', '"storage":s.storage').replace(
    "        let mut s = Arc::into_inner(a).unwrap();", "")
code = code.replace("let mut reads = vec![];", "let reads;")
with (src/"b4.rs").open("x") as f:
    f.write(prefix + probe + report + code)
with (src/"mod.rs").open("a") as f:
    print("\n#[cfg(test)] mod b4;", file=f)
