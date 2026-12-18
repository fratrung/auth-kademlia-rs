"""Add two controlled follow-ups to the disposable B4 checks tree only."""
from pathlib import Path
import sys

path = Path(sys.argv[1]).resolve() / "src/protocol/b4.rs"
if path == Path(__file__).resolve().parents[2] / "src/protocol/b4.rs":
    raise ValueError("use a disposable tree")
code = path.read_text()


def change(old, new):
    global code
    if code.count(old) != 1:
        raise ValueError(old)
    code = code.replace(old, new)


change("    join_all(batch.iter().map(|did| {", """
    let limit = if c["case"]=="four" {4} else {batch.len()};
    let gate = tokio::sync::Semaphore::new(limit);
    join_all(batch.iter().map(|did| {
        let gate = &gate;""")
change("let first = probe(a, did, t).await;", """let first = {
                let _permit=gate.acquire().await.unwrap();
                probe(a,did,t).await
            };""")
change("attempts.push(probe(a, did, t).await);", """let _permit=gate.acquire().await.unwrap();
                attempts.push(probe(a,did,t).await);""")
change('("offline", 1..=3)', '("stop", 1..=3) | ("offline", 1..=3)')
change('sleep(Duration::from_millis(1500)).await;', 'assert_eq!(c["case"],"stop");')
change("let node = RECEIVERS[trial];", "let node = RECEIVERS[trial % 3];")
code = code[:code.index("#[test]\nfn checks()")] + """
#[test]
fn contrast() {
    let pool=records();
    for trial in 0..15 {
        for same in [false,true] {
            for early in [trial%2==0,trial%2!=0] {
                let order=if (trial/3)%2==0 {["open","four"]} else {["four","open"]};
                for case in order {
                    run(scenario(&pool,case,trial,early,32,same));
                }
            }
        }
        if trial<3 {run(scenario(&pool,"stop",trial,true,16,false));}
    }
}
"""
path.write_text(code)
