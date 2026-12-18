"""Install B3 test-only helpers in a fresh disposable source archive."""
from pathlib import Path
import shutil
import sys

src = Path(sys.argv[1]).resolve() / "src"
if src == Path(__file__).resolve().parents[2] / "src":
    raise ValueError("use a disposable tree")
shutil.copy(Path(__file__).with_name("b3.rs"), src/"protocol/b3.rs")
with (src/"protocol/mod.rs").open("a") as out:
    print("\n#[cfg(test)] mod b3;", file=out)
with (src/"routing.rs").open("a") as out:
    print("""
#[cfg(test)]
impl KBucket {
    pub(crate) fn b3_age(&self) {
        self.last_updated.store(now_secs()-3601, Ordering::Relaxed);
    }
}""", file=out)
with (src/"network/maintenance.rs").open("a") as out:
    print("""
#[cfg(test)]
impl Server {
    pub(crate) async fn b3_refresh(&self) -> usize {
        let p = self.protocol.as_ref().unwrap();
        for b in p.router.read().await.buckets() { b.b3_age(); }
        let ids = p.get_refresh_ids().await;
        let count = ids.len();
        look_up(p,ids,self.ksize,self.alpha).await;
        count
    }
}""", file=out)
