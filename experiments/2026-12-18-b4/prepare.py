"""Install the B4 reader in a fresh disposable archive using the B3 topology."""
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
src = Path(sys.argv[1]).resolve() / "src/protocol"
if src == here.parents[1] / "src/protocol":
    raise ValueError("use a disposable tree")
base = (here.parent / "2026-12-18-b3/b3.rs").read_text()
prefix = base[:base.index("#[test]")]
driver = base[base.index("async fn read_case"):base.index("async fn recovery_case")]
driver = driver[:driver.index('    println!')] + """    report(&stdout, &peers);
}

""" + driver[driver.index("#[test]"):]
driver = driver.replace("0..3 {", "0..6 {").replace("B3", "B4").replace("::b3::", "::b4::")
code = prefix.replace("protocol::b3", "protocol::b4") + (here/"reader.rs").read_text() + driver
with (src/"b4.rs").open("x") as f:
    f.write(code)
with (src/"mod.rs").open("a") as f:
    print("\n#[cfg(test)] mod b4;", file=f)
contacts = src/"contacts.rs"
s = contacts.read_text()
marker = "let oldest = self.router.write().await.add_contact(node);"
if s.count(marker) != 1:
    raise ValueError("unexpected contacts source")
contacts.write_text(s.replace(marker, marker + "\n        #[cfg(test)] super::b4::CONTACT.notify_one();"))
