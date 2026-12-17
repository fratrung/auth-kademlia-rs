"""Build the experiment in an otherwise unchanged, disposable reference tree."""
import shutil
import subprocess
import sys
from pathlib import Path

tree = Path(sys.argv[1])
tree.mkdir()
rev = "df60a92d8de8dfe3fd0e0dbb722917fa4c96ea3d"
files = subprocess.check_output(["git","archive",rev,"Cargo.toml","src","tests","examples","scripts","testbed"])
subprocess.run(["tar","-x","-C",tree],input=files,check=True)
shutil.copy("Cargo.lock",tree/"Cargo.lock")
sync = tree/"src/protocol/sync.rs"
text = sync.read_text()
anchor = "rand::thread_rng().gen_range(30_000..=35_000)"
if text.count(anchor)!=1:
    raise ValueError(anchor)
text = text.replace(anchor,"u16::from_be_bytes([protocol.source_node.id[0], protocol.source_node.id[1]]) as u64")
sync.write_text(text.replace("    mod retry;", "    mod retry;\n    mod timing;"))
shutil.copy(Path(__file__).with_name("timing.rs"),sync.parent/"sync/tests/timing.rs")
