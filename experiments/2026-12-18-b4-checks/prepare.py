"""Reuse the B4 first-contact event, RPC probes, sockets and counters."""
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
tree = Path(sys.argv[1]).resolve()
subprocess.run([sys.executable, here.parent/"2026-12-18-b4/prepare.py", tree], check=True)
path = tree/"src/protocol/b4.rs"
base = path.read_text()
prefix = base[:base.index("#[test]")]
report = base[base.index("fn report("):base.index("async fn read_case(")]
path.write_text(prefix + report + (here/"checks.rs").read_text())
