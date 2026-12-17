"""Probe the archived 2B key sets on fresh restarts without publishing records."""
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory

previous = Path(__file__).resolve().parents[1] / "2026-12-16-rotation"
sys.path.insert(0, str(previous))
from prepare import container, dht_key, drops, load, load_config, node_id, save, victims
from measure import ctl, ready_after_restart

root = Path(sys.argv[1])
root.mkdir()
cfg = load_config()
if (cfg["image"], cfg["nodes"], cfg["k"], cfg["alpha"], cfg["profile"],
    cfg["data_dir"], cfg["no_sync"]) != ("auth-kademlia-testbed:replay2c-bf87ed7",
                                         127, 20, 3, "wan-eu", False, False):
    raise ValueError(cfg)
history = load(previous/"welcome/raw/trials.gz")
if [t["node"] for t in history] != victims:
    raise ValueError("Unexpected history")
start = drops()
traces = {}
with TemporaryDirectory() as work:
    keys = Path(work)/"keys"
    for t in history:
        n = t["node"]
        c = container(n)
        probe = next(iter(t["held"]))
        if (not ctl(n,"sync",probe)["sync"]["finished"] or ctl(n,"stats")["records"]
                or any(info["pass"] != 1 for info in t["origins"].values())):
            raise RuntimeError(n)
        keys.write_text("".join(dht_key(d).hex()+"\n" for d in t["held"]))
        label = '{{index .Config.Labels "com.docker.compose.project"}}'
        if subprocess.check_output(["docker","inspect","-f",label,c], text=True).strip() != "aktestbed":
            raise RuntimeError(c)
        subprocess.run(["docker","cp",keys,c+":/tmp/replay-keys"],check=True)
        for action in ("kill", "start"):
            subprocess.run(["docker",action,c],check=True,stdout=subprocess.DEVNULL)
        if not ready_after_restart(n):
            raise RuntimeError(n)
        end = time.monotonic()+120
        while time.monotonic() < end:
            trace = ctl(n,"sync",probe)["sync"]
            if trace["finished"]:
                break
            time.sleep(.05)
        stats = ctl(n,"stats")
        if (not trace["finished"] or stats["node_id"] != node_id(n).hex()
                or stats["records"] or drops() != start):
            raise RuntimeError((n,trace,stats))
        traces[n] = trace
if any(ctl(n, "stats")["node_id"] != node_id(n).hex() for n in victims):
    raise RuntimeError("Missing restarted node")
save(root/"run.gz", dict(config=cfg, traces=traces, drops=drops()-start))
