"""Repeat the baseline four-reader workload after all individual restart probes."""
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
from restart import drops, load, load_config, persistent_channels, save, storage

root = Path(sys.argv[1])
setup = load(root / "before/setup.json.gz")
nodes = list(setup["stats"])
dids = [p["did"] for p in load(root / "before/publications.json.gz").values()]
if setup["config"] != load_config() or not (root / "final.json.gz").is_file():
    raise ValueError("Check testbed and finish all restart probes first")


def read_all(node):
    order = dids.copy()
    random.Random(node).shuffle(order)
    return [call(node, "get", d) for d in order]


with ThreadPoolExecutor(8) as pool, persistent_channels(pool, nodes, timeout=60) as call:
    start = drops()
    list(pool.map(lambda n: call(n, "lookups"), nodes))
    with ThreadPoolExecutor(4) as readers:
        reads = dict(zip(nodes, readers.map(read_all, nodes)))
    logs = dict(zip(nodes, pool.map(lambda n: call(n, "lookups")["lookups"], nodes)))
    time.sleep(2)
    snapshots = dict(zip(nodes, pool.map(lambda n: storage(call, n), nodes)))
    save(root / "repeat.json.gz", dict(reads=reads, logs=logs, storage=snapshots, drops=drops()-start))
