"""One stable network. Run after testbed up, with an empty storage on every node."""
import gzip
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testbed"))
from measure import load_config, node_id, persistent_channels

NODES = [f"node-{i}" for i in range(1, 128)]
PROBE = "did:iiot:" + "A" * 43


def drops():
    lines = Path("/proc/net/softnet_stat").read_text().splitlines()
    return sum(int(line.split()[1], 16) for line in lines)


def measure(pool, call, output):
    def all_nodes(*cmd):
        return dict(zip(NODES, pool.map(lambda n: call(n, *cmd), NODES)))

    def save(name, value):
        with gzip.open(output / (name + ".json.gz"), "xt") as stream:
            json.dump(value, stream, separators=(",", ":"))

    config = load_config()
    if (config["nodes"], config["k"], config["alpha"], config["profile"]) != (127, 20, 3, "wan-eu"):
        raise ValueError(config)
    stats = all_nodes("stats")
    for n, s in stats.items():
        if s["node_id"] != node_id(n).hex() or s["records"] or s["live_contacts"] < 20:
            raise ValueError((n, s))
    traces = all_nodes("sync", PROBE)
    if not all(t["sync"]["finished"] and not t["sync"]["lying"] for t in traces.values()):
        raise ValueError("Wait for all startup pulls to finish")
    save("setup", dict(config=config, stats=stats, sync=traces, drops=drops()))
    pubs = {n: call(n, "publish") for n in NODES}
    save("publications", pubs)
    dids = [p["did"] for p in pubs.values()]
    if len(set(dids)) != len(NODES):
        raise ValueError("Duplicate DID")
    time.sleep(2)
    save("before", all_nodes("storage"))
    all_nodes("lookups")
    save("counters_before", all_nodes("counters"))
    print("Published 127 DIDs. Starting reads.", flush=True)

    def read_all(n):
        order = dids.copy()
        random.Random(n).shuffle(order)
        return [call(n, "get", did) for did in order]

    # One outstanding read per reader. Keep aggregate load bounded.
    with ThreadPoolExecutor(4) as readers:
        results = dict(zip(NODES, readers.map(read_all, NODES)))
    save("reads", results)
    save("logs", all_nodes("lookups"))
    time.sleep(2)
    save("counters_after", all_nodes("counters"))
    save("after", all_nodes("storage"))
    save("end", dict(stats=all_nodes("stats"), drops=drops()))
    print("All reads and snapshots recorded.", flush=True)


if __name__ == "__main__":
    output = Path(sys.argv[1])
    output.mkdir()
    with ThreadPoolExecutor(8) as pool, persistent_channels(pool, NODES, timeout=60) as call:
        measure(pool, call, output)
