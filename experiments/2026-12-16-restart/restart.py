"""Restart one ephemeral testbed container at a time. Record storage before any GET."""
import gzip
import json
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testbed"))
from measure import closest, container, dht_key, load_config, node_id, persistent_channels, ready_after_restart


def drops():
    lines = Path("/proc/net/softnet_stat").read_text().splitlines()
    return sum(int(line.split()[1], 16) for line in lines)


def save(path, data):
    with gzip.open(path, "xt") as stream:
        json.dump(data, stream, separators=(",", ":"))


def load(path):
    with gzip.open(path) as stream:
        return json.load(stream)


def storage(call, node):
    return {entry["record"]["did"]: entry["record"] for entry in call(node, "storage")["records"]}


def restart(pool, node, records, due):
    name = container(node)
    label = '{{index .Config.Labels "com.docker.compose.project"}}'
    if subprocess.check_output(["docker", "inspect", "-f", label, name], text=True).strip() != "aktestbed":
        raise RuntimeError(name)
    start_drops = drops()
    subprocess.run(["docker", "kill", name], check=True, stdout=subprocess.DEVNULL)
    start = time.monotonic()
    subprocess.run(["docker", "start", name], check=True, stdout=subprocess.DEVNULL)
    if not ready_after_restart(node):
        raise RuntimeError(f"No control socket after restart of {node}")
    ready = time.monotonic()
    with persistent_channels(pool, [node], timeout=60) as call:
        probe = next(iter(records))
        while True:
            trace = call(node, "sync", probe)["sync"]
            if trace["finished"]:
                break
            if time.monotonic() - start > 120:
                raise TimeoutError(node)
            time.sleep(.025)
        finished = time.monotonic()
        initial = call(node, "stats")
        if initial["node_id"] != node_id(node).hex() or trace["lying"] or not trace["passes"]:
            raise ValueError((node, initial, trace))
        held = storage(call, node)
        origins = {d: call(node, "sync", d)["origin"] for d in held}
        order = list(records)
        random.Random(node).shuffle(order)
        # Read any absent responsibility first while routing is still cold.
        order.sort(key=lambda d: d not in due or d in held)
        call(node, "lookups")
        c0 = call(node, "counters")["counters"]
        reads = [call(node, "get", d) for d in order]
        logs = call(node, "lookups")["lookups"]
        c1 = call(node, "counters")["counters"]
        final = storage(call, node)
        return dict(node=node, ready_ms=(ready-start)*1000, observed_ms=(finished-start)*1000,
                    initial=initial, trace=trace, held=held, origins=origins, reads=reads,
                    logs=logs, counters=[c0, c1], final=final, end=call(node, "stats"),
                    drops=drops()-start_drops)


def run(root):
    cfg = load_config()
    setup = load(root / "before/setup.json.gz")
    if (cfg != setup["config"] or cfg["data_dir"] or cfg["no_sync"]
            or cfg["k"] != 20 or cfg["alpha"] != 3):
        raise ValueError(cfg)
    nodes = list(setup["stats"])
    records = {p["did"]: p["record"] for p in load(root / "before/publications.json.gz").values()}
    holders = {d: closest(nodes, dht_key(d), 20) for d in records}
    sequence = nodes.copy()
    random.Random(20261216).shuffle(sequence)
    trials = root / "trials"
    trials.mkdir()
    with ThreadPoolExecutor(8) as pool:
        for i, n in enumerate(sequence, 1):
            due = {d for d, group in holders.items() if n in group}
            trial = restart(pool, n, records, due)
            save(trials / f"{i:03}.json.gz", trial)
            if i == 1 or i % 25 == 0:
                print(i, n, "expected", len(due), "held", len(trial["held"]), flush=True)
            if trial["drops"] or trial["logs"]["dropped"]:
                raise RuntimeError(f"Host or log drops at {n}")
        with persistent_channels(pool, nodes, timeout=60) as call:
            snapshots = pool.map(lambda n: storage(call, n), nodes)
            save(root / "final.json.gz", dict(zip(nodes, snapshots)))
    save(root / "trials.json.gz", [load(p) for p in sorted(trials.glob("*.json.gz"))])


if __name__ == "__main__":
    run(Path(sys.argv[1]))
