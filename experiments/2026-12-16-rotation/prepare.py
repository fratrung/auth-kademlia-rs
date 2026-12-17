"""Make extra copies through normal startup pulls on the instrumented Docker testbed."""
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "2026-12-16-restart"))
from restart import (closest, container, dht_key, drops, load, load_config, node_id,
                     persistent_channels, restart, save, storage)

nodes = [f"node-{i}" for i in range(1, 128)]
victims = random.Random(20261216).sample(nodes[3:], 64)
owners = [n for n in nodes if n not in victims]


def snapshots(pool, call):
    return dict(zip(nodes, pool.map(lambda n: storage(call, n), nodes)))


def reads(call, dids):
    def read(n):
        order = list(dids)
        random.Random(n).shuffle(order)
        return [call(n, "get", d) for d in order]

    with ThreadPoolExecutor(4) as readers:
        return dict(zip(nodes, readers.map(read, nodes)))


def observations(n):
    lines = subprocess.check_output(["docker", "logs", container(n)], stderr=subprocess.STDOUT)
    return [s.decode().split()[1:] for s in lines.splitlines() if s.startswith(b"OBS ")]


def prepare(root):
    cfg = load_config()
    tag = "welcome2b" if "--welcome" in sys.argv else "rotation2b"
    if "--shadow" in sys.argv:
        tag = "shadow2c"
    if "--placement" in sys.argv:
        tag = "placement2b"
    if (cfg["image"], cfg["nodes"], cfg["k"], cfg["alpha"], cfg["profile"],
        cfg["data_dir"], cfg["no_sync"]) != (f"auth-kademlia-testbed:{tag}-bf87ed7",
                                             127, 20, 3, "wan-eu", False, False):
        raise ValueError(cfg)
    root.mkdir()
    start = drops()
    with ThreadPoolExecutor(8) as pool:
        with persistent_channels(pool, nodes, timeout=60) as call:
            for n in nodes:
                stats = call(n, "stats")
                if (stats["node_id"] != node_id(n).hex() or stats["records"] or
                    not call(n, "sync", "did:iiot:"+"A"*43)["sync"]["finished"]):
                    raise RuntimeError(n)
            pubs = {n: call(n, "publish") for n in owners}
            records = {p["did"]: p["record"] for p in pubs.values()}
            groups = {d: closest(nodes, dht_key(d), 20) for d in records}
            time.sleep(2)
            before = snapshots(pool, call)
            if len(records) != len(owners) or any(
                before[n] != {d: records[d] for d in records if n in groups[d]} for n in nodes):
                raise ValueError("Check initial V0 placement")
            baseline = reads(call, records)
            save(root/"base.gz", dict(config=cfg, pubs=pubs, groups=groups, before=before,
                                      baseline=baseline, drops=start, order=victims))
        trials = []
        for n in victims:
            t = restart(pool, n, records, {d for d in groups if n in groups[d]})
            trials.append(t)
            if t["drops"] or t["logs"]["dropped"]:
                raise RuntimeError(n)
        save(root/"trials.gz", trials)
        with persistent_channels(pool, nodes, timeout=60) as call:
            after = snapshots(pool, call)
            origins = {n: {d: call(n, "sync", d)["origin"] for d in after[n] if n not in groups[d]}
                       for n in nodes}
        evidence = dict(zip(nodes, pool.map(observations, nodes)))
        save(root/"v0.gz", dict(held=after, origins=origins, evidence=evidence, drops=drops()))
        print("Extra copies", sum(map(len, origins.values())), "drops", drops()-start)


if __name__ == "__main__":
    prepare(Path(sys.argv[1]))
