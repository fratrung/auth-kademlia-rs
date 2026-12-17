"""Separate positive control where the closest twenty cannot list the DID."""
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
from restart import (closest, dht_key, drops, load_config, node_id, persistent_channels,
                     restart, save, storage)


def select(nodes, call):
    owner = nodes[0]
    for attempt in range(1, 257):
        did = call(owner, "new")["did"]
        group = closest(nodes, dht_key(did), 20)
        victim = group[-1]
        neighbours = closest([n for n in nodes if n != victim], node_id(victim), len(nodes)-1)
        if victim not in nodes[:3] and set(neighbours[:20]).isdisjoint(group):
            return attempt, did, group, victim, neighbours
    raise RuntimeError("No matching DID")


def control(path):
    cfg = load_config()
    if (cfg["nodes"], cfg["k"], cfg["alpha"], cfg["profile"], cfg["data_dir"], cfg["no_sync"]) != (
            154, 20, 3, "wan-eu", False, False):
        raise ValueError(cfg)
    nodes = [f"node-{i}" for i in range(1, 155)]
    start = drops()
    with ThreadPoolExecutor(8) as pool:
        with persistent_channels(pool, nodes, timeout=60) as call:
            stats = dict(zip(nodes, pool.map(lambda n: call(n, "stats"), nodes)))
            if any(s["node_id"] != node_id(n).hex() or s["records"] or s["live_contacts"] < 20
                   for n, s in stats.items()):
                raise ValueError("Check IDs and start with empty storage")
            attempts, did, group, victim, neighbours = select(nodes, call)
            if not all(pool.map(lambda n: call(n, "sync", did)["sync"]["finished"], nodes)):
                raise RuntimeError("Startup pulls still active")
            pub = call(nodes[0], "publish")
            time.sleep(2)
            before = dict(zip(nodes, pool.map(lambda n: storage(call, n), nodes)))
            if pub["did"] != did or any(before[n] != ({did: pub["record"]} if n in group else {})
                                        for n in nodes):
                raise ValueError("Unexpected placement")
        row = restart(pool, victim, {did: pub["record"]}, {did})
        time.sleep(2)
        with persistent_channels(pool, [victim], timeout=60) as call:
            later = storage(call, victim)
            again = call(victim, "get", did)
            logs = call(victim, "lookups")
            last = storage(call, victim)
        save(path, dict(config=cfg, stats=stats, attempts=attempts, publication=pub, before=before,
                        holders=group, victim=victim, neighbours=neighbours, trial=row,
                        later=later, again=again, logs=logs, last=last, drops=drops()-start))
        print(victim, "first other replica at", min(neighbours.index(n)+1 for n in group[:-1]))
        print(row["trace"], row["held"], row["reads"], row["logs"], again, last)


if __name__ == "__main__":
    control(Path(sys.argv[1]))
