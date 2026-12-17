"""Matched restarts on a disposable testbed. Suspend one peer after listing."""
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import time

previous = Path(__file__).resolve().parents[1] / "2026-12-16-rotation"
sys.path.insert(0, str(previous))
from prepare import (closest, container, dht_key, drops, load, load_config, node_id,
                     nodes, owners, persistent_channels, save, snapshots, storage, victims)

root = Path(sys.argv[1])
cfg = load_config()
if (cfg["image"], cfg["nodes"], cfg["k"], cfg["alpha"], cfg["profile"],
    cfg["data_dir"], cfg["no_sync"]) != ("auth-kademlia-testbed:budget2d",
                                         127, 20, 3, "wan-eu", False, False):
    raise ValueError(cfg)
root.mkdir()
start = drops()
historic = load(previous/"welcome/raw/trials.gz")
groups = load(previous/"welcome/raw/base.gz")["groups"]
history = {t["node"]: list(t["held"]) for t in historic}
sample = sorted(victims, key=lambda n: -sum(n not in groups[d] for d in history[n]))[:6]


def docker(*args):
    return subprocess.check_output(["docker", *args], stderr=subprocess.STDOUT, timeout=20)


def trial(pool, n, mode, scenario):
    c = container(n)
    target = partner[n]
    peer = container(target)
    for name in (c, peer):
        label = '{{index .Config.Labels "com.docker.compose.project"}}'
        if docker("inspect","-f",label,name).strip() != b"aktestbed":
            raise ValueError(name)
    keys = history[n] if scenario == "mixed" else []
    docker("exec", c, "sh", "-ec", """
        rm -f /tmp/ready /tmp/go
        printf %s "$1" > /tmp/mode
        printf %s "$2" > /tmp/history
    """, "setup", mode, "".join(dht_key(d).hex()+"\n" for d in keys))
    docker("kill",c)
    docker("start",c)
    docker("exec",c,"sh","-ec","until test -f /tmp/ready; do sleep .02; done")
    paused = scenario == "silent"
    if paused:
        docker("pause",peer)
    try:
        with persistent_channels(pool,[n],timeout=20) as call:
            docker("exec",c,"touch","/tmp/go")
            begin = time.monotonic()
            while time.monotonic()-begin < 35:
                trace = call(n,"sync",next(iter(records)))["sync"]
                if trace["passes"] and trace["passes"][0]["result"]:
                    break
                time.sleep(.01)
            elapsed = (time.monotonic()-begin)*1000
            held = storage(call,n)
            stats = call(n,"stats")
    finally:
        if paused:
            docker("unpause",peer)
    if not trace["finished"]:
        raise RuntimeError((n,trace))
    batch = [json.loads(s[6:]) for s in docker("logs",c).splitlines() if s.startswith(b"BATCH ")][-1]
    if (not batch["gated"] or batch["mode"] != mode or stats["node_id"] != node_id(n).hex()
            or drops() != start or any(records[d] != r for d,r in held.items())):
        raise RuntimeError((n,mode,stats))
    return dict(node=n,mode=mode,scenario=scenario,peer=target,trace=trace,batch=batch,
                elapsed_ms=elapsed,held=list(held),history=keys,drops=drops()-start)


with ThreadPoolExecutor(8) as pool:
    with persistent_channels(pool,nodes,timeout=60) as call:
        for n in nodes:
            stats = call(n,"stats")
            if (stats["node_id"] != node_id(n).hex() or stats["records"] or
                    not call(n,"sync","did:iiot:"+"A"*43)["sync"]["finished"]):
                raise ValueError(n)
        pubs = [call(n,"publish") for n in owners]
        records = {p["did"]:p["record"] for p in pubs}
        due = {d:closest(nodes,dht_key(d),20) for d in records}
        time.sleep(2)
        before = snapshots(pool,call)
        if len(records) != 63 or any(before[n] != {d:records[d] for d in due if n in due[d]} for n in nodes):
            raise RuntimeError("Initial placement")
        partner = {n:Counter(p for group in due.values() if n in group
                             for p in group if p in owners).most_common(1)[0][0] for n in sample}
        save(root/"base.gz",dict(config=cfg,sample=sample,partner=partner,due=due))
    index = 0
    for scenario in ("silent","healthy","mixed"):
        modes = ["parallel","hybrid"] if scenario == "mixed" else ["base","serial","parallel","hybrid"]
        for i,n in enumerate(sample):
            offset = i % len(modes)
            for mode in modes[offset:]+modes[:offset]:
                result = trial(pool,n,mode,scenario)
                index += 1
                save(root/f"{index:02}.gz",result)
            print(scenario,n,index,flush=True)
