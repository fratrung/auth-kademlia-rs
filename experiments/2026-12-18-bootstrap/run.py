"""Measure PONG, remote GET and placement against one host clock."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import time

previous = Path(__file__).resolve().parents[1] / "2026-12-16-rotation"
sys.path.insert(0,str(previous))
from prepare import (closest, container, dht_key, drops, load_config, node_id,
                     nodes, owners, persistent_channels, save, snapshots, storage, victims)
from measure import ready_after_restart

root = Path(sys.argv[1])
cfg = load_config()
if (cfg["image"],cfg["nodes"],cfg["k"],cfg["alpha"],cfg["profile"],
    cfg["data_dir"],cfg["no_sync"]) != ("auth-kademlia-testbed:bootstrap-b1",
                                         127,20,3,"wan-eu",False,False):
    raise ValueError(cfg)
root.mkdir()
start = drops()


def docker(*args):
    return subprocess.check_output(["docker",*args],stderr=subprocess.STDOUT,timeout=20)


def scenarios(n, j):
    ranked = closest([p for p in nodes if p != n], node_id(n), 126)
    eligible = [p for p in ranked if p not in nodes[:3]]
    return {
        "healthy": [],
        "seed": [nodes[1+j%2]],
        "near": [eligible[j%5]],
        "far": [eligible[29+9*j]],
        "three": eligible[5:8],
    }


def trial(pool, n, mode, silent, probe):
    due = [d for d,g in groups.items() if n in g]
    c = container(n)
    peers = list(map(container, silent))
    for name in [c, *peers]:
        label = '{{index .Config.Labels "com.docker.compose.project"}}'
        if docker("inspect","-f",label,name).strip()!=b"aktestbed":
            raise ValueError(name)
    docker("exec", c, "sh", "-ec", 'printf %s "$1" > /tmp/targets',
           "setup", "\n".join([probe,*due]))
    docker("kill",c)
    paused = []
    resumed = None
    try:
        for peer in peers:
            docker("pause",peer)
            paused.append(peer)
        zero = time.time_ns()
        docker("start",c)
        if not ready_after_restart(n):
            raise RuntimeError(n)
        if paused:
            docker("unpause",*paused)
            paused.clear()
            resumed = (time.time_ns()-zero)/1e6
        with persistent_channels(pool,[n],timeout=30) as call:
            while True:
                trace = call(n,"sync",probe)["sync"]
                elapsed = (time.time_ns()-zero)/1e9
                if trace["finished"]:
                    break
                if elapsed>120:
                    raise RuntimeError(trace)
                time.sleep(.025 if elapsed<7 else .2)
            time.sleep(.1)
            held = storage(call,n)
            stats = call(n,"stats")
    finally:
        if paused:
            docker("unpause",*paused)
    def logs(name):
        return docker("logs","--since",f"{zero//10**9}.{zero%10**9:09}",name).decode().splitlines()
    prefix = "PONG "+node_id(n).hex()+" "
    pongs = [int(s.split()[2]) for s in logs(container("node-1")) if s.startswith(prefix)]
    lines = logs(c)
    def events(tag):
        return [json.loads(s.split(" ",1)[1]) for s in lines if s.startswith(tag+" ")]
    if (stats["node_id"]!=node_id(n).hex() or drops()!=start or any(records[d]!=r for d,r in held.items())):
        raise RuntimeError((n,stats))
    return dict(n=n,mode=mode,silent=silent,resumed_ms=resumed,zero_ns=zero,
                probe=probe,held=list(held),trace=trace,pongs_us=pongs,resolve=events("RESOLVE"),
                aligned_ms=events("ALIGNED"),passes_us=events("PASS"),
                stages={tag:events(tag) for tag in
                        ["BEGIN","SEED","OWN","REFRESH","END","TIMEOUT"]},
                drops=drops()-start)


with ThreadPoolExecutor(8) as pool:
    with persistent_channels(pool,nodes,timeout=60) as call:
        for n in nodes:
            stats = call(n,"stats")
            if (stats["node_id"]!=node_id(n).hex() or stats["records"] or
                    not call(n,"sync","did:iiot:"+"A"*43)["sync"]["finished"]):
                raise ValueError(n)
        pubs = [call(n,"publish") for n in owners]
        records = {p["did"]:p["record"] for p in pubs}
        groups = {d:closest(nodes,dht_key(d),20) for d in records}
        time.sleep(2)
        before = snapshots(pool,call)
        if len(records)!=63 or any(before[n]!={d:records[d] for d in groups if n in groups[d]} for n in nodes):
            raise RuntimeError("Initial placement")
        save(root/"base.gz",dict(config=cfg,records=records,groups=groups))
    i = 0
    for j,n in enumerate(victims[:10]):
        cases = scenarios(n,j)
        exclude = {n}.union(*cases.values())
        probe = next(d for d,g in groups.items() if exclude.isdisjoint(g))
        order = list(cases)
        offset = j % len(order)
        for mode in order[offset:]+order[:offset]:
            t = trial(pool,n,mode,cases[mode],probe)
            i += 1
            save(root/f"{i:02}.gz",t)
            stages = t["stages"]
            print(i,n,mode,len(t["resolve"]),len(t["passes_us"]),
                  stages["TIMEOUT"],flush=True)
            if any(len(stages[k])!=1 for k in ("BEGIN","OWN","REFRESH","END")):
                raise RuntimeError("Missing milestone")
