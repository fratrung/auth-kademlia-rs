"""Measure PONG, remote GET and placement against one host clock."""
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import time

previous = Path(__file__).resolve().parents[1] / "2026-12-16-rotation"
sys.path.insert(0,str(previous))
from prepare import (closest, container, dht_key, drops, load, load_config, node_id,
                     nodes, owners, persistent_channels, save, snapshots, storage, victims)
from measure import ready_after_restart

root = Path(sys.argv[1])
cfg = load_config()
if (cfg["image"],cfg["nodes"],cfg["k"],cfg["alpha"],cfg["profile"],
    cfg["data_dir"],cfg["no_sync"]) != ("auth-kademlia-testbed:ready2f",
                                         127,20,3,"wan-eu",False,False):
    raise ValueError(cfg)
root.mkdir()
start = drops()


def docker(*args):
    return subprocess.check_output(["docker",*args],stderr=subprocess.STDOUT,timeout=20)


def trial(pool,n,mode,silent):
    due = [d for d,g in groups.items() if n in g]
    partner = Counter(p for d in due for p in groups[d] if p in owners and p not in nodes[:3]).most_common(1)[0][0]
    probe = next(d for d,g in groups.items() if n not in g and partner not in g)
    c, peer = container(n), container(partner)
    for name in (c,peer):
        label = '{{index .Config.Labels "com.docker.compose.project"}}'
        if docker("inspect","-f",label,name).strip()!=b"aktestbed":
            raise ValueError(name)
    docker("exec",c,"sh","-ec",'printf %s "$1" > /tmp/mode; printf %s "$2" > /tmp/targets',
           "setup",mode,"\n".join([probe,*due]))
    docker("kill",c)
    paused = silent
    resumed = None
    if paused:
        docker("pause",peer)
    try:
        zero = time.time_ns()
        docker("start",c)
        if not ready_after_restart(n):
            raise RuntimeError(n)
        with persistent_channels(pool,[n],timeout=30) as call:
            while True:
                trace = call(n,"sync",probe)["sync"]
                elapsed = (time.time_ns()-zero)/1e9
                if paused and (elapsed>=6 or trace["passes"] and trace["passes"][0]["result"]):
                    docker("unpause",peer)
                    paused = False
                    resumed = (time.time_ns()-zero)/1e6
                if trace["finished"]:
                    break
                if elapsed>120:
                    raise RuntimeError(trace)
                time.sleep(.025 if elapsed<7 else .2)
            time.sleep(.05)
            held = storage(call,n)
            stats = call(n,"stats")
    finally:
        if paused:
            docker("unpause",peer)
    def logs(name):
        return docker("logs","--since",f"{zero//10**9}.{zero%10**9:09}",name).decode().splitlines()
    prefix = "PONG "+node_id(n).hex()+" "
    pongs = [int(s.split()[2]) for s in logs(container("node-1")) if s.startswith(prefix)]
    lines = logs(c)
    def events(tag):
        return [json.loads(s.split(" ",1)[1]) for s in lines if s.startswith(tag+" ")]
    if (stats["node_id"]!=node_id(n).hex() or drops()!=start or any(records[d]!=r for d,r in held.items())):
        raise RuntimeError((n,stats))
    return dict(n=n,mode=mode,silent=silent,partner=partner,resumed_ms=resumed,zero_ns=zero,
                probe=probe,held=list(held),trace=trace,pongs_us=pongs,resolve=events("RESOLVE"),
                aligned_ms=events("ALIGNED"),passes_us=events("PASS"),filters=events("FILTER"),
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
    for silent in (False,True):
        for j,n in enumerate(victims[:6 if silent else 12]):
            for mode in (["base","parallel"] if j%2==0 else ["parallel","base"]):
                t = trial(pool,n,mode,silent)
                i += 1
                save(root/f"{i:02}.gz",t)
                print(i,n,mode,len(t["pongs_us"]),len(t["resolve"]),len(t["aligned_ms"]),len(t["passes_us"]),flush=True)
