"""Replay boundary ranks using the 2D image, with one contact leaving after join."""
from pathlib import Path
import json
import subprocess
import sys
import time

previous = Path(__file__).resolve().parents[1] / "2026-12-16-rotation"
sys.path.insert(0,str(previous))
from prepare import (closest, container, dht_key, drops, load, load_config, node_id,
                     nodes, owners, save)
from measure import ctl, ready_after_restart

root = Path(sys.argv[1])
cfg = load_config()
if (cfg["image"],cfg["nodes"],cfg["k"],cfg["alpha"],cfg["profile"],
    cfg["data_dir"],cfg["no_sync"]) != ("auth-kademlia-testbed:budget2d",
                                         127,20,3,"wan-eu",False,False):
    raise ValueError(cfg)
root.mkdir()
start = drops()


def docker(*args):
    return subprocess.check_output(["docker", *args], stderr=subprocess.STDOUT, timeout=15)


def trial(n,d,p,warm,leave):
    c = container(n)
    other = container(p)
    for name in (c,other):
        label = '{{index .Config.Labels "com.docker.compose.project"}}'
        if docker("inspect","-f",label,name).strip() != b"aktestbed":
            raise ValueError(name)
    key = dht_key(d).hex()
    docker("exec",c,"sh","-ec","""
        rm -f /tmp/ready /tmp/go
        printf parallel > /tmp/mode
        printf %s "$1" > /tmp/history
    ""","setup",key)
    docker("kill",c)
    docker("start",c)
    docker("exec",c,"sh","-ec","until test -f /tmp/ready; do sleep .02; done")
    if warm and ctl(n,"get",d)["found"]:
        raise RuntimeError("Unexpected document")
    if leave:
        docker("kill",other)
    try:
        if docker("inspect","-f","{{.State.Running}}",other).strip() != (b"false" if leave else b"true"):
            raise RuntimeError(p)
        docker("exec",c,"touch","/tmp/go")
        deadline = time.monotonic()+8
        while time.monotonic() < deadline:
            trace = ctl(n,"sync",d)["sync"]
            if trace["finished"]:
                break
            time.sleep(.025)
        b = [json.loads(s[6:]) for s in docker("logs",c).splitlines() if s.startswith(b"BATCH ")][-1]
        if (not trace["finished"] or len(trace["passes"]) != 1 or not b["gated"]
                or b["keys"] or len(b["rows"]) != 1 or b["rows"][0]["key"] != key
                or ctl(n,"stats")["node_id"] != node_id(n).hex() or drops()!=start):
            raise RuntimeError((n,trace,b))
    finally:
        if leave:
            docker("start",other)
            if not ready_after_restart(p):
                raise RuntimeError(p)
            while time.monotonic() < deadline+10:
                if ctl(p,"sync",d)["sync"]["finished"]:
                    break
                time.sleep(.05)
            else:
                raise RuntimeError(p)
    return dict(n=n,d=d,p=p,warm=warm,leave=leave,batch=b,trace=trace,drops=drops()-start)


history = load(previous/"welcome/raw/trials.gz")
cases = []
for rank,number in [(21,8),(22,4)]:
    picked = set()
    for t in history:
        n = t["node"]
        for d in sorted(t["held"]):
            order = closest(nodes,dht_key(d),127)
            if order[rank-1] == n and n not in picked:
                p = next(x for x in order[:20] if x in owners and x not in nodes[:3])
                cases.append((n,d,p))
                picked.add(n)
        if len(picked)==number:
            break
    if len(picked)!=number:
        raise ValueError(picked)
save(root/"base.gz",dict(config=cfg,cases=cases))
for i,(n,d,p) in enumerate(cases):
    for warm in (False,True):
        for leave in (False,True):
            t = trial(n,d,p,warm,leave)
            save(root/f"{i:02}-{int(warm)}-{int(leave)}.gz",t)
    print(i,n,flush=True)
