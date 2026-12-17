"""Recompute the milestones and compare actual storage to independent XOR placement."""
import json
from pathlib import Path
import statistics
import sys
from collections import Counter, defaultdict

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"2026-12-16-rotation"))
from prepare import closest, dht_key, load, nodes, victims

root = Path(sys.argv[1])
base = load(root/"base.gz")
records = base["records"]
groups = {d:closest(nodes,dht_key(d),20) for d in records}
if len(records)!=63 or groups!=base["groups"]:
    raise ValueError("Placement")
samples = defaultdict(lambda:defaultdict(list))
counts = defaultdict(Counter)
seen = set()
pairs = {}
for path in sorted(root.glob("[0-9][0-9].gz")):
    t = load(path)
    n, silent, mode = t["n"],t["silent"],t["mode"]
    group = ("silent_" if silent else "healthy_")+mode
    key = n,silent,mode
    probe = t["probe"]
    if (key in seen or t["drops"] or n in groups[probe] or t["partner"] in groups[probe]
            or pairs.setdefault((n,silent),(probe,t["partner"])) != (probe,t["partner"])):
        raise ValueError(path)
    seen.add(key)
    c = counts[group]
    x = samples[group]
    zero = t["zero_ns"]/1e6
    r, = t["resolve"]
    due = {d for d,g in groups.items() if n in g}
    held = set(t["held"])
    passes = t["trace"]["passes"]
    if (not t["trace"]["finished"] or len(t["passes_us"]) != len(passes)
            or len(t["filters"])!=len(passes) or not due or not t["pongs_us"]
            or not zero <= r["listen"] <= r["join"] <= r["started"] <= r["done"]):
        raise ValueError(path)
    c.update(restarts=1, due=len(due), missing=len(due-held),extras=len(held-due),
             retries=int(len(passes)>1), complete=int(passes[-1]["result"]["end"]=="complete"))
    for batch,p in zip(t["filters"],passes):
        if batch["mode"]!=mode or mode=="parallel" and len(batch["rows"])!=p["result"]["listed"]:
            raise ValueError(path)
        for row in batch["rows"]:
            c[row["decision"]] += 1
            if row["decision"]=="exclude" and n in closest(nodes,bytes.fromhex(row["key"]),20):
                raise ValueError("Excluded intended key")
    x["listen"].append(r["listen"]-zero)
    x["pong"].append(min(t["pongs_us"])/1000-zero)
    x["bootstrap_done"].append(r["join"]-zero)
    x["sync_end"].append(t["passes_us"][-1]/1000-zero)
    x["filter"].append(sum(b["us"] for b in t["filters"])/1000)
    if t["aligned_ms"]:
        aligned, = t["aligned_ms"]
        if due-held:
            raise ValueError(path)
        x["aligned"].append(aligned-zero)
    a = r["answer"]
    if a["found"] and not a["local_copy"] and a["record"]==records[probe]:
        c["remote_ok"] += 1
        x["get_done"].append(r["done"]-zero)
        x["get_duration"].append(r["done"]-r["started"])
        if t["aligned_ms"]:
            c["get_before_aligned"] += int(r["done"] < aligned)
    if silent:
        x["resumed"].append(t["resumed_ms"])
if "--partial" not in sys.argv and seen!={(n,s,m) for s in (False,True)
        for n in victims[:6 if s else 12] for m in ("base","parallel")}:
    raise ValueError("Incomplete matrix")
def stats(v):
    return dict(n=len(v),mean=round(statistics.mean(v),2),median=round(statistics.median(v),2),
                min=round(min(v),2),max=round(max(v),2))
print(json.dumps({g:dict(counts=counts[g],ms={k:stats(v) for k,v in x.items()})
                  for g,x in samples.items()},indent=2))
