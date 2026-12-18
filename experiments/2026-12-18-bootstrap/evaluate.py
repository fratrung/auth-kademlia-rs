"""Audit paired B1 trials and print timing distributions in milliseconds."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"2026-12-16-rotation"))
from prepare import closest, dht_key, load, node_id, nodes, victims
from testbed import node_ip

root = Path(sys.argv[1])
base = load(root/"base.gz")
records = base["records"]
groups = {d: closest(nodes, dht_key(d), 20) for d in records}
if len(records) != 63 or groups != base["groups"]:
    raise ValueError("Placement")
ips = {node_ip(base["config"]["subnet"], i): n for i,n in enumerate(nodes,1)}
modes = ["healthy","seed","near","far","three"]
samples = {m: defaultdict(list) for m in modes}
counts = {m: Counter() for m in modes}
patterns = {m: Counter() for m in modes}
seen = set()
probes = {}
for path in sorted(root.glob("[0-9][0-9].gz")):
    t = load(path)
    n,m,d = t["n"],t["mode"],t["probe"]
    silent = set(t["silent"])
    s = t["stages"]
    begin, = s["BEGIN"]
    own, = s["OWN"]
    refresh, = s["REFRESH"]
    end, = s["END"]
    r, = t["resolve"]
    zero = t["zero_ns"]/1e6
    due = {did for did,g in groups.items() if n in g}
    held = set(t["held"])
    passes = t["trace"]["passes"]
    if ((n,m) in seen or probes.setdefault(n,d)!=d or not due or t["drops"]
            or not t["pongs_us"] or not t["trace"]["finished"]
            or len(passes)!=len(t["passes_us"]) or (silent|{n}).intersection(groups[d])
            or not zero <= r["listen"] <= begin/1000 <= own/1000 <= refresh["ts"]/1000
            <= end["ts"]/1000 < r["join"]+1 <= r["started"]+1 <= r["done"]+1
            or (silent and t["resumed_ms"]+zero < r["join"])):
        raise ValueError(path)
    seen.add((n,m))
    ranked = closest([p for p in nodes if p!=n],node_id(n),126)
    live = {node_id(p).hex() for p in ranked if p not in silent}
    nearest = {node_id(p).hex() for p in [p for p in ranked if p not in silent][:20]}
    a = r["answer"]
    c,x = counts[m],samples[m]
    c.update(restarts=1, due=len(due), missing=len(due-held), extras=len(held-due),
             retries=len(passes)-1, complete=int(passes[-1]["result"]["end"]=="complete"),
             remote_ok=int(a["found"] and not a["local_copy"] and a["record"]==records[d]))
    for tag,stage in [("own",refresh),("refresh",end)]:
        ids = set(stage["ids"])
        x[tag+"_live"].append(len(ids & live))
        x[tag+"_nearest"].append(len(ids & nearest))
        x[tag+"_targets"].append(stage["targets"])
    for p in silent:
        x["paused_rank"].append(ranked.index(p)+1)
    if {ips[e["ip"]] for e in s["SEED"]}!=set(nodes[:3]) or len(s["SEED"])!=3:
        raise ValueError(path)
    for e in s["SEED"]:
        if e["ok"] == (ips[e["ip"]] in silent):
            raise ValueError(path)
        x["ping_ms" if e["ok"] else "failed_ping_ms"].append(e["us"]/1000)
    pattern = []
    for e in sorted(s["TIMEOUT"],key=lambda row:row["ts"]):
        peer = ips[e["addr"].split(":")[0]]
        phase = ("seed" if e["ts"]<own else "own" if e["ts"]<refresh["ts"]
                 else "refresh" if e["ts"]<end["ts"] else "post")
        c[phase+"_"+e["kind"]] += 1
        if peer not in silent:
            c["unexpected_timeout"] += 1
        if phase!="post":
            pattern.append(phase)
    patterns[m]["+".join(pattern) or "none"] += 1
    for key,value in dict(listen=r["listen"]-zero, pong=min(t["pongs_us"])/1000-zero,
                          seeds=(own-begin)/1000, own=(refresh["ts"]-own)/1000,
                          refresh=(end["ts"]-refresh["ts"])/1000,
                          bootstrap=r["join"]-begin/1000, joined=r["join"]-zero,
                          get=r["done"]-r["started"], resolved=r["done"]-zero,
                          sync_end=t["passes_us"][-1]/1000-zero).items():
        x[key+"_ms"].append(value)
    if t["aligned_ms"]:
        aligned, = t["aligned_ms"]
        x["aligned_ms"].append(aligned-zero)
        c["get_before_aligned"] += int(r["done"]<aligned)

if seen != {(n,m) for n in victims[:10] for m in modes}:
    raise ValueError(len(seen))


def describe(values):
    return dict(n=len(values), mean=round(statistics.mean(values),3),
                min=round(min(values),3), max=round(max(values),3))


print(json.dumps({m:dict(counts=counts[m],timeouts=patterns[m],
                         metrics={k:describe(v) for k,v in samples[m].items()})
                  for m in modes},indent=2,sort_keys=True))
