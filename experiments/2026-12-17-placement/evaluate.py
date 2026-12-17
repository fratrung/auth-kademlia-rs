"""Join diagnostic decisions to independent placement and 2B snapshots."""
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import json
from pathlib import Path
import statistics
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"2026-12-16-rotation"))
from prepare import closest, container, dht_key, load, load_config, nodes, save, victims


def log(n):
    lines = subprocess.check_output(["docker","logs",container(n)],stderr=subprocess.STDOUT)
    return [json.loads(s[10:]) for s in lines.splitlines() if s.startswith(b"PLACEMENT ")]


root = Path(sys.argv[1])
base, trials = load(root/"base.gz"), load(root/"trials.gz")
if "--collect" in sys.argv:
    if load_config() != base["config"]:
        raise ValueError("Wrong network")
    with ThreadPoolExecutor(6) as pool:
        save(root/"placement.gz",dict(zip(victims,pool.map(log,victims))))

logs = load(root/"placement.gz")
groups = {d:closest(nodes,dht_key(d),20) for d in base["groups"]}
dids = {dht_key(d).hex():d for d in groups}
if groups != base["groups"] or len(groups)!=63 or [t["node"] for t in trials]!=victims:
    raise ValueError("Incorrect population")
counts = Counter()
elapsed = []
for t in trials:
    n = t["node"]
    passes = t["trace"]["passes"]
    if len(passes)!=1 or passes[0]["result"]["end"]!="complete" or t["drops"]:
        raise ValueError(n)
    result = passes[0]["result"]
    batch, = logs[n] or [dict(listed=[],excluded=[],us=0)]
    listed = {dids[k] for k in batch["listed"]}
    excluded = {dids[k] for k in batch["excluded"]}
    if len(listed)!=result["listed"] or len(batch["listed"])!=len(listed) or not excluded <= listed:
        raise ValueError(n)
    due = {d for d,g in groups.items() if n in g}
    held = set(t["held"])
    counts.update(restarts=1, due=len(due), missing=len(due-held), listed=len(listed),
                  taken=result["taken"], offered_extra=len(listed-due),
                  excluded_extra=len(excluded-due), excluded_due=len(excluded & due),
                  extra_held=len(held-due), excluded_held=len(excluded & held),
                  due_unlisted=len(due-listed))
    elapsed.append(batch["us"]/1000)


def times(xs):
    return dict(mean=round(statistics.mean(xs),2),median=round(statistics.median(xs),2),
                max=round(max(xs),2))


print(json.dumps(dict(counts=counts,filter_ms=times(elapsed),
                      restart_ms=times([t["observed_ms"] for t in trials])),indent=2))
