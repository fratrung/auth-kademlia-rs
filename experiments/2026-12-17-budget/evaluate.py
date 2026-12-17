"""Recompute each receiver's membership from the 127 node IDs."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import statistics
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"2026-12-16-rotation"))
from prepare import closest, dht_key, load, nodes

root = Path(sys.argv[1])
base = load(root/"base.gz")
due = {d:closest(nodes,dht_key(d),20) for d in base["due"]}
if due != base["due"] or len(due) != 63:
    raise ValueError("Invalid placement")
seen = set()
totals = defaultdict(Counter)
samples = defaultdict(lambda:defaultdict(list))
for f in sorted(root.glob("[0-9][0-9].gz")):
    t = load(f)
    n, mode, scenario, b = t["node"], t["mode"], t["scenario"], t["batch"]
    pair = scenario,mode,n
    if pair in seen or t["drops"] or not b["gated"] or t["peer"] != base["partner"][n]:
        raise ValueError(pair)
    seen.add(pair)
    name = scenario+"_"+mode
    c = totals[name]
    values = samples[name]
    keys = {dht_key(d).hex():d for d in due}
    extra = {dht_key(d).hex():d for d in t["history"]}
    current = set(b["keys"])
    expected = current | set(extra) if mode != "base" else set()
    rows = b["rows"]
    result = t["trace"]["passes"][0]["result"]
    if (expected != {r["key"] for r in rows} or len(expected) != len(rows)
            or len(current) != result["listed"] or result["end"] != "complete"
            or len(t["trace"]["passes"]) != 1 or not current <= keys.keys()):
        raise ValueError(f)
    need = {d for d in due if n in due[d]}
    held = set(t["held"])
    c.update(restarts=1, due=len(need), missing=len(need-held), extras=len(held-need),
             listed=len(current), fetched=result["taken"], offered_due=len(need & {keys[k] for k in current}))
    for r in rows:
        k = r["key"]
        required = n in closest(nodes,bytes.fromhex(k),20)
        kind = "due" if required else "extra"
        decision = r["decision"]
        c[("history_" if k in extra else "live_")+decision+"_"+kind] += 1
        if decision not in ("budget","local"):
            c["lookups"] += 1
        if decision in ("budget","incomplete","timeout"):
            c["unknown"] += 1
        elif (decision == "keep") != required:
            c["wrong"] += 1
    for field in ("datagrams","bytes"):
        def sent(side):
            return b[side]["sent"].get("FindNode",{}).get(field,0)
        values[field].append(sent("after")-sent("before"))
    values["batch_ms"].append(b["us"]/1000)
    values["release_to_complete_ms"].append(t["elapsed_ms"])
if "--partial" not in sys.argv:
    expected = {(s,m,n) for s in ("silent","healthy","mixed") for n in base["sample"]
                for m in ("base","serial","parallel","hybrid")
                if s != "mixed" or m in ("parallel","hybrid")}
    if seen != expected or len(seen) != 60:
        raise ValueError("Missing or unexpected runs")
print(json.dumps({name:dict(counts=c,mean={k:round(statistics.mean(v),2) for k,v in samples[name].items()},
                            max_batch_ms=round(max(samples[name]["batch_ms"]),2))
                  for name,c in sorted(totals.items())},indent=2))
