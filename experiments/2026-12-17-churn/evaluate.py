"""Classify decisions against the live XOR order, excluding the departed peer."""
from pathlib import Path
from collections import Counter, defaultdict
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"2026-12-16-rotation"))
from prepare import closest, dht_key, load, nodes

root = Path(sys.argv[1])
cases = load(root/"base.gz")["cases"]
if len(cases) != 12 or len(set(map(tuple,cases))) != 12:
    raise ValueError("Missing or repeated cases")
counts = defaultdict(Counter)
for i,(n,d,p) in enumerate(cases):
    key = dht_key(d)
    order = closest(nodes,key,127)
    rank = order.index(n)+1
    if rank != (21 if i<8 else 22) or p not in order[:20]:
        raise ValueError((n,d,p))
    for warm in (False,True):
        for leave in (False,True):
            t = load(root/f"{i:02}-{int(warm)}-{int(leave)}.gz")
            b = t["batch"]
            row, = b["rows"]
            if ((t["n"],t["d"],t["p"],t["warm"],t["leave"]) != (n,d,p,warm,leave)
                    or t["drops"] or not b["gated"] or b["keys"] or row["key"] != key.hex()
                    or b["mode"] != "parallel" or t["trace"]["passes"][0]["result"]["end"]!="complete"):
                raise ValueError(t)
            active = [x for x in nodes if not (leave and x == p)]
            due = n in closest(active,key,20)
            c = counts[f"rank{rank}_{'warm' if warm else 'cold'}_{'left' if leave else 'all'}"]
            local = row["local"] >= 20
            c["probes"] += 1
            c["due"] += due
            c["local_exclude"] += local
            c["local_wrong_exclusion"] += local and due
            c[row["decision"]] += 1
            c["network_wrong_exclusion"] += row["decision"] == "exclude" and due
            c["fallback_extra"] += row["decision"] != "exclude" and not due
print(json.dumps(counts,indent=2,sort_keys=True))
