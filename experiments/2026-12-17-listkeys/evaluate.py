"""Compare the actual responders with the global XOR order for each decision."""
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

previous = Path(__file__).resolve().parents[1] / "2026-12-16-rotation"
sys.path.insert(0, str(previous))
from prepare import closest, dht_key, load, node_id, nodes, victims
from measure import ranked


def check(ok, context):
    if not ok:
        raise ValueError(context)


def dist(xs):
    return dict(ranked(xs), mean=statistics.mean(xs), total=sum(xs))


root = Path(sys.argv[1])
replay = (root/"run.gz").exists()
reference = previous/"welcome/raw" if replay else root
base, trials, state = (load(reference/f"{s}.gz") for s in ("base","trials","v0"))
logs = load(root/"filter.gz")
if replay:
    run = load(root/"run.gz")
    check(list(run["traces"]) == victims and run["drops"] == 0, "replay")
ids = {node_id(n).hex(): n for n in nodes}
dids = {dht_key(d).hex(): d for d in base["groups"]}
check(len(dids) == 63 and len(ids) == 127 and set(logs) == set(nodes), "population")
check([t["node"] for t in trials] == victims == base["order"], "restart order")
check(not any(any(logs[n].values()) for n in set(nodes)-set(victims)), "unexpected startup")
counts = Counter()
metrics = defaultdict(list)
excluded = set()
errors = []
for t in trials:
    n = t["node"]
    rows, costs = logs[n]["FILTER"], logs[n]["COST"]
    if replay:
        trace = run["traces"][n]
        check(trace["finished"] and len(trace["passes"]) == 1 and
              trace["passes"][0]["result"]["end"] == "complete", n)
        check([dids[r["key"]] for r in rows] == list(t["held"]), n)
    passes = t["trace"]["passes"]
    check(len(passes) == 1 and passes[0]["result"]["end"] == "complete", n)
    check(len(rows) == passes[0]["result"]["listed"] == len({r["key"] for r in rows}), n)
    check(len(costs) == int(bool(rows)) and not t["drops"] and not t["logs"]["dropped"], n)
    metrics["lookups"].append(len(rows))
    cost = costs[0] if rows else {"us":0, "before":{"sent":{}}, "after":{"sent":{}}}
    metrics["filter_ms"].append(cost["us"]/1000)
    for field in ("datagrams", "bytes"):
        def sent(side):
            return cost[side]["sent"].get("FindNode", {}).get(field, 0)
        metrics["find_node_"+field].append(sent("after")-sent("before"))
    for row in rows:
        d = dids[row["key"]]
        order = closest(nodes, dht_key(d), len(nodes))
        check(order[:20] == base["groups"][d], d)
        found = [ids[x] for x in row["ids"]]
        check(n not in found and len(set(found)) == len(found) <= 20, row)
        rank = order.index(n)+1
        due = rank <= 20
        kind = "due" if due else "extra"
        if set(found+[n]).issuperset(order[:20]):
            counts["exact_top20"] += 1
        if row["local"] >= 20:
            counts["local_exclude_"+kind] += 1
        counts["silent"] += row["silent"]
        counts["cut_short"] += row["cut"]
        closer = sum(order.index(peer)+1 < rank for peer in found)
        decision = ("unknown" if row["cut"] or row["silent"] or len(found)<20
                    else "exclude" if closer >= 20 else "keep")
        counts[decision+"_"+kind] += 1
        if decision == "exclude":
            excluded.add((n,d))
        if decision != ("keep" if due else "exclude"):
            errors.append([n,d,rank,closer,decision])
        metrics["lookup_ms"].append(row["us"]/1000)
    if not replay:
        counts["due_at_restart"] += sum(n in group for group in base["groups"].values())
        counts["due_missing_at_restart"] += sum(n in group and d not in t["held"]
                                               for d, group in base["groups"].items())
extras = {(n,d) for n,ds in state["held"].items() for d in ds if n not in base["groups"][d]}
counts["extra_installed_and_flagged"] = len(extras & excluded)
counts["extra_installed_unflagged"] = len(extras - excluded)
for label, data in ([] if replay else [("shadow",trials),("welcome",load(previous/"welcome/raw/trials.gz"))]):
    metrics[label+"_observed_ms"] = [t["observed_ms"] for t in data]
    metrics[label+"_startup_sent_bytes"] = [sum(v["bytes"] for v in t["counters"][0]["sent"].values())
                                            for t in data]
print(json.dumps(dict(counts=counts, errors=errors,
                      distributions={k:dist(v) for k,v in metrics.items()}), indent=2))
