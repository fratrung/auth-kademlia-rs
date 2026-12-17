"""Join placement, actual byte source, local counts, GET results and treatment."""
import csv
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.dont_write_bytecode = True
from prepare import closest, dht_key, load, node_id, nodes
from measure import ranked


def distribution(values):
    return dict(ranked(values), mean=statistics.mean(values), min=min(values)) if values else {"n": 0}


def placement(states):
    if set(states) != set(nodes):
        raise ValueError("Incomplete snapshots")
    counts = Counter()
    for n, state in states.items():
        for d in ranks:
            key = "due" if ranks[d][n] <= 20 else "extra"
            if d in state:
                counts[key + "_" + version(d, state[d])] += 1
            elif key == "due":
                counts["missing"] += 1
    return counts


def version(d, rec):
    if rec == v0[d]:
        return "v0"
    if rec and rec == v1.get(d):
        return "v1"
    raise ValueError((d, rec))


def results(reads):
    counts = defaultdict(Counter)
    if set(reads) != set(nodes):
        raise ValueError("Incomplete reader population")
    for n, replies in reads.items():
        if len(replies) != len(ranks) or {r["did"] for r in replies} != set(ranks):
            raise ValueError(n)
        for r in replies:
            d = r["did"]
            kind = "remote"
            if r["local_copy"]:
                kind = "due_local" if ranks[d][n] <= 20 else "extra_local"
            label = version(d, r["record"]) if r["found"] else "not_found"
            counts[kind][label] += 1
            counts["total"][label] += 1
    return counts


def evidence():
    sent = defaultdict(list)
    received = defaultdict(list)
    ids = {node_id(n).hex(): n for n in nodes}
    did = {dht_key(d).hex(): d for d in ranks}
    for n, observations in state["evidence"].items():
        for reason, peer, key, count in observations:
            if reason == "receive":
                received[n, ids[peer], did[key]].append(int(count))
            else:
                sent[ids[peer], n, did[key], reason].append(int(count))
    details = []
    for n, entries in state["origins"].items():
        for d, origin in entries.items():
            provider = ids[origin["peer"]]
            method = "list" if origin["pass"] else "welcome"
            offered = sent[n, provider, d, method]
            observed = received[n, provider, d] if method == "list" else []
            details.append(dict(node=n, did=d, peer=provider, method=method,
                                global_closer=ranks[d][n]-1, sender_closer=offered,
                                receiver_closer=observed, peer_rank=ranks[d][provider]))
    if len(details) != placement(state["held"])["extra_v0"]:
        raise ValueError("Mismatch in extra copies")
    if "--pairs" in sys.argv:
        writer = csv.DictWriter(sys.stdout, fieldnames=["node", "did", "peer", "method",
                                "global_closer", "sender_closer", "receiver_closer", "peer_rank"],
                                lineterminator="\n")
        writer.writeheader()
        for row in details:
            for name in ("sender_closer", "receiver_closer"):
                row[name] = " ".join(map(str, row[name]))
            writer.writerow(row)
        sys.exit(0)
    report = {}
    for method in ("list", "welcome"):
        entries = [e for e in details if e["method"] == method]
        send = [e["sender_closer"][0] for e in entries if len(e["sender_closer"]) == 1]
        recv = [e["receiver_closer"][0] for e in entries if len(e["receiver_closer"]) == 1]
        report[method] = dict(count=len(entries), peer_outside=sum(e["peer_rank"]>20 for e in entries),
                              global_closer=distribution([e["global_closer"] for e in entries]),
                              sender_closer=distribution(send), receiver_closer=distribution(recv),
                              detectable=sum(x>=20 for x in recv))
    return report


root = Path(sys.argv[1])
base, state = (load(root/f"{s}.gz") for s in ("base", "v0"))
v0 = {p["did"]: p["record"] for p in base["pubs"].values()}
v1 = {}
ranks = {d: {n:i for i,n in enumerate(closest(nodes, dht_key(d), len(nodes)),1)} for d in v0}
trials = load(root/"trials.gz")
if ([t["node"] for t in trials] != base["order"] or
    any(t["initial"]["node_id"] != node_id(t["node"]).hex() for t in trials)):
    raise ValueError("Inconsistent restart history")
out = dict(before=placement(base["before"]), after_restart=placement(state["held"]),
           extra_dids=len({d for entries in state["origins"].values() for d in entries}),
           extra_nodes=sum(bool(entries) for entries in state["origins"].values()),
           initial_reads=results(base["baseline"]), evidence=evidence(),
           restart_passes=Counter(t["trace"]["passes"][-1]["result"]["end"] for t in trials),
           drops=state["drops"]-base["drops"])
if (root/"last.gz").exists():
    update, get, owner, actions, last = (load(root/f"{s}.gz") for s in
                                         ("rotation","get","owner","interventions","last"))
    v1 = {d: v["record"] for d,v in update["expected"].items()}
    if set(v1) != set(v0) or any(v0[d]["seq"] != 0 or v1[d]["seq"] != 1 for d in ranks):
        raise ValueError("Missing or unexpected version")
    out["remote_v0"] = [(n,r["did"]) for n,rs in get["reads"].items() for r in rs
                        if not r["local_copy"] and r["record"] == v0[r["did"]]]
    targets = {(n,d) for n,ds in owner["held"].items() for d,r in ds.items()
               if ranks[d][n] > 20 and r == v0[d]}
    if (len(actions["changes"]) != len(targets)
            or {(r["node"],r["did"]) for r in actions["changes"]} != targets
            or any(r["arm"] != actions["arms"][r["did"]] for r in actions["changes"])):
        raise ValueError("Mismatched intervention groups")
    out.update(rotations=Counter(a["outcome"] for a in update["updates"].values()),
               after_rotation=placement(update["held"]), reads=results(get["reads"]),
               after_reads=placement(get["held"]), owner=placement(owner["held"]),
               owner_reports=Counter(p["outcome"] for p in owner["repubs"].values()),
               after_actions=placement(actions["held"]), elapsed=actions["seconds"],
               last_reads=results(last["reads"]), final=placement(last["held"]),
               drops=last["drops"]-base["drops"])
    out["arms"] = {}
    for arm in ("wait","push","repair"):
        changes = [r for r in actions["changes"] if r["arm"] == arm]
        counters = Counter()
        for r in changes:
            n, d = r["node"], r["did"]
            if owner["held"][n][d] != v0[d] or ranks[d][n] <= 20:
                raise ValueError(r)
            final = actions["held"][n].get(d)
            counters[version(d,final)] += 1
            if arm == "repair":
                counters["confirmed"] += int(r["result"].get("record") == v1[d] and
                                              r["result"].get("failed") == v0[d])
            if arm == "push":
                counters["repaired"] += int(r["result"].get("repaired", False))
                counters["saw_stale"] += int(bool(r["result"].get("answers",{}).get("Stale")))
        out["arms"][arm] = dict(count=len(changes), dids=len({r["did"] for r in changes}),
                                 outcomes=counters, ms=distribution([r["result"]["ms"] for r in changes
                                                                     if r["result"] and "ms" in r["result"]]))
if (root/"audit.gz").exists():
    audit = load(root/"audit.gz")
    out["other_writes"] = [dict(node=x["node"], peer=x["peer"], rank=ranks[x["did"]][x["node"]],
                                new=x["before"] is None, origin=x["source"],
                                welcome_counts=[int(line[3]) for line in x["welcome"]])
                           for x in audit["writes"]]
    out["udp"] = dict(sum((Counter(s) for s in audit["udp"].values()), Counter()))
print(json.dumps(out, indent=2))
