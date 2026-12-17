"""Audit restart snapshots against independent XOR placement and original DID descriptions."""
import collections
import json
import statistics
import sys
from pathlib import Path

sys.dont_write_bytecode = True
from restart import closest, dht_key, load, node_id
from measure import counters_delta, ranked

root = Path(sys.argv[1])
setup = load(root / "before/setup.json.gz")
nodes = list(setup["stats"])
records = {p["did"]: p["record"] for p in load(root / "before/publications.json.gz").values()}
expected = {d: closest(nodes, dht_key(d), 20) for d in records}
pairs = {(n, d) for d, group in expected.items() for n in group}
initial = load(root / "before/after.json.gz")
trials = (load(root / "trials.json.gz") if (root / "trials.json.gz").exists()
          else [load(p) for p in sorted((root / "trials").glob("*.json.gz"))])
if len(trials) != len(nodes) or {t["node"] for t in trials} != set(nodes):
    raise ValueError("Missing or repeated restart")


def dist(values):
    xs = list(values)
    return dict(ranked(xs), mean=statistics.mean(xs)) if xs else {"n": 0}


def placement(states):
    if set(states) != set(nodes):
        raise ValueError("Incomplete storage snapshots")
    held = {(n, d) for n, state in states.items() for d in state}
    good = {(n, d) for n, d in held if records.get(d) == states[n][d]}
    return dict(expected=len(pairs), correct=len(good & pairs),
                extra_count=len(held-pairs), bad_extras=len((held-pairs)-good),
                nodes_with_extras=len({n for n, d in held-pairs}),
                dids_with_extras=len({d for n, d in held-pairs}),
                copies_per_did=dist(sum((n,d) in held for n in nodes) for d in records),
                missing=sorted(pairs-held), different=sorted((pairs & held)-good),
                complete_nodes=len(nodes)-len({n for n, d in pairs-good}))


def report(items):
    return dict(count=len(items), correct=sum(r["found"] and r["record"] == records[r["did"]]
                                               for r in items),
                get_ms=dist(r["ms"] for r in items))


def reads(samples, logs):
    remote, local, missing, lookups = [], [], [], []
    for n, replies in samples.items():
        if len(replies) != len(records) or {r["did"] for r in replies} != set(records):
            raise ValueError(n)
        log = logs[n]
        values = [l for l in log["lookups"] if l["kind"] == "value"]
        if log["dropped"] or len(values) != sum(not r["local_copy"] for r in replies):
            raise ValueError(f"Incomplete lookup logs at {n}")
        lookups.extend(values)
        for r in replies:
            if r["local_copy"]:
                local.append(r)
            else:
                remote.append(r)
                if (n, r["did"]) in pairs:
                    missing.append(r)
    return dict(total=report(remote+local), local=report(local), remote=report(remote),
                responsible_but_absent=report(missing), lookup_ms=dist(l["us"]/1000 for l in lookups),
                requests=dist(l["asked"] for l in lookups), total_requests=sum(l["asked"] for l in lookups),
                histogram=collections.Counter(l["asked"] for l in lookups),
                cut_short=sum(l["cut_short"] for l in lookups),
                ends=collections.Counter(l["end"] for l in lookups))


origins = collections.Counter()
extra_sources = collections.Counter()
extra_ranks = []
extra_bytes = 0
extra_from_expected = 0
extra_from_previous = 0
earlier_extras = set()
by_id = {node_id(n).hex(): n for n in nodes}
prior = load(root / "before/reads.json.gz")
prior_remote = {(n, r["did"]): r for n in nodes for r in prior[n] if not r["local_copy"]}
common = [(prior_remote[t["node"], r["did"]], r) for t in trials for r in t["reads"]
          if not r["local_copy"] and (t["node"], r["did"]) in prior_remote]
passes = collections.Counter()
for t in trials:
    n = t["node"]
    trace = t["trace"]
    steps = trace["passes"]
    if not trace["finished"] or trace["lying"] or t["initial"]["node_id"] != node_id(n).hex():
        raise ValueError(n)
    passes[",".join(s["result"]["end"] for s in steps)] += 1
    for did in t["held"]:
        source = t["origins"][did]
        if source is None:
            raise ValueError(f"Unknown origin at {n}")
        i = source["pass"]
        if i is not None and source["peer"] not in steps[i-1]["neighbours"]:
            raise ValueError(f"Invalid origin at {n}")
        method = f"pass_{i}" if i else "store"
        if (n, did) in pairs:
            origins[method] += 1
        else:
            extra_sources[method] += 1
            extra_ranks.append(closest(nodes, dht_key(did), len(nodes)).index(n)+1)
            extra_bytes += t["held"][did]["bytes"]
            provider = by_id[source["peer"]]
            extra_from_expected += provider in expected[did]
            extra_from_previous += (provider, did) in earlier_extras
            earlier_extras.add((n, did))

traffic = counters_delta(*[{t["node"]: t["counters"][i] for t in trials} for i in (0, 1)])
out = dict(
    nodes=len(nodes), dids=len(records), passes=passes, sources=origins,
    extra_sources=extra_sources, extra_rank=dist(extra_ranks), extra_payload_bytes=extra_bytes,
    extra_from_expected=extra_from_expected,
    extra_from_previous=extra_from_previous,
    same_remote_before=report([a for a, b in common]),
    same_remote_after=report([b for a, b in common]),
    observed_sync_ms=dist(t["observed_ms"] for t in trials),
    contacts_ready=dist(t["initial"]["live_contacts"] for t in trials),
    contacts_after=dist(t["end"]["live_contacts"] for t in trials),
    host_drops_during_trials=sum(t["drops"] for t in trials),
    before=placement({n: {e["record"]["did"]: e["record"] for e in s["records"]}
                      for n, s in initial.items()}),
    after_sync=placement({t["node"]: t["held"] for t in trials}),
    after_reads=placement({t["node"]: t["final"] for t in trials}),
    storage_changes_during_reads=sum(t["held"] != t["final"] for t in trials),
    final=placement(load(root / "final.json.gz")),
    cold=reads({t["node"]: t["reads"] for t in trials}, {t["node"]: t["logs"] for t in trials}),
    traffic=traffic,
)
if (root / "repeat.json.gz").exists():
    repeat = load(root / "repeat.json.gz")
    out["repeat"] = reads(repeat["reads"], repeat["logs"])
    out["repeat_placement"] = placement(repeat["storage"])
    out["repeat_drops"] = repeat["drops"]
print(json.dumps(out, indent=2))
