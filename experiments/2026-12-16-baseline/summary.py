"""Audit one baseline run using all node IDs as the placement oracle."""
import gzip
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testbed"))
from measure import closest, counters_delta, dht_key, ranked

root = Path(sys.argv[1])


def load(name):
    with gzip.open(root / (name + ".json.gz")) as stream:
        return json.load(stream)


def distribution(values):
    return {**ranked(values), "mean": statistics.mean(values)} if values else {"n": 0}


setup, end = load("setup"), load("end")
nodes = list(setup["stats"])
pubs = load("publications")
records = {p["did"]: p["record"] for p in pubs.values()}
if len(nodes) != 127 or len(records) != 127 or set(pubs) != set(nodes):
    raise ValueError("Incomplete publication series")
expected = {(n, did) for did in records for n in closest(nodes, dht_key(did), 20)}


def snapshot(name):
    entries = load(name)
    if set(entries) != set(nodes):
        raise ValueError("Missing storage snapshot")
    actual = {}
    for n, state in entries.items():
        for entry in state["records"]:
            rec = entry["record"]
            key = n, rec["did"]
            if key in actual:
                raise ValueError("Repeated storage entry")
            actual[key] = rec
    match = {key for key, rec in actual.items() if records.get(key[1]) == rec}
    missing = expected - actual.keys()
    wrong = (expected & actual.keys()) - match
    return actual, dict(expected=len(expected), aligned=len(expected & match),
                        full_dids=len(records) - len({d for _, d in missing | wrong}),
                        missing=sorted(missing), different=sorted(wrong),
                        extra=sorted(actual.keys() - expected))


first, before = snapshot("before")
last, after = snapshot("after")
reads, logs = load("reads"), load("logs")
results = {}
remote_logs = []
for node in nodes:
    replies = reads[node]
    if len(replies) != len(records) or {r["did"] for r in replies} != records.keys():
        raise ValueError(f"Incomplete reads for {node}")
    log = logs[node]["lookups"]
    lookups = [item for item in log["lookups"] if item["kind"] == "value"]
    if log["dropped"] or len(lookups) != sum(not r["local_copy"] for r in replies):
        raise ValueError(f"Unmatched lookup log for {node}")
    remote_logs.extend(lookups)
    for r in replies:
        results[node, r["did"]] = r


def group(items):
    return dict(n=len(items), found=sum(r["found"] for r in items),
                correct=sum(r["found"] and r["record"] == records[r["did"]] for r in items),
                get_ms=distribution([r["ms"] for r in items]))


def counters(name):
    return {n: v["counters"] for n, v in load(name).items()}


traffic = counters_delta(counters("counters_before"), counters("counters_after"))
report = dict(
    publications=Counter(p["outcome"] for p in pubs.values()),
    before=before, after=after, storage_unchanged=first == last,
    all_reads=group(list(results.values())),
    local=group([r for r in results.values() if r["local_copy"]]),
    remote=group([r for r in results.values() if not r["local_copy"]]),
    missing_replica_reads=group([results[key] for key in expected - first.keys()]),
    lookup_ms=distribution([r["us"]/1000 for r in remote_logs]),
    asked=distribution([r["asked"] for r in remote_logs]),
    requests=sum(r["asked"] for r in remote_logs),
    endings=Counter(r["end"] for r in remote_logs),
    cut_short=sum(r["cut_short"] for r in remote_logs),
    traffic=traffic, softnet_drops=end["drops"] - setup["drops"],
    contacts_start=distribution([s["live_contacts"] for s in setup["stats"].values()]),
    contacts_end=distribution([s["live_contacts"] for s in end["stats"].values()]),
)
print(json.dumps(report, indent=2))
