#!/usr/bin/env python3
"""Check all 5C publication samples and summarize raw or compressed reports."""
import argparse
import gzip
import json
import math
import statistics
from pathlib import Path


REVISIONS = {"before": "6d4d965d5e9a3eb03f03c4ed29d4985c8d088000",
             "now": "1ccb034f5f2fe00e27521655c6689d623778a06a"}
CONDITIONS = ["lan", "wan", "loss", "crash", "cpu"]
CONFIGS = [(20, 3), (25, 5)]


def load(path):
    if path.exists():
        return json.loads(path.read_text())
    with gzip.open(str(path) + ".gz", "rt") as source:
        return json.load(source)


def check(valid, context):
    if not valid:
        raise ValueError(f"Incomplete or inconsistent measurement in {context}")


def network(directory, condition, k, alpha, version, rounds, killed):
    prefix = f"{condition}-k{k}a{alpha}-{version}"
    report = load(directory / f"{prefix}-publish.json")
    config, options = report["config"], report["args"]
    absent = killed if condition in ("crash", "cpu") else set()
    live = {f"node-{n}" for n in range(1, 128)} - absent
    check(config["image_revision"] == REVISIONS[version] and
          (config["nodes"], config["k"], config["alpha"]) == (127, k, alpha) and
          config["profile"] == ("lan" if condition == "lan" else "wan-eu") and
          config["loss_pct"] == (0 if condition in ("lan", "wan") else 0.5) and
          float(config["cpus"] or 0) == (0.5 if condition == "cpu" else 0) and
          set(report["absent"]) == absent, prefix)
    check(options["owner"] == "node-1" and options["watchers"] == 0 and
          options["verify_copies"] and options["counters"] and options["persistent_control"] and
          options["settle"] == 0.3 and options["look_again_after"] == 5, prefix)
    rows = report["rounds"]
    dids = {row["did"] for row in rows}
    check(len(rows) == len(dids) == rounds, prefix)
    for i, row in enumerate(rows, 1):
        where = f"{prefix} round {i}"
        check(row["acknowledged"] == row["stored"] + row["already_present"], where)
        samples = row["copy_samples"]
        check(len(samples) == len(live) and {s["node"] for s in samples} == live and
              all(s["outcome"] in ("match", "empty") for s in samples), where + " copies")
        held = {s["node"] for s in samples if s["outcome"] == "match"}
        due = set(row["replicas_due"])
        late = row["late_copy_samples"]
        check(len(due) == k and due <= live and {s["node"] for s in late} == due - held and
              all(s["outcome"] in ("match", "empty") for s in late), where + " follow-up")
        reads = row["read_samples"]
        check(len(reads) == row["reads"] == len(live) - 1 and
              {s["node"] for s in reads} == live - {"node-1"} and
              sum(s["outcome"] == "found" for s in reads) == row["reads_found"] and
              all(s["outcome"] != "error" for s in reads), where + " reads")
        sent = row["counters"]["sent"]
        check(not row["counters"]["unread"] and not row["counters"]["restarted"] and
              sent["Store"]["datagrams"] > 0, where + " counters")
        row["copies"] = len(held)
        row["missing"] = len(due - held)
        row["still_missing"] = sum(s["outcome"] != "match" for s in late)
        row["traffic"] = sum(v["bytes"] for v in sent.values())
        row["store_bytes"] = sent["Store"]["bytes"]
        row["store_datagrams"] = sent["Store"]["datagrams"]
    for parallel in (16, 64):
        batch = load(directory / f"{prefix}-gateway{parallel}.json")["reads"]
        check(len(batch) == rounds and {s["did"] for s in batch} == dids and
              all(s["outcome"] == "found" for s in batch), prefix + " gateway")
    return rows


def summary(label, rows):
    times = sorted(r["publish_ms"] for r in rows)
    n = len(rows)
    def percentile(q):
        return times[math.ceil(q * n) - 1]

    def total(key):
        return sum(r[key] for r in rows)

    degraded = [r for r in rows if r["outcome"] == "degraded"]
    rejected = sum(r["outcome"] not in ("complete", "degraded") for r in rows)
    enough = sum(r["copies"] >= r["expected"] for r in degraded)
    print(f"| {label} | {n} | {len(degraded)} | {rejected} | {enough} | "
          f"{total('acknowledged')}/{total('expected')} | {total('copies')} | "
          f"{total('missing')} / {total('still_missing')} | "
          f"{total('reads_found')}/{total('reads')} | "
          f"{statistics.median(times):.1f} / {percentile(.95):.1f} / {percentile(.99):.1f} / {max(times):.1f} | "
          f"{total('traffic') / n / 1024:.2f} | {total('store_bytes') / n / 1024:.2f} | "
          f"{total('store_datagrams') / n:.2f} | {total('already_present')} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--pilot", action="store_true")
    args = parser.parse_args()
    directory = args.directory
    log = (directory / "runner.log").read_text().splitlines()
    check(log[-1].endswith(" done") and not any("stopped:" in line for line in log), directory)
    killed = set(next(line for line in log if line.startswith("=== crashed on")).split(": ")[1].split())
    check(len(killed) == 27 and not killed & {"node-1", "node-2", "node-3", "node-10"}, directory)
    conditions = ["crash"] if args.pilot else CONDITIONS
    configs = CONFIGS[:1] if args.pilot else CONFIGS
    rounds = 20 if args.pilot else 100
    print("# Publication retry on 127 nodes\n")
    print("Before is 6d4d965. Retry is 1ccb034. All times are in milliseconds. "
          "KiB and STORE datagrams are means per publication across all nodes. "
          "Copies count matching local records at the first sample. "
          "Enough counts degraded rounds with at least the expected number of copies. "
          "Missing counts the closest live replicas without the record at the first and second samples.\n")
    print("| Network | N | Degraded | Rejected | Enough | Acks | Copies | Missing first / later | "
          "GETs found | Median / p95 / p99 / max | KiB | STORE KiB | STORE datagrams | Already held |")
    print("|---|" + "---:|" * 13)
    results = {}
    for condition in conditions:
        for k, alpha in configs:
            for version in REVISIONS:
                rows = network(directory, condition, k, alpha, version, rounds, killed)
                results[condition, k, version] = rows
                name = "before" if version == "before" else "retry"
                summary(f"{condition} {k}/{alpha} {name}", rows)
    for group, chosen in [("All", conditions), ("Crash and CPU", ["crash", "cpu"])]:
        if not args.pilot:
            for version, name in [("before", "before"), ("now", "retry")]:
                summary(f"**{group} {name}**", [r for (c, k, v), rows in results.items()
                                               if v == version and c in chosen for r in rows])


if __name__ == "__main__":
    main()
