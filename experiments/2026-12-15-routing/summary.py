"""Check a full routing comparison and write one CSV row per configuration."""
import csv
import gzip
import json
import math
import sys
from collections import defaultdict
from statistics import mean, stdev


def trials(path):
    paired = defaultdict(dict)
    with gzip.open(path, "rt") as source:
        for line in source:
            r = json.loads(line)
            key = tuple(r[x] for x in ("seed", "n", "k", "prior", "replica", "draw"))
            seed, n, k, prior, replica, draw = key
            p = r["policy"]
            if p in paired[key] or not (
                0 <= seed <= 32 and n in (10, 30, 127, 500, 1000, 10000)
                and k in (3, 5, 20) and k < n and prior in (1, 3)
                and (prior == 3 or n in (127, 1000, 10000))
                and 4 <= replica <= min(n, 11)
                and (draw == 0 if seed else (n, k, replica) == (10, 3, 10) and 0 <= draw < 256)
                and 0 <= r["covered"] <= r["documents"] == 128
                and r["covered"] <= r["copies"] <= r["covered"] * (k - 1)
                and 0 <= r["from_table"] <= 128 and 0 <= r["correct"] <= k
                and len(set(r["ask"])) == len(r["ask"]) <= 10
                and all(1 <= i <= n and i != replica for i in r["ask"])
                and r["cold"]["primary"] <= r["responders"] < n
            ):
                raise ValueError(f"Bad trial {key} {p}")
            paired[key][p] = r
    if len(paired) != 256 + 32 * 206:
        raise ValueError("Incomplete matrix")
    for key, group in paired.items():
        if set(group) != set("ABCD"):
            raise ValueError(f"Incomplete pair {key}")
        c, d = group["C"], group["D"]
        for field in c.keys() - {"policy", "cold", "warm"}:
            if c[field] != d[field]:
                raise ValueError(f"Fixed and wildcard differ at {key} {field}")
        for phase in ("cold", "warm"):
            if c[phase]["primary"] != d[phase]["primary"]:
                raise ValueError(f"Different table contents at {key}")
    return paired


def summarize(rows, k):
    def avg(field, child=None):
        return mean(r[field][child] if child else r[field] for r in rows)

    times = sorted(r["join_ms"] for r in rows)
    return dict(
        joins=len(rows), keys=len(rows)*128, missed=sum(128-r["covered"] for r in rows),
        covered_pct=100*avg("covered")/128, single_pct=100*avg("copies")/(128*(k-1)),
        table_pct=100*avg("from_table")/128, selected=mean(len(r["ask"]) for r in rows),
        selected7=sum(7 in r["ask"] for r in rows) if not rows[0]["seed"] else "",
        seen7=sum(r["seen7"] for r in rows) if not rows[0]["seed"] else "",
        responders=avg("responders"), primary=avg("cold", "primary"),
        replacements=avg("cold", "reserve"), buckets=avg("cold", "buckets"),
        cold_kib=avg("cold", "ram")/1024, warm_kib=avg("warm", "ram")/1024,
        warm_primary=avg("warm", "primary"), warm_replacements=avg("warm", "reserve"),
        warm_buckets=avg("warm", "buckets"), refreshes=avg("refreshes"),
        requests=avg("join", "requests"), datagrams=avg("join", "datagrams"),
        kib=avg("join", "bytes")/1024, join_ms=avg("join_ms"),
        p95_ms=times[math.ceil(.95*len(times))-1],
        query_requests=avg("query", "requests"), query_kib=avg("query", "bytes")/1024,
        query_ms=avg("query_ms"), top_k_pct=100*avg("correct")/k,
        exact_pct=100*mean(r["correct"] == k for r in rows),
        cut=sum(r["join"]["cut"] + r["query"]["cut"] for r in rows),
    )


def compare(pairs, k, a, b):
    # Average within each seed (including all sizes). Restart trials on the
    # same topology share peers, and keys in one trial share a contact set.
    diff = defaultdict(list)
    for (seed, _, size, prior, _, _), g in pairs.items():
        if seed and prior == 3 and size == k:
            diff[seed].append(100*(g[a]["copies"]-g[b]["copies"])/(128*(k-1)))
    values = [mean(v) for v in diff.values()]
    half = 2.040 * stdev(values) / math.sqrt(32)  # two-sided t, df = 31
    print(f"k={k} {a}-{b} single (pp) {mean(values):+.3f} +/- {half:.3f}, "
          f"{sum(x>0 for x in values)} positive, {sum(x==0 for x in values)} equal, "
          f"{sum(x<0 for x in values)} negative", file=sys.stderr)


if __name__ == "__main__":
    pairs = trials(sys.argv[1])
    groups = defaultdict(list)
    for (seed, n, k, prior, _, draw), g in pairs.items():
        for p, r in g.items():
            scope = "network" if seed else ("S1" if draw < 128 else "S1_varied_RTT")
            groups[(scope, prior, k, n, p)].append(r)
            if seed:
                groups[("pooled", prior, k, 0, p)].append(r)
    writer = None
    for (scope, prior, k, n, p), rows in sorted(groups.items()):
        row = dict(scope=scope, prior=prior, k=k, n=n or "all", policy=p, **summarize(rows, k))
        if writer is None:
            writer = csv.DictWriter(sys.stdout, fieldnames=row, lineterminator="\n")
            writer.writeheader()
        writer.writerow({f: round(v, 5) if isinstance(v, float) else v for f, v in row.items()})
    for k in (3, 5, 20):
        for a, b in ("BA", "BD"):
            compare(pairs, k, a, b)
