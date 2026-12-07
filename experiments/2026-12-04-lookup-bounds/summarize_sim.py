#!/usr/bin/env python3
"""Tables of the simulation (run_sim.sh), in Markdown.

  summarize_sim.py <before.jsonl> <now.jsonl>

1. The bound: per configuration, the most requests one lookup sent in any
   case of either version, against 8 x (k + alpha).
2. Honest networks, today's code: requests per lookup (median, p99,
   maximum) by size, knowledge and configuration, nodes and value.
3. Each case, before and after: requests (p99 and maximum), duration
   (median and p99, ms), lookups cut short, and what they found (the
   closest live nodes on average, for nodes; lookups that found the
   record, for a value).
4. Lookups of today's code whose own count of requests differs from the
   network's.
"""
import json
import sys
from collections import defaultdict

CONFIGS = [(3, 3), (5, 3), (20, 3), (25, 5)]


def load(path):
    with open(path) as f:
        return [json.loads(line) for line in f if line.strip()]


def key(c):
    return (c["n"], c["knowledge"], c["variant"], c["k"], c["alpha"], c["kind"])


def fmt(x):
    return f"{x:.0f}" if float(x).is_integer() else f"{x:.1f}"


def main(before_path, now_path):
    before, now = load(before_path), load(now_path)
    vb, vn = before[0]["version"], now[0]["version"]
    by_before = {key(c): c for c in before}
    by_now = {key(c): c for c in now}
    if set(by_before) != set(by_now):
        sys.exit("the two files do not hold the same cases")

    print(f"## 1. The bound against the most requests of one lookup ({vb} and {vn})\n")
    print("| k | alpha | bound | most, honest | most, slow | most, gone | case of the most |")
    print("|---|---|---|---|---|---|---|")
    for k, alpha in CONFIGS:
        cases = [c for c in before + now if (c["k"], c["alpha"]) == (k, alpha)]
        most = {v: max(c["sent"]["max"] for c in cases if c["variant"] == v) for v in ("honest", "slow", "gone")}
        top = max(cases, key=lambda c: c["sent"]["max"])
        where = f'{top["version"]}, n = {top["n"]}, {top["knowledge"]}, {top["variant"]}, {top["kind"]}'
        print(f'| {k} | {alpha} | {cases[0]["bound"]} | {fmt(most["honest"])} | {fmt(most["slow"])} '
              f'| {fmt(most["gone"])} | {where} |')

    print(f"\n## 2. Honest networks, {vn}: requests per lookup (median / p99 / maximum)\n")
    sizes = sorted({c["n"] for c in now})
    for knowledge in ("all", "buckets"):
        for kind in ("nodes", "value"):
            print(f"\n{kind} lookups, each node knowing {'every other' if knowledge == 'all' else 'k per bucket'}:\n")
            print("| n | " + " | ".join(f"k {k}, alpha {a}" for k, a in CONFIGS) + " |")
            print("|---|" + "---|" * len(CONFIGS))
            for n in sizes:
                cells = []
                for k, a in CONFIGS:
                    s = by_now[(n, knowledge, "honest", k, a, kind)]["sent"]
                    cells.append(f'{fmt(s["p50"])} / {fmt(s["p99"])} / {fmt(s["max"])}')
                print(f"| {n} | " + " | ".join(cells) + " |")

    print(f"\n## 3. Each case: {vb} -> {vn}\n")
    print("found: for nodes, the mean of the k closest live nodes found; for a value, lookups that found it")
    print("(of 1000).\n")
    print("| n | knowledge | variant | k/alpha | kind | sent p99 | sent max | ms p50 | ms p99 | cut short | found |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for kk in sorted(by_before, key=lambda t: (t[0], t[1], ["honest", "slow", "gone"].index(t[2]), t[3], t[5])):
        b, w = by_before[kk], by_now[kk]
        n, knowledge, variant, k, a, kind = kk
        found = (lambda c: fmt(c["found_closest"]["mean"])) if kind == "nodes" else (lambda c: str(c["found"]))
        print(f'| {n} | {knowledge} | {variant} | {k}/{a} | {kind} '
              f'| {fmt(b["sent"]["p99"])} -> {fmt(w["sent"]["p99"])} '
              f'| {fmt(b["sent"]["max"])} -> {fmt(w["sent"]["max"])} '
              f'| {fmt(b["ms"]["p50"])} -> {fmt(w["ms"]["p50"])} '
              f'| {fmt(b["ms"]["p99"])} -> {fmt(w["ms"]["p99"])} '
              f'| {b["cut_short"]} -> {w["cut_short"]} '
              f'| {found(b)} -> {found(w)} |')

    print("\n## 4. Lookups whose own count differs from the network's\n")
    lookups = sum(c["sent"]["n"] for c in now)
    print(f'- {vn}: {sum(c["miscounted"] for c in now)} of {lookups}')
    print(f"- {vb}: its lookups report no count (built from the commit, without the lookup log)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
