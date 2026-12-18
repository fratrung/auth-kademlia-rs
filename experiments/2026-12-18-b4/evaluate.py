"""Audit the measured reads and compare paired bootstrap policies."""
import json
from pathlib import Path
from statistics import mean, median
import sys


def check(ok, row):
    if not ok:
        raise ValueError(row)


def metrics(r):
    p = r["probes"]
    initial = p[0]
    valid = next((q["end"] for q in p if q["ok"]), None)
    sent = {k: (v["bytes"], v["datagrams"]) for k, v in r["sent"].items()}
    wire = list(sent.items()) + list(r["peers_sent"].items())
    read = [v for k, v in wire if k.startswith("FindValue")]
    check(len(p) in (1, 2) and initial["during"] == r["early"] and
          (initial["start"] < r["joined"]) == r["early"], r)
    check(all(q["start"] <= q["end"] and q["ok"] != q["miss"] for q in p), r)
    if len(p) == 2:
        check(initial["miss"] and initial["during"] and
              p[1]["start"] >= max(initial["end"], r["joined"]) and not p[1]["during"], r)
    check(r["nearest"] == 20 and not r["local"] and not r["pending"] and
          r["trace"]["finished"] and r["sync_end"] >= max(p[-1]["end"], r["joined"]), r)
    entry, = r["trace"]["passes"]
    check(len(set(entry["neighbours"])) == 10 and
          entry["result"] == {"end": "complete", "listed": 0, "taken": 0}, r)
    check(sent["Ping"][1] >= 3 and "FindValue" in sent and read, r)
    return dict(first_valid_ms=valid/1000 if valid is not None else None,
                first_result_ms=initial["end"]/1000, bootstrap_ms=r["joined"]/1000,
                first_miss=initial["miss"], retry_ok=len(p) == 2 and p[1]["ok"],
                valid_before_join=valid is not None and valid < r["joined"],
                total_bytes=sum(v[0] for _, v in wire),
                datagrams=sum(v[1] for _, v in wire),
                outgoing_bytes=sum(v[0] for v in sent.values()),
                get_bytes=sum(v[0] for v in read),
                get_requests=sent["FindValue"][1],
                peak_rpc=r["peak_rpc"], peak_rss_kib=r["final"][1],
                growth_kib=r["final"][1]-r["listen"][0])


def summarize(rows):
    result = {"n": len(rows)}
    for k in rows[0]:
        vals = [x[k] for x in rows if x[k] is not None]
        if k in ("first_miss", "retry_ok", "valid_before_join"):
            result[k] = sum(vals)
        else:
            result[k] = dict(n=len(vals), avg=round(mean(vals), 3),
                             median=round(median(vals), 3), maximum=max(vals)) if vals else None
    return result


cases = ["healthy", "slow", "seed", "near", "isolated"]
rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
index = {(r["case"], r["trial"], r["early"]): r for r in rows}
check(len(rows) == len(index) == 60, len(rows))
for (case, trial, early), r in index.items():
    paired = index[case, trial, not early]
    check(all(r[k] == paired[k] for k in ("node", "offline", "cpus")), r)
    check(r["node"] == index["healthy", trial, False]["node"], r)
check(len(set(r["node"] for r in rows)) == 6, "receivers")
summary = {}
for group in [*cases, "all"]:
    modes = {}
    for early, name in [(False, "wait"), (True, "background")]:
        samples = [metrics(index[c, i, early]) for c in cases if group in (c, "all")
                   for i in range(6)]
        modes[name] = summarize(samples)
    summary[group] = modes
print(json.dumps(summary, indent=2))
