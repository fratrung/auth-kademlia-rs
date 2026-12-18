"""Verify the paired reads and the sources of the recovered copies."""
import json
from pathlib import Path
from statistics import mean
import sys


def check(ok, row):
    if not ok:
        raise ValueError(row)


def times(values):
    return {"average_ms": round(mean(values)/1000, 3),
            "max_ms": round(max(values)/1000, 3)}


cases = ["healthy", "slow", "seed", "near", "isolated"]
returns = ["join_new", "join_known", "done_new", "done_known", "other_closer",
           "returned", "refresh_new", "refresh_known", "maintenance", "silent_seed"]
rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
index = {}
for r in rows:
    k = (r["case"], r["trial"], r.get("early"))
    check(k not in index, r)
    index[k] = r
    s = r["trace"]
    entry, = s["passes"]
    check(s["finished"] and len(set(entry["neighbours"])) == 10 and
          entry["result"] == {"end": "complete", "listed": 0, "taken": 0}, r)
check(len(index) == 60, len(index))
out = {"read": {}, "return": {}}
for case in cases:
    out["read"][case] = {}
    for early in [False, True]:
        group = [index[case, trial, early] for trial in range(3)]
        for r in group:
            pair = index[case, r["trial"], not early]
            p = r["probe"]
            miss = early and case == "isolated"
            check(all(r[f] == pair[f] for f in ["node", "offline", "cpus"]), r)
            check(r["nearest"] == 20 and not r["local"] and p["during"] == early and
                  p["start"] <= p["end"] and (p["start"] < r["joined"]) == early and
                  p["ok"] != miss and p["miss"] == miss and
                  r["retry"] == (True if miss else None), r)
        out["read"][case]["early" if early else "after"] = {
            "n": len(group), "correct": sum(r["probe"]["ok"] for r in group),
            "correct_before_join": sum(r["probe"]["ok"] and r["probe"]["end"] < r["joined"]
                                       for r in group),
            "retry_ok": sum(r["retry"] is True for r in group),
            "result": times([r["probe"]["end"] for r in group]),
            "get": times([r["probe"]["end"] - r["probe"]["start"] for r in group]),
            "bootstrap": times([r["joined"] for r in group]),
            "peak_rpc": max(r["peak_rpc"] for r in group),
            "peak_rss_kib": max(r["final"][1] for r in group),
            "max_growth_kib": max(r["final"][1] - r["listen"][0] for r in group)}
for case in returns:
    group = [index[case, trial, None] for trial in range(3)]
    installed = case not in ("join_known", "done_known", "other_closer", "refresh_known")
    for r in group:
        check(r["b"] not in r["trace"]["passes"][0]["neighbours"] and
              r["finished_on_return"] != case.startswith("join_") and
              r["known"] == (case.endswith("_known") or case == "returned") and
              r["rank"] == (3 if case == "other_closer" else 1) and
              r["linked"] and r["read_ok"] and r["final_ok"] and
              r["before_get"] == r["after_get"] == installed and
              (r["repub_us"] is None) == installed and
              r["origin"] == {"pass": None, "peer": r["b"]} and
              bool(r["refresh_targets"]) == case.startswith("refresh_") and
              r["quiet"] == ({"knew": False, "held": False} if case == "silent_seed" else None), r)
    out["return"][case] = {
        "n": len(group), "installed_before_get": sum(r["before_get"] for r in group),
        "remote_get_ok": sum(r["read_ok"] and not r["before_get"] for r in group),
        "installed_after_get": sum(r["after_get"] for r in group),
        "installed_final": sum(r["final_ok"] for r in group),
        "observation": times([r["observed_us"] for r in group]),
        "republish": None if installed else times([r["repub_us"] for r in group])}
print(json.dumps(out, indent=2))
