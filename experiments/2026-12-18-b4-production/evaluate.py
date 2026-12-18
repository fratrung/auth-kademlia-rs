"""Audit the local B4 production API matrix, with no external retry."""
import gzip
import json
from statistics import mean
import sys


def require(ok, identity):
    if not ok:
        raise ValueError(identity)


def expected():
    for trial in range(3):
        for early in (False, True):
            for case in ("healthy", "slow", "isolated"):
                for width in (1, 4, 16, 32):
                    yield case, trial, early, width, False
                yield case, trial, early, 32, True
            for case in ("seed", "offline", "return"):
                yield case, trial, early, 16, False


with gzip.open(sys.argv[1]) as f:
    rows = [json.loads(line) for line in f]

seen = set()
for row in rows:
    case = row["case"]
    key = case, row["trial"], row["early"], row["width"], row["same"]
    connected = case not in ("offline", "return")
    require(key not in seen and row["node"] == [13, 105, 67][row["trial"]], key)
    seen.add(key)
    require(row["ok"] == connected and row["storage"] == row["after_stop"] == 0, key)
    require(len(row["reads"]) == row["width"], key)
    require(len(row["recovered"]) == (16 if case == "return" else 0), key)
    for probe, in row["reads"]:
        require(probe["ok"] == connected and probe["miss"] != connected, key)
        require(probe["start"] <= probe["end"], key)
        if not row["early"]:
            require(probe["start"] >= row["joined"], key)
    for probe, in row["recovered"]:
        require(probe["ok"] and not probe["miss"] and probe["start"] > row["joined"], key)
    if case == "offline":
        require(not row["live"] and not row["trace"]["passes"] and set(row["sent"]) == {"Ping"}, key)
    else:
        require(row["live"] and not row["pending"] and row["trace"]["finished"], key)
        entry, = row["trace"]["passes"]
        require(entry["result"] == {"end": "complete", "listed": 0, "taken": 0}, key)
require(seen == set(expected()), "incomplete matrix")


def summary(group):
    calls = [q for r in group for (q,) in r["reads"]]
    return dict(starts=len(group), reads=len(calls), valid=sum(q["ok"] for q in calls),
                valid_before_join=sum(q["ok"] and q["end"] < r["joined"]
                                      for r in group for (q,) in r["reads"]),
                valid_after_recovery=sum(len(r["recovered"]) for r in group),
                last_result_ms=round(mean(max(q["end"] for (q,) in r["reads"])
                                          for r in group)/1000, 3),
                max_rpc=max(r["peak_rpc"] for r in group), drops=sum(r["drops"] for r in group),
                max_rss_kib=max(r["final"][1] for r in group),
                mean_kib=round(mean(sum(s["bytes"] for s in r["sent"].values()) +
                                    sum(s[0] for s in r["peers_sent"].values())
                                    for r in group)/1024, 2))


print(json.dumps({case: {mode: summary([r for r in rows if r["case"] == case and r["early"] == early])
                         for mode, early in (("wait", False), ("background", True))}
                  for case in sorted({r["case"] for r in rows})}, indent=2))
