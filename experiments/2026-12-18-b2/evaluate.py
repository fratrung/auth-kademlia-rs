"""Check the B2 mechanisms against the three B1 double timeouts."""
import gzip
import json
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
raw = here.parent / "2026-12-18-bootstrap/raw"


def baseline(index):
    with gzip.open(raw / f"{index:02}.gz") as source:
        trial = json.load(source)
    stages = trial["stages"]
    silent, = trial["silent"]
    peer = int(silent.split("-")[1])
    path = []
    for event in stages["TIMEOUT"]:
        if event["addr"] != f"10.213.0.{peer+10}:4000":
            raise ValueError(event)
        phase = ("seeds" if event["ts"] < stages["OWN"][0] else
                 "own" if event["ts"] < stages["REFRESH"][0]["ts"] else "refresh")
        path.append((phase, event["kind"]))
    if len(path) != 2:
        raise ValueError(path)
    return int(trial["n"].split("-")[1]), peer, path


def verify(row, index, mode):
    receiver, peer, path = baseline(index)
    events = [(phase, event) for _, phase, event in row["events"]]
    if (row["receiver"], row["silent"], row["control"], row["nearest"]) != (
            receiver, peer, mode, 20):
        raise ValueError(row)
    expected = path if mode == "empty" else path[:1]
    observed = [e for e in events if e[1] in ("Ping", "FindNode")]
    if observed != expected:
        raise ValueError(observed)
    # Check order without requiring a fixed number of reports from neighbours.
    required = []
    for phase, kind in path:
        if kind == "Ping":
            steps = ["Ping", "ping_miss"]
        elif mode == "known":
            steps = (["live", "find", "FindNode", "backoff", "lookup_failed"]
                     if phase == "own" else ["skip_backoff"])
        else:
            steps = ["new", "find"]
            if mode != "return":
                steps += ["FindNode", "unregistered", "lookup_failed"]
        required.extend((phase, step) for step in steps)
    stream = iter(events)
    if not all(step in stream for step in required):
        raise ValueError((required, events))
    if (row["held"], row["failing"], row["included"]) != (
            mode != "empty", mode == "known", mode == "return"):
        raise ValueError(row)
    if events.count(("own", "find")) + events.count(("refresh", "find")) != (
            required.count(("own", "find")) + required.count(("refresh", "find"))):
        raise ValueError(events)
    print(f"B1 {index:02} {mode:6} {row['duration_us']/1000:.1f} ms  {observed}")


cases = [(2, "empty"), (31, "empty"), (36, "empty"), (36, "known"), (2, "return")]
with Path(sys.argv[1]).open() as source:
    for line, (index, mode) in zip(source, cases, strict=True):
        verify(json.loads(line), index, mode)
