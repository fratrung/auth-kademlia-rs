#!/usr/bin/env python3
"""Measurement mode of the testbed: how long operations take, and when their
result becomes readable from other nodes.

Built on testbed.py: start a network with it first.

    testbed/testbed.py up --nodes 10 --k 3 --profile wan-eu
    testbed/measure.py publish --rounds 20    # publication time and availability
    testbed/measure.py publish --rounds 20 --watchers 0 --counters   # and what the nodes sent
    testbed/measure.py publish --rounds 20 --watchers 0 --verify-copies
    testbed/measure.py publish --rounds 100 --watchers 0 --verify-copies --persistent-control
    testbed/measure.py gateway testbed/.generated/publish-lan-TIMESTAMP.json --node node-2 --parallel 16
    testbed/measure.py lookups --discard      # every node's log of lookups starts again
    testbed/measure.py lookups                # the lookups since, and the most requests waiting per node
    testbed/measure.py update --rounds 20     # rotation time, and which replicas hold the new version
    testbed/measure.py update --rounds 20 --rotations 2 --restart 1  # a replica restarted before the second
    testbed/measure.py update --rounds 20 --restart 1 --liars 1      # one replica lies in FindHash
    testbed/measure.py churn --duration 600 --liars 1                # copies over time while nodes crash
    testbed/measure.py outage --lost 4 8 12 --rounds 5               # owner offline, replicas lost at once
    testbed/measure.py sync --rounds 20 --liars 5                    # a replica restarted empty, liars in ListKeys

See testbed/README.md, section "Measurement mode".
"""

import argparse
import base64
import concurrent.futures
import hashlib
import json
import math
import random
import statistics
import sys
import time
from collections import Counter
from contextlib import ExitStack
from pathlib import Path

sys.dont_write_bytecode = True  # no __pycache__ inside the repository
sys.path.insert(0, str(Path(__file__).resolve().parent))
from testbed import (  # noqa: E402
    GENERATED, IMAGE, check_node, container, ctl, fail, load_config, node_setup, run, shown,
)
from attack import keys_of, record_key, wait_answering  # noqa: E402
from control import persistent_channels  # noqa: E402
import s1  # noqa: E402


def summary(values):
    """Median, percentiles and maximum of a list of milliseconds."""
    if not values:
        return "no samples"
    ordered = sorted(values)
    p95 = ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]
    p99 = ordered[math.ceil(0.99 * len(ordered)) - 1]
    return (f"median {statistics.median(ordered):.1f} ms, p95 {p95:.1f} ms, "
            f"p99 {p99:.1f} ms, max {ordered[-1]:.1f} ms (n={len(ordered)})")


def ranked(values):
    """Median, 95th and 99th percentiles and maximum of a list of numbers,
    the percentiles by the nearest rank, as in summary."""
    if not values:
        return {"n": 0}
    ordered = sorted(values)
    return {"n": len(ordered), "median": statistics.median(ordered),
            "p95": ordered[math.ceil(0.95 * len(ordered)) - 1],
            "p99": ordered[math.ceil(0.99 * len(ordered)) - 1], "max": ordered[-1]}


def live_nodes(nodes):
    """Those of `nodes` whose containers are running: a node killed or
    stopped is left out."""
    result = run(["docker", "ps", "--format", "{{.Names}}"], capture=True, check=False)
    running = set(result.stdout.split())
    return [node for node in nodes if container(node) in running]


# Upper bounds of the check duration buckets, as in src/counters.rs.
CHECK_DURATION_BOUNDS_MS = [10, 25, 50, 100, 200, 500, 1000, 2000]


def all_counters(pool, nodes, *, control=None):
    """Counters of every node (`ctl <node> counters`), by node."""
    control = ctl if control is None else control
    replies = pool.map(lambda n: (control(n, "counters", check=False) or {}).get("counters"), nodes)
    return dict(zip(nodes, replies))


def counters_delta(before, after):
    """What every node together sent between two snapshots of all_counters.
    A node whose counts went back restarted in between and counted again
    from zero: it counts from zero here too, a lower bound, where its
    difference went negative. A node without both snapshots is left out.
    Both are named (`restarted`, `unread`), so that a total missing part of
    the nodes does not pass for a whole one. A node that restarted and then
    counted past every earlier count is not seen: the snapshot carries no
    start identifier."""
    total = {"sent": {}, "resends_to_measured_peers": 0, "resends_to_unmeasured_peers": 0, "checks": {},
             "restarted": [], "unread": []}
    for node in sorted(set(before) | set(after)):
        first, last = before.get(node), after.get(node)
        if not last or not first:
            total["unread"].append(node)
            continue
        if went_back(first, last):
            total["restarted"].append(node)
            first = zeroed(last)
        for kind, sent in last["sent"].items():
            was = first["sent"].get(kind, {"datagrams": 0, "bytes": 0})
            into = total["sent"].setdefault(kind, {"datagrams": 0, "bytes": 0})
            into["datagrams"] += sent["datagrams"] - was["datagrams"]
            into["bytes"] += sent["bytes"] - was["bytes"]
        for key in ("resends_to_measured_peers", "resends_to_unmeasured_peers"):
            total[key] += last[key] - first[key]
        for key, value in last["checks"].items():
            if isinstance(value, list):
                into = total["checks"].setdefault(key, [0] * len(value))
                for i, v in enumerate(value):
                    into[i] += v - first["checks"][key][i]
            else:
                total["checks"][key] = total["checks"].get(key, 0) + value - first["checks"][key]
    total["sent"] = {kind: sent for kind, sent in total["sent"].items() if sent["datagrams"]}
    return total


def went_back(first, last):
    """Whether a count of the snapshot `last` is below the same count of
    `first`."""
    if isinstance(last, dict):
        return any(key in first and went_back(first[key], value) for key, value in last.items())
    if isinstance(last, list):
        return any(went_back(was, value) for was, value in zip(first, last))
    if isinstance(last, (int, float)) and not isinstance(last, bool):
        return last < first
    return False


def zeroed(value):
    """A snapshot of counters with every count at zero: what a node that
    restarted counted from."""
    if isinstance(value, dict):
        return {key: zeroed(item) for key, item in value.items()}
    if isinstance(value, list):
        return [zeroed(item) for item in value]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return 0
    return value


def print_incomplete(counted):
    """The summary line of the rounds whose counters miss some nodes."""
    partial = [c for c in counted if c.get("restarted") or c.get("unread")]
    if partial:
        print(f"  rounds with counters missing nodes: {len(partial)} of {len(counted)} "
              f"({sum(len(c.get('unread', [])) for c in partial)} node snapshots unread, "
              f"{sum(len(c.get('restarted', [])) for c in partial)} counted from a restart): "
              f"their totals are lower bounds")


def print_counters(rounds, per="publication"):
    """Medians per operation of what the nodes sent, and the checks of all rounds."""
    counted = [r["counters"] for r in rounds if r.get("counters")]
    if not counted:
        return
    print_incomplete(counted)
    median = lambda values: statistics.median(values) if values else 0
    total_bytes = [sum(s["bytes"] for s in c["sent"].values()) for c in counted]
    total_datagrams = [sum(s["datagrams"] for s in c["sent"].values()) for c in counted]
    print(f"  sent by all nodes per {per} (median of {len(counted)}): "
          f"{median(total_bytes) / 1024:.1f} KiB, {median(total_datagrams):.0f} datagrams")
    kinds = sorted({kind for c in counted for kind in c["sent"]})
    for kind in kinds:
        values = [c["sent"].get(kind, {"datagrams": 0, "bytes": 0}) for c in counted]
        print(f"    {kind:<16} {median([v['bytes'] for v in values]) / 1024:8.1f} KiB "
              f"{median([v['datagrams'] for v in values]):6.0f} datagrams")
    measured = sum(c["resends_to_measured_peers"] for c in counted)
    unmeasured = sum(c["resends_to_unmeasured_peers"] for c in counted)
    print(f"  resends in all rounds: {measured} to measured peers, {unmeasured} to peers never measured")
    checks = {}
    for c in counted:
        for key, value in c["checks"].items():
            if isinstance(value, list):
                into = checks.setdefault(key, [0] * len(value))
                for i, v in enumerate(value):
                    into[i] += v
            else:
                checks[key] = checks.get(key, 0) + value
    if checks:
        # The outcomes of this image, then those of older ones, so that the
        # same mode measures both.
        ended = ", ".join(f"{key} {checks[key]}" for key in
                          ("accepted", "accepted_with_silence", "superseded", "unshown_claims",
                           "nobody_to_ask", "invalid",
                           "newer_claimed", "other_version", "not_following", "holder_behind",
                           "fetch_refused", "too_few_votes", "no_answer",
                           "none_or_same", "other", "unbound") if key in checks)
        print(f"  checks in all rounds: {ended}")
        if checks.get("fetches"):
            fetch_labels = [f"<={b} ms" for b in CHECK_DURATION_BOUNDS_MS] + [f">{CHECK_DURATION_BOUNDS_MS[-1]} ms"]
            print(f"  checks that fetched claimed records: {checks['fetches']}, by whole check duration: " +
                  ", ".join(f"{label}: {n}" for label, n in zip(fetch_labels, checks.get("fetch_duration_ms", [])) if n))
        rounds_hist = checks.get("rounds", [])
        print("  check lookups by rounds: " + ", ".join(
            f"{i + 1}{'+' if i + 1 == len(rounds_hist) else ''}: {n}" for i, n in enumerate(rounds_hist)))
        durations = checks.get("duration_ms", [])
        labels = [f"<={b} ms" for b in CHECK_DURATION_BOUNDS_MS] + [f">{CHECK_DURATION_BOUNDS_MS[-1]} ms"]
        print("  check lookups by duration: " + ", ".join(
            f"{label}: {n}" for label, n in zip(labels, durations) if n))
        lookups = sum(rounds_hist)
        if lookups:
            print(f"  check lookup mean duration: {checks['duration_total_us'] / lookups / 1000:.1f} ms")


def print_read_counters(rounds):
    """What the nodes sent per remote read, over the reads after each publication."""
    with_counters = [r for r in rounds if r.get("read_counters")]
    counted = [(r["read_counters"], sum(s["local_copy"] is False for s in r["read_samples"]))
               for r in with_counters if all(s["local_copy"] is not None for s in r["read_samples"])]
    if len(counted) < len(with_counters):
        print(f"  read traffic omitted for {len(with_counters) - len(counted)} rounds with unknown read locality")
    remote = sum(n for _, n in counted)
    if not remote:
        return
    print_incomplete([delta for delta, _ in counted])
    sent = {}
    for delta, _ in counted:
        for kind, value in delta["sent"].items():
            into = sent.setdefault(kind, {"datagrams": 0, "bytes": 0})
            into["datagrams"] += value["datagrams"]
            into["bytes"] += value["bytes"]
    total_bytes = sum(v["bytes"] for v in sent.values())
    total_datagrams = sum(v["datagrams"] for v in sent.values())
    print(f"  sent by all nodes per observed remote read attempt (mean of {remote}): "
          f"{total_bytes / remote / 1024:.1f} KiB, {total_datagrams / remote:.1f} datagrams")
    for kind in sorted(sent):
        print(f"    {kind:<16} {sent[kind]['bytes'] / remote / 1024:8.2f} KiB "
              f"{sent[kind]['datagrams'] / remote:6.1f} datagrams")


def read_sample(node, did, reply):
    reply = reply or {}
    outcome = "error"
    if isinstance(reply.get("found"), bool) and isinstance(reply.get("ms"), (int, float)):
        outcome = "found" if reply["found"] else "empty"
    return {"node": node, "did": did, "outcome": outcome, "ms": reply.get("ms"),
            "local_copy": reply.get("local_copy"), "record": reply.get("record")}


def copy_outcome(reply, did, expected):
    """What a node's storage (`ctl <node> storage`) holds for `did`: the
    record expected (`match`), another record of the DID (`different`),
    none (`empty`), or `error` when the command failed."""
    reply = reply or {}
    if not isinstance(reply.get("records"), list):
        return "error"
    records = [entry["record"] for entry in reply["records"] if entry["record"].get("did") == did]
    if not records:
        return "empty"
    if any(record.get("seq") == expected["seq"] and record.get("signing_key") == expected["signing_key"]
           for record in records):
        return "match"
    return "different"


def after_reply_times(started, finished, returned_at):
    return {"started_after_reply_ms": round(1000 * (started - returned_at), 3),
            "finished_after_reply_ms": round(1000 * (finished - returned_at), 3)}


def copy_sample(node, outcome, started, finished, returned_at):
    return {"node": node, "outcome": outcome, **after_reply_times(started, finished, returned_at)}


def sample_copies(pool, nodes, did, expected, returned_at, *, control, targeted):
    """Sample each replica's local storage after the publish reply reaches this driver."""
    command = ("storage", did) if targeted else ("storage",)

    def sample(node):
        started = time.monotonic()
        reply = control(node, *command, check=False)
        return copy_sample(node, copy_outcome(reply, did, expected), started, time.monotonic(), returned_at)

    return list(pool.map(sample, nodes))


def looked_again(entry):
    """The replicas due a publication's round looked at again, each as what
    its first look found and what the second found."""
    first = {s["node"]: s["outcome"] for s in entry.get("copy_samples", [])}
    return [(first.get(s["node"]), s["outcome"]) for s in entry.get("late_copy_samples") or []]


def read_after_publish(control, node, did, returned_at):
    started = time.monotonic()
    reply = control(node, "get", did, check=False)
    finished = time.monotonic()
    return read_sample(node, did, reply) | after_reply_times(started, finished, returned_at)


def cmd_publish(args):
    """Each round: the owner creates a new DID; some nodes start reading it in
    a loop; the owner publishes it; then every other node reads it once.
    With --verify-copies every running node, the owner too, looks in its
    storage as soon as the reply arrives, and the replicas due, the `k`
    running nodes closest to the DID, that had no copy look again
    --look-again-after seconds after it. A copy then, where the first look
    found none, is one the replica wrote late, not one it lost; where the
    first look failed, what the replica held then is unknown."""
    config = load_config()
    check_node(args.owner, config)
    every = [f"node-{i}" for i in range(1, config["nodes"] + 1)]
    nodes = live_nodes(every)
    absent = [n for n in every if n not in nodes]
    if args.owner in absent:
        fail(f"the owner {args.owner} is not running")
    others = [n for n in nodes if n != args.owner]
    rounds = []
    print(
        f"publish: {args.rounds} rounds, owner {args.owner}, {config['nodes']} nodes, k={config['k']}, "
        f"profile {config['profile']}, image {config.get('image', IMAGE)}{node_setup(config)}"
    )
    if absent:
        print(f"not running, left out of the copies, the reads and the counters: {len(absent)} nodes "
              f"({', '.join(absent)})")
    print(f"{'round':>5}  {'outcome':<10} {'publish':>9}  {'first read':>10}  {'reads after':>11}")
    if args.counters and args.watchers:
        print("note: the watchers' reads are counted too; --watchers 0 counts the publication alone")
    with ExitStack() as sessions, concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        control = ctl
        if args.persistent_control:
            started = time.monotonic()
            control = sessions.enter_context(persistent_channels(pool, nodes, timeout=60))
            print(f"control streams ready on {len(nodes)} nodes in {time.monotonic() - started:.1f} s", flush=True)
        for number in range(1, args.rounds + 1):
            did = control(args.owner, "new")["did"]
            start = (number - 1) * args.watchers
            watchers = [others[(start + i) % len(others)] for i in range(args.watchers)]
            # A watcher blocks until it finds the record. Give it its own
            # connection so it cannot delay commands on the persistent one.
            watching = [pool.submit(ctl, w, "watch", did, str(args.watch_ms), check=False) for w in watchers]
            if watching or not args.persistent_control:
                time.sleep(args.lead)  # let the watchers start reading before the publication
            before = all_counters(pool, nodes, control=control) if args.counters else None
            published = control(args.owner, "publish")
            returned_at = time.monotonic()
            copies = None
            if args.verify_copies:
                expected = published.get("record") or {}
                if expected.get("did") != did or expected.get("seq") is None or not expected.get("signing_key"):
                    fail("publish did not report the DID, position and signing key needed to sample its copies")
                copies = sample_copies(pool, nodes, did, expected, returned_at,
                                       control=control, targeted=args.persistent_control)
            after = None
            if args.counters:
                time.sleep(max(0, args.settle - (time.monotonic() - returned_at)))
                after = all_counters(pool, nodes, control=control)
            seen = [f.result() or {} for f in watching]
            before_reads = all_counters(pool, nodes, control=control) if args.counters and watching else after
            reads = list(pool.map(lambda n: read_after_publish(control, n, did, returned_at), others))
            after_reads = all_counters(pool, nodes, control=control) if args.counters else None
            due = late = None
            if copies is not None:
                due = closest(nodes, dht_key(did), config["k"])
                held = {s["node"] for s in copies if s["outcome"] == "match"}
                lacking = [n for n in due if n not in held]
                late = []
                if lacking:
                    time.sleep(max(0, args.look_again_after - (time.monotonic() - returned_at)))
                    late = sample_copies(pool, lacking, did, expected, returned_at,
                                         control=control, targeted=args.persistent_control)

            started = published["started_unix_ms"]
            delays = [w["found_unix_ms"] - started for w in seen if w.get("found")]
            entry = {
                "did": did,
                "outcome": published["outcome"],
                "publish_ms": published["ms"],
                "stored": published["stored"],
                "already_present": published.get("already_present"),
                "acknowledged": None if published.get("already_present") is None
                else published["stored"] + published["already_present"],
                "expected": published["expected_replicas"],
                "readable_after_ms": sorted(delays),
                "watchers_found": len(delays),
                "watchers": len(seen),
                "reads_found": sum(r["outcome"] == "found" for r in reads),
                "reads": len(reads),
                "read_samples": reads,
                "remote_read_ms": [r["ms"] for r in reads if r["outcome"] == "found" and r["local_copy"] is False],
            }
            if copies is not None:
                entry["expected_record"] = expected
                entry["copy_samples"] = copies
                entry["replicas_due"] = due
                entry["late_copy_samples"] = late
            if args.counters:
                entry["counters"] = counters_delta(before, after)
                entry["read_counters"] = counters_delta(before_reads, after_reads)
            rounds.append(entry)
            first = f"{min(delays):.1f} ms" if delays else "never"
            print(f"{number:>5}  {entry['outcome']:<10} {entry['publish_ms']:>6.1f} ms  {first:>10}  "
                  f"{entry['reads_found']}/{entry['reads']}", flush=True)

    count = lambda value: sum(1 for r in rounds if r["outcome"] == value)
    print("\nsummary")
    print("  outcomes: " + ", ".join(f"{o} {count(o)}" for o in sorted({r['outcome'] for r in rounds})))
    print(f"  publication time: {summary([r['publish_ms'] for r in rounds])}")
    firsts = [r["readable_after_ms"][0] for r in rounds if r["readable_after_ms"]]
    print(f"  readable by the first watcher, from the start of the publication: {summary(firsts)}")
    found = sum(r["watchers_found"] for r in rounds)
    watched = sum(r["watchers"] for r in rounds)
    print(f"  watchers that found it within {args.watch_ms} ms: {found}/{watched}")
    reads_found = sum(r["reads_found"] for r in rounds)
    reads = sum(r["reads"] for r in rounds)
    errors = sum(s["outcome"] == "error" for r in rounds for s in r["read_samples"])
    print(f"  reads by every other node after publication: {reads_found}/{reads} found, {errors} command errors")
    print(f"  successful remote read time: {summary([ms for r in rounds for ms in r['remote_read_ms']])}")
    copies = [s for r in rounds for s in r.get("copy_samples", [])]
    if copies:
        print(f"  local copy samples across publications: {dict(Counter(s['outcome'] for s in copies))}")
        print(f"  copy sample finish after publish reply: {summary([s['finished_after_reply_ms'] for s in copies])}")
        # Without a copy: no record of the DID, or another one. Written
        # late: none at the first look, the copy at the second.
        again = [looked_again(r) for r in rounds]
        pairs = Counter(pair for looks in again for pair in looks)
        without = ("empty", "different")
        print(f"  replicas due without a copy right after the reply: "
              f"{sum(n for (first, _), n in pairs.items() if first in without)}, in "
              f"{sum(any(first in without for first, _ in looks) for looks in again)} rounds; "
              f"written late (none then, the copy {args.look_again_after:g} s after the reply): "
              f"{pairs['empty', 'match']}")
        failed = sum(n for (first, _), n in pairs.items() if first == "error")
        if failed:
            print(f"  replicas due whose first look failed, what they held then unknown: {failed}; "
                  f"holding it {args.look_again_after:g} s after the reply: {pairs['error', 'match']}")
    print_counters(rounds)
    print_read_counters(rounds)
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / f"publish-{config['profile']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"config": config, "args": vars(args) | {"func": None}, "absent": absent,
                               "rounds": rounds}, indent=2) + "\n")
    print(f"  details: {shown(out)}")


# Run batches from inside the container so Docker's per-exec startup does
# not space out the GETs. The concurrency and DIDs are positional arguments.
GATEWAY_READS = """
parallel=$1
shift
pending=0
for did do
    /app/testbed_node ctl get "$did" &
    pending=$((pending + 1))
    if [ "$pending" -eq "$parallel" ]; then
        wait
        pending=0
    fi
done
wait
"""


def gateway_reads(node, dids, parallel):
    result = run(["docker", "exec", container(node), "/bin/sh", "-c", GATEWAY_READS,
                  "gateway-reads", str(parallel), *dids], capture=True, check=False)
    replies = {}
    for line in result.stdout.splitlines():
        try:
            reply = json.loads(line)
        except ValueError:
            continue
        if isinstance(reply, dict) and isinstance(reply.get("did"), str):
            replies[reply["did"]] = reply
    if result.stderr and (result.returncode or len(replies) < len(dids)):
        sys.stderr.write(result.stderr)
    return [read_sample(node, did, replies.get(did)) for did in dids]


def cmd_gateway(args):
    """Read each DID in a publication report once from the same gateway."""
    config = load_config()
    check_node(args.node, config)
    if args.parallel < 1:
        fail("--parallel must be at least 1")
    try:
        report = json.loads(args.publications.read_text())
        dids = list(dict.fromkeys(r["did"] for r in report["rounds"]))
    except (OSError, ValueError, KeyError, TypeError) as error:
        fail(f"could not read DIDs from the publication report: {error}")
    if not dids:
        fail("the publication report contains no DIDs")

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        before = all_counters(pool, [args.node]) if args.counters else None
        started = time.monotonic()
        reads = gateway_reads(args.node, dids, args.parallel)
        elapsed_ms = round(1000 * (time.monotonic() - started), 3)
        after = all_counters(pool, [args.node]) if args.counters else None
    remote = [r for r in reads if r["local_copy"] is False]
    print(f"gateway {args.node}: {len(reads)} reads in {elapsed_ms:.1f} ms, up to {args.parallel} commands at once")
    print(f"  all reads: {dict(Counter(r['outcome'] for r in reads))}")
    print(f"  observed remote reads: {dict(Counter(r['outcome'] for r in remote))}")
    for outcome in ("found", "empty"):
        print(f"  remote read time ({outcome}): {summary([r['ms'] for r in remote if r['outcome'] == outcome])}")
    result = {"config": config, "node": args.node, "parallel": args.parallel, "elapsed_ms": elapsed_ms,
              "publications": str(args.publications), "publication_config": report.get("config"), "reads": reads}
    if args.counters:
        delta = counters_delta(before, after)
        result["counters"] = delta
        print_incomplete([delta])
        print(f"  FindValue datagrams sent by the gateway: {delta['sent'].get('FindValue', {}).get('datagrams', 0)}")
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / f"gateway-{config['profile']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(f"  details: {shown(out)}")


def lookup_summary(logs):
    """What the lookups of every node did, by kind: how they ended, how many
    were cut short, the requests each sent and how long each took; and the
    most requests a node had waiting at one time. `logs` maps each node to
    its log (`ctl <node> lookups`), or to None when it was not read."""
    lookups = [lookup for log in logs.values() if log for lookup in log["lookups"]]
    kinds = {}
    for kind in sorted({lookup["kind"] for lookup in lookups}):
        these = [lookup for lookup in lookups if lookup["kind"] == kind]
        kinds[kind] = {
            "lookups": len(these),
            "ends": dict(Counter(lookup["end"] for lookup in these)),
            "cut_short": sum(lookup["cut_short"] for lookup in these),
            "asked": ranked([lookup["asked"] for lookup in these]),
            "ms": ranked([lookup["us"] / 1000 for lookup in these]),
        }
    read = {node: log for node, log in logs.items() if log}
    waiting = {node: log["most_waiting"] for node, log in read.items()}
    busiest = max(waiting, key=waiting.get) if waiting else None
    return {
        "kinds": kinds,
        "most_waiting": ranked(list(waiting.values())),
        "busiest_node": busiest,
        "dropped": sum(log["dropped"] for log in read.values()),
        "unread": sorted(node for node, log in logs.items() if not log),
    }


def cmd_lookups(args):
    """Take every running node's log of lookups and its most requests
    waiting, which starts both again: with --discard, only to start them."""
    config = load_config()
    every = [f"node-{i}" for i in range(1, config["nodes"] + 1)]
    nodes = live_nodes(every)
    absent = [n for n in every if n not in nodes]
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        replies = pool.map(lambda n: (ctl(n, "lookups", check=False) or {}).get("lookups"), nodes)
        logs = dict(zip(nodes, replies))
    unread = sorted(node for node, log in logs.items() if not log)
    if args.discard:
        print(f"lookups: started again on {len(nodes) - len(unread)} nodes"
              + (f", unread: {', '.join(unread)}" if unread else "")
              + (f"; not running: {len(absent)}" if absent else ""))
        if unread:
            fail("some nodes did not start their log of lookups again")
        return
    result = lookup_summary(logs)
    print(f"lookups on {len(nodes) - len(unread)} nodes, profile {config['profile']}, k={config['k']}, "
          f"alpha={config.get('alpha')}" + (f"; not running: {len(absent)}" if absent else ""))
    for kind, seen in result["kinds"].items():
        asked, ms = seen["asked"], seen["ms"]
        print(f"  {kind}: {seen['lookups']} lookups, ends {seen['ends']}, cut short {seen['cut_short']}")
        print(f"    requests: median {asked['median']}, p95 {asked['p95']}, p99 {asked['p99']}, "
              f"max {asked['max']}")
        print(f"    duration: median {ms['median']:.1f} ms, p95 {ms['p95']:.1f} ms, p99 {ms['p99']:.1f} ms, "
              f"max {ms['max']:.1f} ms")
    waiting = result["most_waiting"]
    if waiting["n"]:
        print(f"  most requests waiting at one time, per node: median {waiting['median']}, "
              f"p99 {waiting['p99']}, max {waiting['max']} ({result['busiest_node']})")
    if result["dropped"]:
        print(f"  lookups not kept, a log being full: {result['dropped']}")
    if unread:
        print(f"  unread: {', '.join(unread)}")
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / f"lookups-{config['profile']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"config": config, "absent": absent, "summary": result, "logs": logs},
                              indent=2) + "\n")
    print(f"  details: {shown(out)}")


def node_id(node):
    """The id of a testbed node, as testbed/node.rs derives it from its name."""
    return hashlib.sha256(f"testbed:{node}".encode()).digest()


def dht_key(did):
    """The DHT key of a DID: the decoded suffix of a self-certifying DID
    (43 characters), or the SHA-256 of the UUID of an older image."""
    suffix = did.removeprefix("did:iiot:")
    if len(suffix) == 43:
        return base64.urlsafe_b64decode(suffix + "=")
    return hashlib.sha256(suffix.encode()).digest()


def closest(nodes, key, count):
    """The `count` nodes closest to `key` by XOR distance: the replicas."""
    target = int.from_bytes(key, "big")
    return sorted(nodes, key=lambda n: int.from_bytes(node_id(n), "big") ^ target)[:count]


def version_label(versions):
    """Name a signing key by the version of the round's DID it belongs to."""
    def label(key):
        if key is None:
            return "none"
        if key == versions[-1]:
            return "current"
        return "older" if key in versions else "other"
    return label


ACCEPTED = ("complete", "degraded")


def note_rotation(update, versions):
    """Add the key the owner signed in `update`, its reply to `ctl update`,
    to `versions`, whatever the outcome, and once: a rotation that no
    replica took stays pending, and the next is the same record again.
    Every scenario takes the newest key the owner signed as the current
    version; a node holding a rotation that was not taken holds the owner's
    record, not a forgery (counting only the rotations taken, `churn` called
    it `other`). Returns whether the rotation was taken."""
    key = update.get("to_key")
    if key and key != versions[-1]:
        versions.append(key)
    return update.get("outcome") in ACCEPTED


def print_not_taken(count):
    """The summary line of the rounds with a rotation that was not taken."""
    if count:
        print(f"  rounds with a rotation not taken: {count}: their current version is one the owner "
              f"signed but could not publish, so replicas holding the one before count as older")


def tally(labels):
    return {name: sum(1 for value in labels if value == name) for name in ("current", "older", "other", "none")}


def store_quorum(k):
    """The votes an empty replica needed under the earlier record format
    (ADR 0005) when it asked the other k - 1 replicas. Printed only to compare
    with the measurements of that format: no rule of the current one counts
    votes."""
    n = k - 1
    f = max(1, (n - 1) // 3)
    return max(2, min(n, math.ceil((n + f + 1) / 2)))


def set_liars(liars, lying, lie="on"):
    """Make `liars` lie, or stop: in FindHash, `lie` is `on` (a position far
    ahead) or `v0` (position 0 under a made-up hash), neither of which they
    can show; in ListKeys, `list` (the keys they hold far ahead, then made-up
    keys page after page)."""
    for liar in liars:
        ctl(liar, "lie", lie if lying else "off", check=lying)


def cmd_update(args):
    """Each round: the owner creates and publishes a new DID, then rotates its
    key `--rotations` times. With `--restart M`, M replicas holding the current
    version crash and come back empty just before the last rotation. Then:
    what each replica holds, what each restarted replica holds, and what every
    other node reads. Replicas are the k nodes closest to the key."""
    config = load_config()
    check_node(args.owner, config)
    nodes = [f"node-{i}" for i in range(1, config["nodes"] + 1)]
    others = [n for n in nodes if n != args.owner]
    rounds = []
    print(
        f"update: {args.rounds} rounds, {args.rotations} rotation(s) each, {args.restart} replica(s) "
        f"restarted before the last, owner {args.owner}, {config['nodes']} nodes, k={config['k']}, "
        f"profile {config['profile']}, image {config.get('image', IMAGE)}{node_setup(config)}"
    )
    print(f"{'round':>5}  {'outcome':<14} {'update':>9}  {'replicas cur/old/none':<22} "
          f"{'restarted cur/old/none':<23} {'reads cur/old/none'}")
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        for number in range(1, args.rounds + 1):
            did = ctl(args.owner, "new")["did"]
            replicas = [n for n in closest(nodes, dht_key(did), config["k"]) if n != args.owner]
            # The replicas closest to the key lie, the ones every check asks.
            liars = replicas[: args.liars]
            set_liars(liars, True, args.lie)
            published = ctl(args.owner, "publish")
            versions = [published["record"]["signing_key"]]
            time.sleep(args.settle)
            rotations = []
            victims = []
            counters = None
            for rotation in range(1, args.rotations + 1):
                last = rotation == args.rotations
                if last and args.restart:
                    held = keys_of(replicas, did)
                    holders = [n for n in replicas if held[n] == versions[-1] and n not in liars]
                    start = (number - 1) % max(1, len(holders))
                    victims = (holders[start:] + holders[:start])[: args.restart]
                    # A crash: no Leave, and the node comes back with its id and no records.
                    for victim in victims:
                        run(["docker", "kill", container(victim)], capture=True)
                        run(["docker", "start", container(victim)], capture=True)
                    for victim in victims:
                        if not wait_answering(victim):
                            fail(f"{victim} did not come back")
                before = all_counters(pool, nodes) if last and args.counters else None
                update = ctl(args.owner, "update")
                if before is not None:
                    time.sleep(args.settle)  # answers still on their way when the owner returns
                    counters = counters_delta(before, all_counters(pool, nodes))
                rotations.append({"outcome": update["outcome"], "ms": update["ms"], "after_restart": bool(last and victims)})
                note_rotation(update, versions)
                if not last:
                    time.sleep(args.settle)
            time.sleep(args.wait)
            set_liars(liars, False)

            label = version_label(versions)
            held = keys_of(replicas, did)
            reads = list(pool.map(lambda n: (ctl(n, "get", did, check=False) or {}).get("record"), others))
            entry = {
                "did": did,
                "liars": liars,
                "lie": args.lie,
                "publish": published["outcome"],
                "publish_report": {field: published.get(field) for field in
                                   ("stored", "already_present", "unavailable", "conflicts", "stale",
                                    "unproven_refusals", "invalid")},
                "versions": versions,
                "rotations": rotations,
                "victims_requested": args.restart,
                "victims": victims,
                "replicas": tally([label(held[n]) for n in replicas if n not in victims]),
                "restarted": tally([label(held[n]) for n in victims]),
                "reads": tally([label(r.get("signing_key") if r else None) for r in reads]),
            }
            if counters is not None:
                entry["counters"] = counters
            rounds.append(entry)
            fmt = lambda t: f"{t['current']}/{t['older']}/{t['none']}" + (f" +{t['other']} other" if t["other"] else "")
            print(
                f"{number:>5}  {rotations[-1]['outcome']:<14} {rotations[-1]['ms']:>6.1f} ms  "
                f"{fmt(entry['replicas']):<22} {fmt(entry['restarted']) if victims else '-':<23} {fmt(entry['reads'])}"
            )

    print("\nsummary")
    if args.liars:
        print(f"  liars: the {args.liars} replica(s) closest to the key, every round")
    publications = sorted({r["publish"] for r in rounds})
    print("  publication of position 0: " + ", ".join(
        f"{o} {sum(1 for r in rounds if r['publish'] == o)}" for o in publications))
    for field in ("stored", "unavailable", "conflicts", "stale", "unproven_refusals"):
        values = [r["publish_report"].get(field) or 0 for r in rounds]
        print(f"    {field} replicas per publication: {summary_counts(values)}")
    last = [r["rotations"][-1] for r in rounds]
    outcomes = sorted({r["outcome"] for r in last})
    print("  last rotation: " + ", ".join(f"{o} {sum(1 for r in last if r['outcome'] == o)}" for o in outcomes))
    print_not_taken(sum(1 for r in rounds if any(x["outcome"] not in ACCEPTED for x in r["rotations"])))
    plain = [r["ms"] for rnd in rounds for r in rnd["rotations"] if not r["after_restart"]]
    print(f"  rotation time, no replica restarted: {summary(plain)}")
    if args.restart:
        print(f"  rotation time, after the restart: {summary([r['ms'] for r in last if r['after_restart']])}")
        short = sum(1 for r in rounds if len(r["victims"]) < r["victims_requested"])
        if short:
            print(f"  rounds with fewer than {args.restart} replica(s) restarted: {short}, "
                  f"too few held the current version")
    for field, what in (("replicas", "replicas not restarted"), ("restarted", "restarted replicas"),
                        ("reads", "reads by every other node")):
        total = {name: sum(r[field][name] for r in rounds) for name in ("current", "older", "other", "none")}
        count = sum(total.values())
        if count:
            print(f"  {what}: current {total['current']}/{count}, older {total['older']}, "
                  f"other {total['other']}, none {total['none']}")
    print_counters(rounds, per="update")
    counted = [r["counters"]["sent"] for r in rounds if r.get("counters")]
    if counted:
        datagrams = sum(c.get("Update", {}).get("datagrams", 0) for c in counted)
        answers = sum(c.get("UpdateResult", {}).get("datagrams", 0) for c in counted)
        if answers:
            print(f"  Update datagrams per UpdateResult (fragments of an UPDATE, plus resends): "
                  f"{datagrams / answers:.2f}")
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / f"update-{config['profile']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"config": config, "args": vars(args) | {"func": None}, "rounds": rounds}, indent=2) + "\n")
    print(f"  details: {shown(out)}")


def summary_counts(values):
    """Median and range of a list of counts."""
    if not values:
        return "no samples"
    return f"median {statistics.median(values):g}, min {min(values)}, max {max(values)} (n={len(values)})"


def cmd_churn(args):
    """Copies of one record over time while nodes crash and come back with no
    records (churn), with `--liars` of the replicas closest to the key lying in
    FindHash. The owner publishes a new DID, rotates `--rotations` times, then
    sends its current version again every `--republish-every` seconds, as the
    application does at least once every 24 hours. Every
    `--churn-every` seconds a node other than the owner and the liars crashes
    and comes back empty. Every `--sample-every` seconds: what the k nodes
    closest to the key hold."""
    config = load_config()
    check_node(args.owner, config)
    nodes = [f"node-{i}" for i in range(1, config["nodes"] + 1)]
    k = config["k"]
    quorum = store_quorum(k)
    did = ctl(args.owner, "new")["did"]
    # The k nodes closest to the key, as in `update`: the owner, if one of
    # them, holds its own copy and is not counted.
    replicas = [n for n in closest(nodes, dht_key(did), k) if n != args.owner]
    liars = replicas[: args.liars]
    pool_of = replicas if args.churn_among == "replicas" else nodes
    candidates = [n for n in pool_of if n != args.owner and n not in liars]
    rng = random.Random(args.seed)
    samples, crashes, republications = [], [], []
    print(
        f"churn: {args.duration:g} s, a crash every {args.churn_every:g} s among the {args.churn_among}, "
        f"republication every {args.republish_every:g} s, {len(liars)} liar(s), {args.rotations} rotation(s), "
        f"owner {args.owner}, {config['nodes']} nodes, k={k}, profile {config['profile']}, "
        f"image {config.get('image', IMAGE)}{node_setup(config)}"
    )
    set_liars(liars, True, args.lie)
    try:
        published = ctl(args.owner, "publish")
        versions = [published["record"]["signing_key"]]
        print(f"  publication of position 0: {published['outcome']}, stored {published['stored']}, "
              f"stale {published['stale']}, unavailable {published['unavailable']}")
        rotations = []
        for _ in range(args.rotations):
            time.sleep(args.settle)
            update = ctl(args.owner, "update")
            print(f"  rotation to position {update.get('seq')}: {update.get('outcome')}")
            rotations.append(update.get("outcome"))
            note_rotation(update, versions)
        time.sleep(args.settle)
        label = version_label(versions)
        print(f"{'time':>7}  {'replicas cur/old/other/none':<28} event")
        start = time.monotonic()
        next_sample, next_crash, next_republish = start, start + args.churn_every, start + args.republish_every
        while (now := time.monotonic()) < start + args.duration:
            event = ""
            if now >= next_crash and candidates:
                victim = rng.choice(candidates)
                # A crash: no Leave, and the node comes back with its id and no records.
                run(["docker", "kill", container(victim)], capture=True)
                run(["docker", "start", container(victim)], capture=True)
                if not wait_answering(victim):
                    fail(f"{victim} did not come back")
                crashes.append({"t": round(now - start, 1), "node": victim, "replica": victim in replicas})
                event = f"crash {victim}"
                next_crash += args.churn_every
            if now >= next_republish:
                again = ctl(args.owner, "republish")
                republications.append({"t": round(now - start, 1), "outcome": again.get("outcome"),
                                       "ms": again.get("ms")})
                event = (event + ", " if event else "") + f"republish: {again.get('outcome')}"
                next_republish += args.republish_every
            if now >= next_sample or event:
                held = keys_of(replicas, did)
                counts = tally([label(held[n]) for n in replicas])
                samples.append({"t": round(now - start, 1), **counts, "event": event})
                print(f"{now - start:>6.1f}s  {counts['current']}/{counts['older']}/{counts['other']}/"
                      f"{counts['none']:<22} {event}")
                if now >= next_sample:
                    next_sample += args.sample_every
            time.sleep(0.05)
    finally:
        set_liars(liars, False)

    current = [s["current"] for s in samples]
    print("\nsummary")
    print(f"  copies of the current version on the {len(replicas)} replicas besides the owner: "
          f"{summary_counts(current)}, "
          f"last {current[-1] if current else '-'}")
    below = sum(1 for c in current if c < quorum)
    print(f"  samples below {quorum}, the store quorum of ADR 0005: {below}/{len(current)}")
    print(f"  crashes: {len(crashes)}, of a replica {sum(1 for c in crashes if c['replica'])}")
    print_not_taken(int(any(outcome not in ACCEPTED for outcome in rotations)))
    outcomes = sorted({r["outcome"] for r in republications if r["outcome"]})
    print("  republications: " + (", ".join(
        f"{o} {sum(1 for r in republications if r['outcome'] == o)}" for o in outcomes) or "none"))
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / f"churn-{config['profile']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"config": config, "args": vars(args) | {"func": None}, "did": did,
                               "replicas": replicas, "liars": liars, "lie": args.lie, "versions": versions,
                               "rotations": rotations,
                               "samples": samples, "crashes": crashes,
                               "republications": republications}, indent=2) + "\n")
    print(f"  details: {shown(out)}")


def read_everywhere(readers, did, label):
    """Every reader reads `did` once: what it got, by version, and the readers
    that did not reply to the command (`error`)."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        replies = list(pool.map(lambda n: ctl(n, "get", did, check=False), readers))
    keys = [(reply.get("record") or {}).get("signing_key") for reply in replies if reply is not None]
    counts = tally([label(key) for key in keys])
    counts["error"] = sum(1 for reply in replies if reply is None)
    # The signing keys themselves, so that a record counted as `other` can be
    # matched with the forged key the attacker logs for this DID.
    counts["keys"] = {str(key): keys.count(key) for key in sorted(set(keys), key=str)}
    return counts


def cmd_outage(args):
    """The owner goes offline, frozen so that it keeps its versions, and
    `--lost` replicas holding the record restart empty at once, as in a power
    cut at one site. Then every replica that still holds it sends it to the k
    nodes closest to the key (`ctl <node> push`), as the daily republication
    does, one after the other, and the script counts what the replicas hold.
    With `--owner-returns` the owner then comes back, sends its current version
    again (`ctl <node> republish`), and the
    replicas are counted once more. With `--reads` every node but the owner
    reads the DID once while the owner is offline, after the holders'
    republication, and again after the owner's return: what a reader gets, the
    current version, an older one, another record (forged) or nothing; the
    current version is the owner's newest signed one, also when its rotation
    did not reach a majority. With
    `--joiners N` the last N nodes of the network are kept out of it (stopped,
    so they send `Leave`) and join it at that moment, with an empty routing
    table: each reads the DID once its bootstrap is done, then leaves again.
    Run it with an attacker (`attack.py start --mode persist`) to see what a
    reader gets while forged versions are sent. Replicas are the k nodes
    closest to the key, the owner and the joiners left out."""
    config = load_config()
    check_node(args.owner, config)
    everyone = [f"node-{i}" for i in range(1, config["nodes"] + 1)]
    joiners = everyone[len(everyone) - args.joiners:] if args.joiners else []
    nodes = [n for n in everyone if n not in joiners]
    if args.owner in joiners:
        fail(f"{args.owner} is one of the joiners")
    if joiners:
        # They leave now, and join the network only at the worst moment of each round.
        run(["docker", "stop", *[container(n) for n in joiners]], capture=True)
    k = config["k"]
    rounds = []
    print(
        f"outage: replicas lost {args.lost}, {args.rounds} rounds each, owner {args.owner} offline"
        f"{', then back' if args.owner_returns else ''}, {config['nodes']} nodes, k={k}, "
        f"profile {config['profile']}, image {config.get('image', IMAGE)}{node_setup(config)}"
    )
    print(f"{'lost':>4} {'round':>5}  {'before':<9} {'after loss':<11} {'after push':<11} "
          f"{'owner back':<11} "
          + (f"{'reads, owner off':<17} {'reads, owner back':<17} " if args.reads else "")
          + (f"{'joiners read':<13} " if joiners else "")
          + "push answers")
    if args.reads or joiners:
        print("reads: current/older/other/none (other: a record signed by a key of no version of the DID)")
    if joiners:
        print(f"joiners: {', '.join(joiners)}, outside the network until the worst moment of each round")
    fmt = lambda t: f"{t['current']}/{t['older']}/{t['none']}" + (f"+{t['other']}" if t["other"] else "")
    fmt_reads = lambda t: f"{t['current']}/{t['older']}/{t['other']}/{t['none']}" if t else "-"
    readers = [n for n in nodes if n != args.owner]
    for lost in args.lost:
        for number in range(1, args.rounds + 1):
            did = ctl(args.owner, "new")["did"]
            replicas = [n for n in closest(nodes, dht_key(did), k) if n != args.owner]
            published = ctl(args.owner, "publish")
            versions = [published["record"]["signing_key"]]
            rotations = []
            for _ in range(args.rotations):
                time.sleep(args.settle)
                update = ctl(args.owner, "update")
                rotations.append(update.get("outcome"))
                note_rotation(update, versions)
            time.sleep(args.settle)
            label = version_label(versions)
            held = keys_of(replicas, did)
            before = tally([label(held[n]) for n in replicas])
            holders = [n for n in replicas if held[n] == versions[-1]]
            begin = ((number - 1) * lost) % max(1, len(holders))
            victims = (holders[begin:] + holders[:begin])[:lost]
            run(["docker", "pause", container(args.owner)], capture=True)
            try:
                # A crash: no Leave, and the node comes back with its id and no records.
                for victim in victims:
                    run(["docker", "kill", container(victim)], capture=True)
                for victim in victims:
                    run(["docker", "start", container(victim)], capture=True)
                for victim in victims:
                    if not wait_answering(victim):
                        fail(f"{victim} did not come back")
                held = keys_of(replicas, did)
                after_loss = tally([label(held[n]) for n in replicas])
                answers = {}
                for holder in [n for n in replicas if held[n] == versions[-1]]:
                    reply = ctl(holder, "push", did, check=False) or {}
                    for answer, count in reply.get("answers", {}).items():
                        answers[answer] = answers.get(answer, 0) + count
                time.sleep(args.wait)
                held = keys_of(replicas, did)
                after_push = tally([label(held[n]) for n in replicas])
                reads_offline = read_everywhere(readers, did, label) if args.reads else None
                joiner_reads = None
                if joiners:
                    # They join now: an empty routing table, a bootstrap from the
                    # seeds, then one read each, as an application does.
                    joined_at = time.monotonic()
                    run(["docker", "start", *[container(n) for n in joiners]], capture=True)
                    for joiner in joiners:
                        if not wait_answering(joiner):
                            fail(f"{joiner} did not come back")
                    joiner_reads = read_everywhere(joiners, did, label)
                    joiner_reads["seconds"] = round(time.monotonic() - joined_at, 1)
                    run(["docker", "stop", *[container(n) for n in joiners]], capture=True)
            finally:
                run(["docker", "unpause", container(args.owner)], capture=True)
            entry = {
                "did": did, "lost": lost, "replicas": len(replicas),
                "victims_requested": lost, "victims": victims,
                "publication": published.get("outcome"), "rotations": rotations,
                "versions": versions, "before": before, "after_loss": after_loss,
                "after_push": after_push, "push_answers": answers,
            }
            if args.reads:
                entry["reads_owner_offline"] = reads_offline
            if joiners:
                entry["joiner_reads"] = joiner_reads
            if args.owner_returns:
                again = ctl(args.owner, "republish", check=False) or {}
                entry["owner_republish"] = again.get("outcome", again.get("error"))
                time.sleep(args.wait)
                held = keys_of(replicas, did)
                entry["after_owner"] = tally([label(held[n]) for n in replicas])
                if args.reads:
                    entry["reads_owner_back"] = read_everywhere(readers, did, label)
            rounds.append(entry)
            print(f"{lost:>4} {number:>5}  {fmt(before):<9} {fmt(after_loss):<11} {fmt(after_push):<11} "
                  f"{fmt(entry['after_owner']) if 'after_owner' in entry else '-':<11} "
                  + (f"{fmt_reads(entry.get('reads_owner_offline')):<17} "
                     f"{fmt_reads(entry.get('reads_owner_back')):<17} " if args.reads else "")
                  + (f"{fmt_reads(entry.get('joiner_reads')):<13} " if joiners else "")
                  + ", ".join(f"{a} {n}" for a, n in sorted(answers.items())))

    print("\nsummary (copies of the current version on the replicas, owner left out)")
    print_not_taken(sum(1 for r in rounds if any(o not in ACCEPTED for o in r["rotations"])))
    for lost in args.lost:
        group = [r for r in rounds if r["lost"] == lost]
        line = (f"  {lost:>2} lost: after the loss {summary_counts([r['after_loss']['current'] for r in group])}; "
                f"after the holders' republication {summary_counts([r['after_push']['current'] for r in group])}; "
                f"fully restored {sum(1 for r in group if r['after_push']['current'] == r['replicas'])}/{len(group)}")
        if args.owner_returns:
            line += (f"; after the owner's return "
                     f"{summary_counts([r['after_owner']['current'] for r in group])}, fully restored "
                     f"{sum(1 for r in group if r['after_owner']['current'] == r['replicas'])}/{len(group)}")
        print(line)
        short = sum(1 for r in group if len(r["victims"]) < r["victims_requested"])
        if short:
            print(f"      rounds with fewer than {lost} replica(s) lost: {short}, "
                  f"too few held the current version")
        for when, field in (("owner offline", "reads_owner_offline"), ("owner back", "reads_owner_back"),
                            ("nodes joining with the owner offline", "joiner_reads")):
            totals = [r[field] for r in group if r.get(field)]
            if totals:
                total = {name: sum(t[name] for t in totals) for name in ("current", "older", "other", "none", "error")}
                print(f"      reads, {when}: current {total['current']}, older {total['older']}, "
                      f"other {total['other']}, none {total['none']}, no reply {total['error']} "
                      f"(of {sum(total.values())})")
    GENERATED.mkdir(exist_ok=True)
    out = GENERATED / f"outage-{config['profile']}-{time.strftime('%Y%m%d-%H%M%S')}.json"
    out.write_text(json.dumps({"config": config, "args": vars(args) | {"func": None}, "rounds": rounds},
                              indent=2) + "\n")
    print(f"  details: {shown(out)}")


# Two 30 s passes with up to 35 s between them, plus polling margin.
SYNC_WAIT = 100


def sync_instances(nodes, expected_image):
    """Container ids survive a restart and change on network recreation."""
    reply = run(["docker", "inspect", "--format", "{{.Id}} {{.Image}}",
                 *map(container, nodes)], capture=True, timeout=30)
    rows = [line.split() for line in reply.stdout.splitlines()]
    if len(rows) != len(nodes) or any(len(row) != 2 or row[1] != expected_image for row in rows):
        fail("S1 containers do not all use the configured image")
    return [row[0] for row in rows]


def check_sync_nodes(pool, nodes):
    """Check all control sockets before publishing or restarting anything.
    No earlier startup pull may still be active when the series begins."""
    deadline = time.monotonic() + SYNC_WAIT

    def ready(node):
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                fail(f"{node}: earlier synchronization is still running")
            sample = ctl(node, "sync", "did:iiot:" + "A" * 43, timeout=min(10, left))
            if sample.get("sync_schema") != s1.SCHEMA or not sample.get("sync"):
                fail(f"{node}: incompatible S1 control command, rebuild the testbed image")
            trace = sample["sync"]
            if trace["lying"]:
                fail(f"{node}: test switch still enabled before the series")
            if trace["finished"]:
                return
            time.sleep(min(0.5, left))

    list(pool.map(ready, nodes))


def restore_sync_nodes(nodes):
    """Attempt every reset even if a control socket stopped answering."""
    failed = []
    for node in nodes:
        reply = ctl(node, "lie", "off", check=False, timeout=10) or {}
        if not reply.get("listening") or reply.get("lying") is not False:
            failed.append(node)
    if failed:
        fail(f"cannot confirm return to normal operation on {failed}")


def ready_after_restart(node):
    deadline = time.monotonic() + 20
    while (left := deadline - time.monotonic()) > 0:
        if ctl(node, "stats", check=False, timeout=min(3, left)):
            return True
        time.sleep(0.1)
    return False


def local_signer(node, did):
    records = ctl(node, "storage", did)["records"]
    return records[0]["record"]["signing_key"] if records else None


def observe_sync(victim, did, versions, nodes, wait):
    """Keep the first refill time, even when a partial pass schedules a
    retry. A deadline without a terminal trace leaves the round unfinished."""
    started = time.monotonic()
    refilled_ms = None
    left = wait
    while True:
        sample = ctl(victim, "sync", did, timeout=min(10, left))
        trace = sample.get("sync")
        if not trace or sample.get("sync_schema") != s1.SCHEMA:
            fail(f"{victim} did not report synchronization passes: rebuild the testbed image")
        elapsed = time.monotonic() - started
        holds = version_label(versions)(sample["signing_key"])
        if holds == "current" and refilled_ms is None:
            refilled_ms = elapsed * 1000
        if elapsed > wait:
            trace["finished"] = False
        if trace["finished"] or elapsed >= wait:
            break
        time.sleep(min(0.1, wait - elapsed))
        left = wait - (time.monotonic() - started)
        if left <= 0:
            break

    names = {node_id(n).hex(): n for n in nodes}
    for step in trace["passes"]:
        step["neighbours"] = [names.get(peer, peer) for peer in step["neighbours"]]
    origin = sample.get("origin")
    source = "none" if holds == "none" else "unknown"
    if origin and holds != "none":
        origin["peer"] = names.get(origin["peer"], origin["peer"])
        source = "store" if origin["pass"] is None else "sync"
    return {"sync": trace, "holds": holds, "source": source, "origin": origin,
            "records_held": sample["records_held"],
            "refilled_ms": refilled_ms, "observed_ms": elapsed * 1000}


def sync_miss(round_data):
    """Which previously observed copies could have supplied the record?
    Selection alone says nothing about the answers or the version listed."""
    candidates = set(round_data["current_holders_before"]) - set(round_data["liars"]) - {round_data["victim"]}
    if not candidates:
        return "no_observed_holder"
    if any(candidates.intersection(step["neighbours"]) for step in round_data["sync"]["passes"]):
        return "holder_selected"
    return "holder_not_selected"


def cmd_sync(args):
    """Each round: the owner creates and publishes a new DID and rotates its
    key `--rotations` times; then a replica holding the current version
    crashes and comes back empty, with no rotation after it, while the
    `--liars` nodes closest to it (never the owner) lie in ListKeys: they list
    the keys they hold far ahead under made-up hashes, then made-up keys page
    after page. The restarted replica asks its neighbours for the records
    once it has looked itself up. How long until it
    holds the current version again, and what it holds at the end of the pull."""
    config = load_config()
    if not math.isfinite(args.wait) or args.wait <= 0:
        fail("sync --wait must be a positive finite number of seconds")
    if args.rounds < 1 or not 0 <= args.liars <= config["nodes"] - 2:
        fail("sync needs positive rounds and enough nodes for the owner and the restarted replica")
    if not math.isfinite(args.settle) or args.settle < 0 or not 0 <= args.rotations <= 62:
        fail("sync needs a finite nonnegative settle time and 0 to 62 rotations")
    # A replica that keeps its records on disk holds them again as soon as
    # it starts, and one that does not synchronize stays empty: neither
    # shows the synchronization, and a record read back from disk was
    # counted as refilled in about a millisecond.
    if config.get("data_dir") or config.get("no_sync"):
        fail("sync measures a replica restarted empty that asks its neighbours for its records: "
             "start the testbed without --data-dir and --no-sync")
    check_node(args.owner, config)
    nodes = [f"node-{i}" for i in range(1, config["nodes"] + 1)]
    config = config | {"containers": sync_instances(nodes, config.get("image_id"))}
    print(
        f"sync: {args.rounds} rounds, {args.rotations} rotation(s) each, {args.liars} liar(s) in ListKeys "
        f"around the restarted replica, owner {args.owner}, {config['nodes']} nodes, k={config['k']}, "
        f"profile {config['profile']}, image {config.get('image', IMAGE)}{node_setup(config)}"
    )
    print(f"{'round':>5}  {'victim':<9} {'holds':<8} {'refilled':>10}  {'ListKeys':>8}  records held")
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        check_sync_nodes(pool, nodes)
        checkpoint = s1.Checkpoint(GENERATED, config, args)
        rounds = checkpoint.rounds
        for number in range(len(rounds) + 1, args.rounds + 1):
            did = ctl(args.owner, "new")["did"]
            published = ctl(args.owner, "publish")
            versions = [published["record"]["signing_key"]]
            rotations = []
            for _ in range(args.rotations):
                time.sleep(args.settle)
                update = ctl(args.owner, "update")
                rotations.append(update.get("outcome"))
                note_rotation(update, versions)
            time.sleep(args.settle)
            replicas = closest(nodes, dht_key(did), config["k"])
            # A failed control call is not an empty holder.
            held = dict(zip(replicas, pool.map(lambda n: local_signer(n, did), replicas)))
            holders = [n for n in replicas if n != args.owner and held[n] == versions[-1]]
            if not holders:
                # Recorded, out of every measure but counted: a round left
                # out of the file hid it from the denominators.
                print(f"{number:>5}  no replica holds the current version: skipped")
                checkpoint.append({"did": did, "versions": versions, "rotations": rotations,
                                   "skipped": "no eligible replica holds the current version"})
                continue
            victim = holders[(number - 1) % len(holders)]
            # The nodes closest to the victim: those it asks first.
            others = [n for n in nodes if n not in (args.owner, victim)]
            liars = closest(others, node_id(victim), args.liars)
            counters = None
            try:
                set_liars(liars, True, "list")
                before = all_counters(pool, nodes) if args.counters else None
                # A crash: no Leave, and the node comes back with its id and no records.
                run(["docker", "kill", container(victim)], capture=True)
                run(["docker", "start", container(victim)], capture=True)
                if not ready_after_restart(victim):
                    fail(f"{victim} did not come back")
                observation = observe_sync(victim, did, versions, nodes, args.wait)
                if before is not None:
                    time.sleep(args.settle)
                    after = all_counters(pool, nodes)
                    # The restarted replica counts again from zero. Use the same
                    # snapshot for its ListKeys count and the network totals.
                    snapshot = after.get(victim)
                    if snapshot:
                        before[victim] = zeroed(snapshot)
                    counters = counters_delta(before, after)
                else:
                    snapshot = (ctl(victim, "counters", check=False) or {}).get("counters")
                sent = (snapshot or {}).get("sent")
                list_keys = None if sent is None else sent.get("ListKeys", {}).get("datagrams", 0)
                entry = {
                    "did": did,
                    "victim": victim,
                    "liars": liars,
                    "versions": versions,
                    "rotations": rotations,
                    "current_holders_before": [n for n in replicas if held[n] == versions[-1]],
                    **observation,
                    "list_keys_sent": list_keys,
                }
                if counters is not None:
                    entry["counters"] = counters
                checkpoint.append(entry)
            finally:
                restore_sync_nodes(liars)
            refilled_ms = entry["refilled_ms"]
            refilled = f"{refilled_ms:.0f} ms" if refilled_ms is not None else "-"
            asked = "-" if list_keys is None else list_keys
            print(f"{number:>5}  {victim:<9} {entry['holds']:<8} {refilled:>10}  {asked:>8}  {entry['records_held']}")

    out = checkpoint.path
    measured = [r for r in rounds if "skipped" not in r]
    if not measured:
        fail(f"no round could be measured: no replica held the current version (details: {shown(out)})")
    print("\nsummary")
    skipped = len(rounds) - len(measured)
    print(f"  rounds measured: {len(measured)} of {len(rounds)}"
          + (f", {skipped} skipped: no replica held the current version" if skipped else ""))
    print_not_taken(sum(1 for r in measured if any(o not in ACCEPTED for o in r["rotations"])))
    if args.liars:
        print(f"  liars in ListKeys: the {args.liars} node(s) closest to the restarted replica, every round")
    print(f"  two passes observed: {sum(len(r['sync']['passes']) == 2 for r in measured)}")
    held = Counter(r["holds"] for r in measured)
    print(f"  restarted replica at the end of synchronization: current {held['current']}/{len(measured)}, "
          f"older {held['older']}, other {held['other']}, none {held['none']}")
    installed = Counter(r["origin"]["pass"] for r in measured if r["holds"] == "current")
    print(f"  current version installed on first pass: {installed[1]}, on retry: {installed[2]}")
    late = sum(r["refilled_ms"] is not None and r["refilled_ms"] > 35_000 for r in measured)
    print(f"  first seen current after the old 35 s window: {late}")
    misses = Counter(sync_miss(r) for r in measured if r["holds"] != "current")
    if misses:
        print(f"  missing current version at end, considering other observed holders outside the liars: "
              f"none observed {misses['no_observed_holder']}, "
              f"none selected {misses['holder_not_selected']}, selected {misses['holder_selected']}")
    print(f"  time to hold the current version, from when it answers again: "
          f"{summary([r['refilled_ms'] for r in measured if r['refilled_ms'] is not None])}")
    print(f"  records held by the restarted replica: {summary_counts([r['records_held'] for r in measured])}")
    print_counters(measured, per="restart")
    if len(measured) != args.rounds:
        fail(f"only {len(measured)} of {args.rounds} S1 rounds are valid (details: {shown(out)})")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    pb = sub.add_parser("publish", help="publication time and when the record becomes readable")
    pb.add_argument("--owner", default="node-1")
    pb.add_argument("--rounds", type=int, default=20)
    pb.add_argument("--watchers", type=int, default=3, help="nodes reading the DID in a loop during the publication")
    pb.add_argument("--watch-ms", type=int, default=10000, help="how long a watcher keeps reading")
    pb.add_argument("--lead", type=float, default=0.5, help="seconds between starting the watchers and publishing")
    pb.add_argument("--counters", action="store_true",
                    help="read every node's counters before and after each publication (image with counters)")
    pb.add_argument("--settle", type=float, default=0.3,
                    help="seconds to wait after the publication before reading the counters")
    pb.add_argument("--verify-copies", action="store_true",
                    help="sample every running node's local storage after the publish reply")
    pb.add_argument("--look-again-after", type=float, default=5.0,
                    help="seconds after the publish reply to look again at the replicas due that had no copy")
    pb.add_argument("--persistent-control", action="store_true",
                    help="reuse one control stream per node for all rounds (image with ctl --stream)")
    pb.set_defaults(func=cmd_publish)
    gw = sub.add_parser("gateway", help="read distinct published DIDs concurrently from one node")
    gw.add_argument("publications", type=Path, help="JSON report written by measure.py publish on this network")
    gw.add_argument("--node", required=True, help="testbed node serving as the gateway")
    gw.add_argument("--parallel", type=int, default=16, help="maximum number of simultaneous GET commands")
    gw.add_argument("--counters", action="store_true", help="sample the gateway's traffic counters before and after the reads")
    gw.set_defaults(func=cmd_gateway)
    lk = sub.add_parser("lookups", help="every node's lookups and most requests waiting, since the last take")
    lk.add_argument("--discard", action="store_true", help="only start every node's log again")
    lk.set_defaults(func=cmd_lookups)
    up = sub.add_parser("update", help="rotation time, and which replicas hold the new version")
    up.add_argument("--owner", default="node-1")
    up.add_argument("--rounds", type=int, default=20)
    up.add_argument("--rotations", type=int, default=1, help="rotations per round, after the publication")
    up.add_argument("--restart", type=int, default=0,
                    help="replicas holding the current version that crash and restart just before the last rotation")
    up.add_argument("--counters", action="store_true",
                    help="read every node's counters before and after the last rotation (image with counters)")
    up.add_argument("--settle", type=float, default=0.3,
                    help="seconds after the publication, between rotations, and before reading the counters")
    up.add_argument("--wait", type=float, default=0.5,
                    help="seconds after the last rotation before reading what the replicas hold")
    up.add_argument("--liars", type=int, default=0,
                    help="replicas closest to the key that lie in FindHash during the round")
    up.add_argument("--lie", choices=["on", "v0"], default="on",
                    help="what the liars claim: a position far ahead (on) or position 0 (v0)")
    up.set_defaults(func=cmd_update)
    ch = sub.add_parser("churn", help="copies of a record over time while nodes crash, with liars")
    ch.add_argument("--owner", default="node-1")
    ch.add_argument("--duration", type=float, default=600, help="seconds of churn")
    ch.add_argument("--rotations", type=int, default=1, help="rotations after the publication, before the churn")
    ch.add_argument("--liars", type=int, default=0, help="replicas closest to the key that lie in FindHash")
    ch.add_argument("--lie", choices=["on", "v0"], default="on",
                    help="what the liars claim: a position far ahead (on) or position 0 (v0)")
    ch.add_argument("--churn-every", type=float, default=10, help="seconds between two crashes")
    ch.add_argument("--churn-among", choices=["replicas", "all"], default="replicas",
                    help="nodes that may crash: the k closest to the key, or every node (never the owner or a liar)")
    ch.add_argument("--republish-every", type=float, default=60,
                    help="seconds between two republications of the current version by the owner")
    ch.add_argument("--sample-every", type=float, default=5, help="seconds between two counts of the copies")
    ch.add_argument("--settle", type=float, default=0.3, help="seconds after the publication and each rotation")
    ch.add_argument("--seed", type=int, default=1, help="seed of the choice of the nodes that crash")
    ch.set_defaults(func=cmd_churn)
    ou = sub.add_parser("outage", help="owner offline, replicas lost at once, then the holders' republication")
    ou.add_argument("--owner", default="node-1")
    ou.add_argument("--lost", type=int, nargs="+", default=[4, 7, 8, 12, 16],
                    help="replicas holding the record that restart empty at once")
    ou.add_argument("--rounds", type=int, default=5, help="rounds per value of --lost")
    ou.add_argument("--rotations", type=int, default=1, help="rotations after the publication")
    ou.add_argument("--owner-returns", action="store_true",
                    help="the owner then comes back and republishes")
    ou.add_argument("--reads", action="store_true",
                    help="every node but the owner reads the DID with the owner offline, and after its return")
    ou.add_argument("--joiners", type=int, default=0,
                    help="the last N nodes stay out of the network and join it with the owner offline, then read")
    ou.add_argument("--settle", type=float, default=0.3, help="seconds after the publication and each rotation")
    ou.add_argument("--wait", type=float, default=1.0, help="seconds after the republications before counting")
    ou.set_defaults(func=cmd_outage)
    sy = sub.add_parser("sync", help="a replica restarted empty, with liars in ListKeys around it")
    sy.add_argument("--owner", default="node-1")
    sy.add_argument("--rounds", type=int, default=20)
    sy.add_argument("--rotations", type=int, default=1, help="rotations after the publication, before the restart")
    sy.add_argument("--liars", type=int, default=0,
                    help="nodes closest to the restarted replica that lie in ListKeys during the round")
    sy.add_argument("--counters", action="store_true",
                    help="read every node's counters before the restart and after the wait (image with counters)")
    sy.add_argument("--settle", type=float, default=0.3,
                    help="seconds after the publication and each rotation, and before reading the counters")
    sy.add_argument("--wait", type=float, default=SYNC_WAIT,
                    help="seconds to observe both synchronization passes after readiness "
                         "(default %(default)s, including the retry delay)")
    sy.add_argument("--resume", help="continue an interrupted series from its matching S1 JSON")
    sy.set_defaults(func=cmd_sync)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
