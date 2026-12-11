#!/usr/bin/env python3
"""Tables of the testbed campaign (run_experiments.sh), in Markdown.

  summarize_testbed.py [DIR]

DIR is the campaign's output, testbed/ next to this script by default; each
data file may be gzipped (<name>.json.gz, <name>.txt.gz). One row per
network: condition, configuration, version. A run of some networks only
(run_experiments.sh given some conditions, or CONFIGS) is summarized for
the networks whose publications it holds, and the others are named first.
A node whose data could not be read (its log of lookups, node-10's
counters, its container's cpu.stat, its log) is left out of the counts and
named after the table, or "unread" stands in its cell.

1. Lookups, by kind, the three parts of a network together (the
   publications with the reads after each, then the gateway's 16 and 64
   reads at once): how many, how many were cut short, requests sent
   (median, p99, maximum), duration (median, p99, maximum), and how they
   ended. Kinds: a lookup of nodes (publications, refreshes, joins), of a
   value (reads), and of a value with a deadline (the network check of an
   empty replica before a STORE).
2. Publications: complete and degraded, the replicas of each degraded one
   (stored/expected), and the duration.
3. The reads after each publication by every other live node: found, from
   a local copy, and the duration of those that asked the network.
4. Copies, once each publication had returned, as the nodes found them
   in their own storage. First against the publication's count: the
   replicas that stored the record, and those that already held it when
   the data keeps them. Then against the replicas due, the `k` running
   nodes closest to the DID, each id derived from the node's name as
   testbed/node.rs does: the rounds where one had no copy, and each
   degraded publication. A look that failed is counted apart: what that
   replica held then is unknown.
5. The gateway (node-10) reading the DIDs published, 16 then 64 at once:
   found, from a local copy, total time, the reads that asked the network,
   its FindValue datagrams, the most requests it kept waiting at one time,
   and its UDP receive-buffer drops (runner.log).
6. The most requests a node kept waiting at one time during the
   publications, and where.
7. The run: duration of the publications, the host's CPU use then, the
   share of CPU periods in which the containers were throttled, and the
   nodes' logs (errors, panics, lookups cut short).
"""
import base64
import gzip
import hashlib
import json
import math
import re
import statistics
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

CONDITIONS = ["lan", "wan", "loss", "crash", "cpu"]
CONFIGS = ["k20a3", "k25a5"]
VERSIONS = ["before", "now"]
PARTS = ["publish", "gateway16", "gateway64"]
KINDS = ["nodes", "value", "value_with_deadline"]


def load(directory, name):
    """The JSON of <name>, gzipped or not."""
    for path, opener in ((directory / name, open), (directory / f"{name}.gz", gzip.open)):
        if path.exists():
            with opener(path, "rt") as f:
                return json.load(f)
    sys.exit(f"no {name} in {directory}")


def ranked(values):
    """Median, p95, p99 and maximum, the percentiles by the nearest rank as
    in testbed/measure.py."""
    ordered = sorted(values)
    if not ordered:
        return None
    rank = lambda q: ordered[math.ceil(q * len(ordered)) - 1]
    return {"n": len(ordered), "median": statistics.median(ordered), "p95": rank(0.95),
            "p99": rank(0.99), "max": ordered[-1]}


def num(x):
    return f"{x:.0f}" if float(x).is_integer() else f"{x:.1f}"


def ms(x):
    """Milliseconds, in seconds from 1000 ms."""
    return f"{x / 1000:.2f} s" if x >= 1000 else f"{x:.1f} ms"


def triple(r, fmt):
    return "–" if r is None else f'{fmt(r["median"])} / {fmt(r["p99"])} / {fmt(r["max"])}'


def every_network():
    for condition in CONDITIONS:
        for config in CONFIGS:
            for version in VERSIONS:
                yield condition, config, version


def networks(directory):
    """The networks of the run in `directory`: those whose publications it
    holds, in the campaign's order."""
    for condition, config, version in every_network():
        name = f"{condition}-{config}-{version}-publish.json"
        if (directory / name).exists() or (directory / f"{name}.gz").exists():
            yield condition, config, version


def row_head(condition, config, version):
    return f"| {condition} | {config} | {version} |"


def left_out(what, nodes):
    """A line naming, by step, the nodes whose data could not be read."""
    if nodes:
        print(f"\n{what}: " + "; ".join(f"{step}: {', '.join(names)}" for step, names in nodes.items()) + ".")


def node_id(node):
    """The id of a testbed node, derived from its name as in testbed/node.rs."""
    return int.from_bytes(hashlib.sha256(f"testbed:{node}".encode()).digest(), "big")


def dht_key(did):
    """The DHT key of a DID: its suffix, decoded."""
    return int.from_bytes(base64.urlsafe_b64decode(did.removeprefix("did:iiot:") + "="), "big")


def replicas_due(publications, entry):
    """The replicas due for a publication: the k running nodes closest to its
    DID, as measure.py saves them, or computed for data that lacks them."""
    if entry.get("replicas_due") is not None:
        return entry["replicas_due"]
    config = publications["config"]
    running = [f"node-{i}" for i in range(1, config["nodes"] + 1)
               if f"node-{i}" not in publications["absent"]]
    key = dht_key(entry["did"])
    return sorted(running, key=lambda n: node_id(n) ^ key)[:config["k"]]


def runner_steps(directory):
    """Each step of runner.log: start and end time, and the end line."""
    log = (directory / "runner.log").read_text().splitlines()
    starts, ends = {}, {}
    line_re = re.compile(r"^=== (\S+ \S+) (\S+): (.*)$")
    for line in log:
        m = line_re.match(line)
        if not m:
            continue
        when, step, rest = datetime.strptime(m[1], "%Y-%m-%d %H:%M:%S"), m[2], m[3]
        if rest.startswith("exit "):
            ends[step] = (when, rest)
        else:
            starts[step] = when
    return starts, ends


def lookups_section(directory):
    print("## 1. Lookups, by kind\n")
    print("The three parts of each network together. Requests and durations: median / p99 / maximum.\n")
    dropped = 0
    unread = {}
    for kind in KINDS:
        print(f"\n### {kind}\n")
        print("| condition | config | version | lookups | cut short | requests | duration | ends |")
        print("|---|---|---|---|---|---|---|---|")
        for condition, config, version in networks(directory):
            entries = []
            for part in PARTS:
                name = f"{condition}-{config}-{version}-{part}"
                logs = load(directory, f"{name}-lookups.json")["logs"]
                for node, log in logs.items():
                    if not log:
                        if kind == KINDS[0]:
                            unread.setdefault(name, []).append(node)
                        continue
                    if kind == KINDS[0]:
                        dropped += log["dropped"]
                    entries += [e for e in log["lookups"] if e["kind"] == kind]
            ends = Counter(e["end"] for e in entries)
            print(f'{row_head(condition, config, version)} {len(entries)} '
                  f'| {sum(e["cut_short"] for e in entries)} '
                  f'| {triple(ranked([e["asked"] for e in entries]), num)} '
                  f'| {triple(ranked([e["us"] / 1000 for e in entries]), ms)} '
                  f'| {", ".join(f"{end} {n}" for end, n in sorted(ends.items()))} |')
    print(f"\nLog entries the nodes dropped before they were taken: {dropped}.")
    left_out("Logs of lookups not read, left out of these counts", unread)


def publications_section(directory):
    print("\n## 2. Publications\n")
    print("Duration: median / p99 / maximum. Degraded: stored/expected, times.\n")
    print("| condition | config | version | complete | degraded | replicas of the degraded | duration |")
    print("|---|---|---|---|---|---|---|")
    for condition, config, version in networks(directory):
        rounds = load(directory, f"{condition}-{config}-{version}-publish.json")["rounds"]
        outcomes = Counter(r["outcome"] for r in rounds)
        others = set(outcomes) - {"complete", "degraded"}
        if others:
            sys.exit(f"unexpected outcomes {others} in {condition}-{config}-{version}")
        short = Counter(f'{r["stored"]}/{r["expected"]}' for r in rounds if r["outcome"] == "degraded")
        print(f'{row_head(condition, config, version)} {outcomes["complete"]} | {outcomes["degraded"]} '
              f'| {", ".join(f"{s} ×{n}" for s, n in sorted(short.items(), reverse=True)) or "–"} '
              f'| {triple(ranked([r["publish_ms"] for r in rounds]), ms)} |')


def reads_section(directory):
    print("\n## 3. Reads after each publication\n")
    print("Every other live node reads the new DID once the publication has returned. "
          "Duration of the reads that asked the network: median / p95 / p99 / maximum.\n")
    print("| condition | config | version | found | from a local copy | from the network | duration |")
    print("|---|---|---|---|---|---|---|")
    for condition, config, version in networks(directory):
        rounds = load(directory, f"{condition}-{config}-{version}-publish.json")["rounds"]
        samples = [s for r in rounds for s in r["read_samples"]]
        found = sum(s["outcome"] == "found" for s in samples)
        local = sum(s["local_copy"] is True for s in samples)
        remote = ranked([x for r in rounds for x in r["remote_read_ms"]])
        duration = "–" if remote is None else " / ".join(ms(remote[q]) for q in ("median", "p95", "p99", "max"))
        print(f'{row_head(condition, config, version)} {found}/{len(samples)} | {local} '
              f'| {remote["n"] if remote else 0} | {duration} |')


def copies_section(directory):
    runs = {network: load(directory, f"{'-'.join(network)}-publish.json") for network in networks(directory)}
    every_round = [r for publications in runs.values() for r in publications["rounds"]]
    # measure.py keeps `acknowledged`, and asks node-1, in runs after this campaign's.
    kept = sum(r.get("acknowledged") is not None for r in every_round)
    asked = sum(any(s["node"] == "node-1" for s in r["copy_samples"]) for r in every_round)
    if kept == asked == 0:
        note = "; in this campaign's data only the first, and node-1 was not asked"
    elif kept == asked == len(every_round):
        note = ""
    else:
        note = (f"; in this campaign's data {kept} of {len(every_round)} rounds keep them, and "
                f"node-1 was asked in {asked}")
    print("\n## 4. Copies in storage once the publication has returned\n")
    print("Copies: the nodes that found the record in their own storage, node-1 only where it was "
          "asked. Counted: the replicas the publication reported as having stored the record, and "
          f"those that already held it where the data keeps them (`acknowledged`){note}.\n")
    print("| condition | config | version | rounds | copies per round, median (min–max) "
          "| rounds with fewer than counted − 1 | counted − 1 | as many as counted | more "
          "| other outcomes |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for (condition, config, version), publications in runs.items():
        rounds = publications["rounds"]
        per_round, against, other = [], Counter(), Counter()
        for r in rounds:
            outcomes = Counter(s["outcome"] for s in r["copy_samples"])
            other.update({o: n for o, n in outcomes.items() if o not in ("match", "empty")})
            per_round.append(outcomes["match"])
            counted = r["acknowledged"] if r.get("acknowledged") is not None else r["stored"]
            gap = outcomes["match"] - counted
            against["fewer" if gap < -1 else "one fewer" if gap == -1 else "as many" if gap == 0 else "more"] += 1
        print(f'{row_head(condition, config, version)} {len(rounds)} '
              f'| {num(statistics.median(per_round))} ({min(per_round)}–{max(per_round)}) '
              f'| {against["fewer"]} | {against["one fewer"]} | {against["as many"]} | {against["more"]} '
              f'| {", ".join(f"{o} {n}" for o, n in sorted(other.items())) or "–"} |')

    print("\n### The replicas due\n")
    print("The replicas due: the `k` running nodes closest to the DID, each id derived from the node's "
          "name as testbed/node.rs does. node-1 is left out where it was not asked. Without copy: "
          "the replicas due that held no record of the DID, or another one, right after the "
          "publication returned; later: those that held none then and held it when looked at "
          "again, where the data has that look. Look failed: the replicas due whose look right "
          "after the publication failed, what they held then unknown. Beyond: rounds where a node "
          "outside the replicas due held a copy.\n")
    print("| condition | config | version | rounds | node-1 due | each held a copy "
          "| rounds with one without, complete / degraded | replicas due without copy | later "
          "| look failed | beyond |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    degraded = []
    for (condition, config, version), publications in runs.items():
        counts = Counter()
        for number, r in enumerate(publications["rounds"], 1):
            due = replicas_due(publications, r)
            first = {s["node"]: s["outcome"] for s in r["copy_samples"]}
            held = {n for n, outcome in first.items() if outcome == "match"}
            missing = [n for n in due if first.get(n) in ("empty", "different")]
            failed = [n for n in due if first.get(n) == "error"]
            late = r.get("late_copy_samples")
            counts["owner due"] += "node-1" in due
            counts["each held"] += all(first[n] == "match" for n in due if n in first)
            counts[f"one without, {r['outcome']}"] += bool(missing)
            counts["without"] += len(missing)
            counts["later"] += sum(first.get(s["node"]) == "empty" and s["outcome"] == "match"
                                   for s in late or [])
            counts["late looked"] += late is not None
            counts["failed"] += len(failed)
            counts["beyond"] += bool(held - set(due))
            if r["outcome"] == "degraded":
                degraded.append((condition, config, version, number, r, "node-1" in due,
                                 "node-1" in first, missing, failed, late))
        later = counts["later"] if counts["late looked"] else "–"
        print(f'{row_head(condition, config, version)} {len(publications["rounds"])} | {counts["owner due"]} '
              f'| {counts["each held"]} '
              f'| {counts["one without, complete"]} / {counts["one without, degraded"]} '
              f'| {counts["without"]} | {later} | {counts["failed"]} | {counts["beyond"]} |')

    print("\n### Each degraded publication\n")
    print("Replicas due without copy, right after the publication returned, and on the later look "
          "where the data has it; those whose look failed then are marked.\n")
    print("| condition | config | version | round | duration | stored / expected | node-1 due "
          "| replicas due without copy |")
    print("|---|---|---|---|---|---|---|---|")
    for condition, config, version, number, r, owner_due, owner_asked, missing, failed, late in degraded:
        owner = ("yes" if owner_due else "no") + ("" if owner_asked else ", not asked")
        later = {s["node"]: s["outcome"] for s in late or []}
        shown = ", ".join(
            [f'{n} ({later[n]} later)' if n in later else n for n in missing]
            + [f'{n} (look failed' + (f', {later[n]} later)' if n in later else ")") for n in failed]
        ) or "none"
        print(f'{row_head(condition, config, version)} {number} | {ms(r["publish_ms"])} '
              f'| {r["stored"]} / {r["expected"]} | {owner} | {shown} |')


def gateway_section(directory, ends):
    parts = {(network, parallel): load(directory, f"{'-'.join(network)}-gateway{parallel}.json")
             for network in networks(directory) for parallel in (16, 64)}
    dids = {len(data["reads"]) for data in parts.values()}
    print(f"\n## 5. The gateway, node-10, reading "
          f"{f'the {dids.pop()} DIDs' if len(dids) == 1 else 'the DIDs of each network'}\n")
    print("Reads that asked the network: median / maximum. Waiting: the most requests node-10 kept "
          "waiting at one time. Drops: UDP receive-buffer drops at node-10 (runner.log).\n")
    print("| condition | config | version | at once | found | from a local copy | total | from the network "
          "| FindValue datagrams | waiting | drops |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    drop_re = re.compile(r"UDP RcvbufErrors \+(\d+) \(max (\S+) \+(\d+)\)")
    notes = set()
    for ((condition, config, version), parallel), data in parts.items():
        name = f"{condition}-{config}-{version}-gateway{parallel}"
        reads = data["reads"]
        found = sum(r["outcome"] == "found" for r in reads)
        local = sum(r["local_copy"] is True for r in reads)
        remote = ranked([r["ms"] for r in reads if r["outcome"] == "found" and r["local_copy"] is False])
        from_network = "–" if remote is None else f'{ms(remote["median"])} / {ms(remote["max"])}'
        counters = data["counters"]
        if "node-10" in counters.get("unread", []):
            sent = "unread"
            notes.add("unread")
        else:
            sent = counters["sent"].get("FindValue", {}).get("datagrams", 0)
            if "node-10" in counters.get("restarted", []):
                sent = f"≥ {sent}"
                notes.add("restarted")
        log = load(directory, f"{name}-lookups.json")["logs"].get("node-10")
        waiting = log["most_waiting"] if log else "unread"
        if not log:
            notes.add("unread")
        m = drop_re.search(ends[name][1])
        if m and int(m[1]) != (int(m[3]) if m[2] == "tb-node-10" else 0):
            sys.exit(f"{name}: drops at nodes other than node-10: {m[0]}")
        drops = int(m[3]) if m and m[2] == "tb-node-10" else 0
        print(f'{row_head(condition, config, version)} {parallel} | {found}/{len(reads)} | {local} '
              f'| {ms(data["elapsed_ms"])} | {from_network} '
              f'| {sent} | {waiting} | {drops} |')
    if "unread" in notes:
        print("\nunread: node-10's counters (FindValue datagrams) or its log of lookups (waiting) "
              "could not be read.")
    if "restarted" in notes:
        print("\n≥: node-10 restarted during the reads; its datagrams are counted from the restart.")


def waiting_section(directory):
    print("\n## 6. The most requests waiting at one node during the publications\n")
    print("| condition | config | version | median over nodes | maximum | node |")
    print("|---|---|---|---|---|---|")
    unread = {}
    for condition, config, version in networks(directory):
        summary = load(directory, f"{condition}-{config}-{version}-publish-lookups.json")["summary"]
        if summary.get("unread"):
            unread[f"{condition}-{config}-{version}-publish"] = summary["unread"]
        w = summary["most_waiting"]
        if not w["n"]:
            print(f"{row_head(condition, config, version)} – | – | – |")
            continue
        print(f'{row_head(condition, config, version)} {num(w["median"])} | {w["max"]} | {summary["busiest_node"]} |')
    left_out("Logs of lookups not read, left out of these numbers", unread)


def run_section(directory, starts, ends):
    print("\n## 7. The run\n")
    print("Publications: the step's duration and the host's CPU use during it. Throttled: the share of "
          "the containers' CPU periods in which their limit stopped them, from the start of the "
          "publications to the end of the gateway's reads. Logs: errors, panics, and the warnings of "
          "lookups cut short.\n")
    print("| condition | config | version | publications | host CPU | throttled | errors | panics | cut short |")
    print("|---|---|---|---|---|---|---|---|---|")
    cpu_re = re.compile(r"host CPU (\d+)%")
    no_cpu_stat, no_log = {}, {}
    for condition, config, version in networks(directory):
        p = f"{condition}-{config}-{version}"
        took = (ends[f"{p}-publish"][0] - starts[f"{p}-publish"]).total_seconds()
        cpu = cpu_re.search(ends[f"{p}-publish"][1])[1]
        first = load(directory, f"{p}-cgroups-start.txt")["nodes"]
        last = load(directory, f"{p}-cgroups-end.txt")["nodes"]
        # A cpu.stat that could not be read holds the error instead.
        unreadable = sorted(n for n in first.keys() | last.keys()
                            if "error" in first.get(n, {}) or "error" in last.get(n, {}))
        if unreadable:
            no_cpu_stat[p] = unreadable
        both = (first.keys() & last.keys()) - set(unreadable)
        periods = sum(last[n]["nr_periods"] - first[n]["nr_periods"] for n in both)
        throttled = sum(last[n]["nr_throttled"] - first[n]["nr_throttled"] for n in both)
        share = f"{100 * throttled / periods:.1f}%" if periods else "unread" if not both else "no limit"
        logs = load(directory, f"{p}-logs.txt")
        if logs.get("unread"):
            no_log[p] = sorted(logs["unread"])
        cut = sum(n for message, n in logs["warnings"].items() if "cut short" in message)
        # Errors and panics are kept in full, as lines by node.
        print(f'{row_head(condition, config, version)} {took / 60:.1f} min | {cpu}% | {share} '
              f'| {sum(map(len, logs["errors"].values()))} | {sum(map(len, logs["panics"].values()))} '
              f'| {cut} |')
    left_out("cpu.stat not read, left out of the throttled share", no_cpu_stat)
    left_out("Logs Docker could not give whole, whose errors and panics may be missing", no_log)


def main(directory):
    present = list(networks(directory))
    if not present:
        sys.exit(f"no publications in {directory}")
    absent = [network for network in every_network() if network not in present]
    if absent:
        print("Networks not in this run: " + ", ".join("-".join(n) for n in absent) + ".\n")
    starts, ends = runner_steps(directory)
    lookups_section(directory)
    publications_section(directory)
    reads_section(directory)
    copies_section(directory)
    gateway_section(directory, ends)
    waiting_section(directory)
    run_section(directory, starts, ends)


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent / "testbed")
