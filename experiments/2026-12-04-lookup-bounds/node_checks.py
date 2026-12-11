#!/usr/bin/env python3
"""Checks of the running testbed for run_experiments.sh, printed as JSON.

  node_checks.py cgroups   each running node's CPU time and the time its
                           container waited because of its CPU limit
                           (cpu.stat of its cgroup, cgroup v2)
  node_checks.py udp       each running node's Udp counters, including
                           RcvbufErrors and InErrors, from /proc/<pid>/net/snmp
                           or, if unreadable, /proc/net/snmp inside the node
  node_checks.py logs      every node's log lines: errors and panics in
                           full, warnings counted by message, and the nodes
                           whose log Docker could not give, with its
                           message; exit 1 if any node logged an error or a
                           panic, or its log could not be read
"""
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

CGROUPS = Path("/sys/fs/cgroup/system.slice")


def running_nodes():
    names = subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True,
                           text=True, check=True).stdout.split()
    return sorted((n for n in names if re.fullmatch(r"tb-node-\d+", n)), key=lambda n: int(n.rsplit("-", 1)[1]))


def cgroups():
    nodes = running_nodes()
    ids = subprocess.run(["docker", "inspect", "--format", "{{.Name}} {{.Id}}", *nodes],
                         capture_output=True, text=True, check=True).stdout.split("\n")
    stats = {}
    for line in filter(None, ids):
        name, full_id = line.strip().lstrip("/").split()
        path = CGROUPS / f"docker-{full_id}.scope" / "cpu.stat"
        try:
            stats[name] = {key: int(value) for key, value in
                           (row.split() for row in path.read_text().splitlines())}
        except OSError as error:
            stats[name] = {"error": str(error)}
    print(json.dumps({"nodes": stats}, indent=1))


def udp():
    nodes = running_nodes()
    stats = {}
    if nodes:
        containers = subprocess.run(["docker", "inspect", "--format", "{{.Name}} {{.State.Pid}}", *nodes],
                                    capture_output=True, text=True, check=True).stdout.splitlines()
        for line in containers:
            name, pid = line.strip().lstrip("/").split()
            if pid == "0":
                continue
            try:
                snmp = (Path("/proc") / pid / "net/snmp").read_text()
            except OSError:
                snmp = subprocess.run(["docker", "exec", name, "cat", "/proc/net/snmp"],
                                      capture_output=True, text=True, check=True).stdout
            fields, values = (row.split()[1:] for row in snmp.splitlines() if row.startswith("Udp:"))
            counts = dict(zip(fields, map(int, values), strict=True))
            if not {"RcvbufErrors", "InErrors"} <= counts.keys():
                sys.exit(f"{name}: missing RcvbufErrors or InErrors in Udp counters")
            stats[name] = counts
    print(json.dumps(stats))


def logs():
    report = {"errors": {}, "panics": {}, "warnings": Counter(), "unread": {}}
    for node in running_nodes() + stopped_nodes():
        out = subprocess.run(["docker", "logs", node], capture_output=True, text=True, check=False)
        if out.returncode:
            # The log may have stopped partway: what came is still checked.
            # Docker's message is the last line on stderr.
            said = out.stderr.strip().splitlines()
            report["unread"][node] = said[-1] if said else f"docker logs exited with {out.returncode}"
        for line in (out.stdout + out.stderr).splitlines():
            if "panicked" in line:
                report["panics"].setdefault(node, []).append(line)
            elif " ERROR " in line:
                report["errors"].setdefault(node, []).append(line)
            elif " WARN " in line:
                # The message without its time and the ids or addresses in it.
                message = line.split(" WARN ", 1)[1]
                report["warnings"][re.sub(r"[0-9a-f]{8,}|\d+(\.\d+)*(:\d+)?", "#", message)[:160]] += 1
    report["warnings"] = dict(report["warnings"].most_common())
    print(json.dumps(report, indent=1))
    return 1 if report["errors"] or report["panics"] or report["unread"] else 0


def stopped_nodes():
    """Nodes killed during the run: their logs are kept until the network is
    taken down."""
    names = subprocess.run(["docker", "ps", "--all", "--filter", "status=exited", "--format", "{{.Names}}"],
                           capture_output=True, text=True, check=True).stdout.split()
    return [n for n in names if re.fullmatch(r"tb-node-\d+", n)]


if __name__ == "__main__":
    if sys.argv[1:] == ["cgroups"]:
        cgroups()
    elif sys.argv[1:] == ["udp"]:
        udp()
    elif sys.argv[1:] == ["logs"]:
        sys.exit(logs())
    else:
        sys.exit(__doc__)
