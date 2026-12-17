"""Identify the source of additional V1 writes and capture end-of-run UDP stats."""
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
from prepare import container, dht_key, load, node_id, nodes, observations, save
from measure import ctl


def udp(n):
    lines = subprocess.check_output(["docker", "exec", container(n), "cat", "/proc/net/snmp"], text=True)
    names, values = [s.split()[1:] for s in lines.splitlines() if s.startswith("Udp:")]
    return dict(zip(names, map(int, values)))


root = Path(sys.argv[1])
rotated = load(root/"rotation.gz")["held"]
last = load(root/"last.gz")["held"]
first = load(root/"get.gz")["held"]
actions = load(root/"interventions.gz")
active = {(x["node"],x["did"]) for x in actions["changes"] if x["arm"] != "wait"}
ids = {node_id(n).hex():n for n in nodes}
found = []
for n in nodes:
    for d, r in last[n].items():
        if r == rotated[n].get(d) or (n,d) in active:
            continue
        reply = ctl(n,"sync",d)
        origin = reply["origin"]
        source = ids[origin["peer"]] if origin else None
        match = [line for line in observations(source)
                 if line[:3] == ["welcome",node_id(n).hex(),dht_key(d).hex()]] if source else []
        found.append(dict(node=n, did=d, peer=source, source=origin, welcome=match,
                          before=rotated[n].get(d), after_get=first[n].get(d), final=r))
with ThreadPoolExecutor(6) as pool:
    stats = dict(zip(nodes, pool.map(udp,nodes)))
save(root/"audit.gz", dict(writes=found,udp=stats))
for x in found:
    print(x["node"],x["peer"],x["source"],x["welcome"])
print({k:sum(s[k] for s in stats.values()) for k in stats[nodes[0]]})
