"""Compare both welcome predicates at the same instant in the 2B rerun."""
import csv
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
from prepare import closest, container, dht_key, load, load_config, node_id, nodes


def decisions(sender):
    raw = subprocess.check_output(["docker", "logs", container(sender)], stderr=subprocess.STDOUT)
    return [s.decode().split()[1:] for s in raw.splitlines() if s.startswith(b"DEC ")]


root = Path(sys.argv[1])
base = load(root/"base.gz")
if base["config"] != load_config() or not base["config"]["image"].endswith(":welcome2b-bf87ed7"):
    raise ValueError("Check the running comparison image")
ids = {node_id(n).hex(): n for n in nodes}
keys = {dht_key(d).hex(): d for d in base["groups"]}
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(("sender", "recipient", "did", "decision", "known_closer", "global_closer"))
with ThreadPoolExecutor(6) as pool:
    for sender, events in zip(nodes, pool.map(decisions, nodes)):
        for event, peer, key, count in events:
            recipient = ids[peer]
            did = keys[key]
            rank = closest(nodes, dht_key(did), len(nodes)).index(recipient)
            if (event == "blocked") != (int(count) >= base["config"]["k"]):
                raise ValueError((sender, event, peer, key, count))
            writer.writerow((sender, recipient, did, event, count, rank))
