"""Rotate all DIDs, observe reads, republish as owners, then intervene by DID."""
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.dont_write_bytecode = True
from prepare import (drops, load, load_config, nodes, owners, persistent_channels, reads,
                     save, snapshots)


def run(root):
    base = load(root/"base.gz")
    state = load(root/"v0.gz")
    if load_config() != base["config"] or state["drops"] != base["drops"]:
        raise RuntimeError("Check testbed and drops")
    groups = base["groups"]
    with ThreadPoolExecutor(8) as pool, persistent_channels(pool, nodes, timeout=60) as call:
        if snapshots(pool, call) != state["held"]:
            raise RuntimeError("Storage changed before rotation")
        updates = {}
        wanted = {}
        for n in owners:
            update = call(n, "update")
            expected = call(n, "expected")
            d = base["pubs"][n]["did"]
            if (update["outcome"] != "complete" or expected["record"]["seq"] != 1
                    or expected["record"]["did"] != d or expected["record"]["signing_key"] != update["to_key"]):
                raise ValueError((n, update, expected))
            updates[n] = update
            wanted[d] = expected
        time.sleep(2)
        held = snapshots(pool, call)
        save(root/"rotation.gz", dict(updates=updates, expected=wanted, held=held))
        normal = reads(call, groups)
        save(root/"get.gz", dict(reads=normal, held=snapshots(pool, call)))
        repubs = {n: call(n, "republish") for n in owners}
        time.sleep(2)
        after = snapshots(pool, call)
        save(root/"owner.gz", dict(repubs=repubs, held=after))

        # Keep each DID in a single arm so a repair in one arm cannot
        # supply a later reader of the same DID in another arm.
        stale = {d: [n for n in nodes if n not in group and after[n].get(d, {}).get("seq") == 0]
                 for d, group in groups.items()}
        order = [d for d in groups if stale[d]]
        random.Random(20261216).shuffle(order)
        arms = {d: ("wait", "repair", "push")[i%3] for i,d in enumerate(order)}
        changes = []
        start = time.monotonic()
        for d in order:
            for n in stale[d]:
                action = arms[d]
                result = None
                if action == "repair":
                    result = call(n, "repair", d, "1", wanted[d]["hash"])
                elif action == "push":
                    result = call(n, "push", d)
                changes.append(dict(did=d, node=n, arm=action, result=result))
        time.sleep(2)
        final = snapshots(pool, call)
        save(root/"interventions.gz", dict(arms=arms, changes=changes, held=final,
                                            seconds=time.monotonic()-start))
        last = reads(call, groups)
        save(root/"last.gz", dict(reads=last, held=snapshots(pool, call), drops=drops()))
        print(len(updates), "rotations,", len(changes), "stale pairs,", drops()-base["drops"], "drops")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
