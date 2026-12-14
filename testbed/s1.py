"""S1 measurement validity and durable round checkpoints. No Docker calls."""

import json
import os
import tempfile
import time
from pathlib import Path

from testbed import fail, shown

SCHEMA = 2


def invalid_reason(entry):
    """A completed pull can legitimately end without the target record."""
    if "skipped" in entry:
        return entry["skipped"]
    trace = entry["sync"]
    if not trace["finished"]:
        return "synchronization still running at the deadline"
    if not entry["list_keys_sent"]:
        return "missing or zero ListKeys count"
    passes = trace["passes"]
    if not 1 <= len(passes) <= 2 or not all(p.get("result") for p in passes):
        return "missing pass results"
    ends = [p["result"].get("end") for p in passes]
    if any(end not in ("complete", "partial", "full", "write_failed") for end in ends):
        return "unknown pass result"
    if (ends[0] == "partial") != (len(passes) == 2 or trace.get("no_retry_neighbours", False)):
        return "inconsistent retry trace"
    if entry["holds"] != "none" and entry["source"] != "sync":
        return "local record from STORE" if entry["source"] == "store" else "unattributed local record"
    if entry["source"] == "sync":
        origin = entry["origin"]
        index = origin["pass"]
        if not isinstance(index, int) or not 1 <= index <= len(passes):
            return "invalid installation pass"
        step = passes[index - 1]
        if origin["peer"] not in step["neighbours"] or not step["result"].get("taken"):
            return "installation inconsistent with the pass"
    return None


def save(path, data):
    """A reader sees the previous or the next complete JSON, even on interruption."""
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            json.dump(data, tmp, indent=2, allow_nan=False)
            tmp.write("\n")
            tmp.flush()
            os.fsync(tmp.fileno())
        except BaseException:
            name.unlink(missing_ok=True)
            raise
    try:
        os.replace(name, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        name.unlink(missing_ok=True)


class Checkpoint:
    def __init__(self, directory, config, args):
        options = {k: v for k, v in vars(args).items() if k not in ("func", "resume")}
        self.data = {"schema": SCHEMA, "config": config, "args": options, "rounds": []}
        resume = getattr(args, "resume", None)
        if resume:
            self.path = Path(resume).resolve()
            try:
                previous = json.loads(self.path.read_text())
            except (OSError, ValueError) as error:
                fail(f"cannot read S1 checkpoint: {error}")
            if not isinstance(previous, dict) or any(
                previous.get(k) != self.data[k] for k in ("schema", "config", "args")
            ):
                fail("S1 checkpoint does not match the image, configuration or arguments")
            rounds = previous.get("rounds")
            if not isinstance(rounds, list) or len(rounds) >= args.rounds:
                fail("invalid or already complete S1 checkpoint")
            for number, entry in enumerate(rounds, 1):
                if entry.get("round") != number or invalid_reason(entry):
                    fail("S1 checkpoint contains an invalid round, keep it and start a fresh series")
            self.data["rounds"] = rounds
            self.data["resumed_after"] = previous.get("resumed_after", []) + [len(rounds)]
        else:
            directory = Path(os.environ.get("S1_CHECKPOINT_DIR", directory))
            directory.mkdir(exist_ok=True, parents=True)
            self.path = directory / f"sync-{config['profile']}-{time.time_ns()}.json"
        self.rounds = self.data["rounds"]
        save(self.path, self.data)
        print(f"  details: {shown(self.path)}", flush=True)

    def append(self, entry):
        entry["round"] = len(self.rounds) + 1
        reason = invalid_reason(entry)
        if reason:
            entry["invalid"] = reason
        self.rounds.append(entry)
        save(self.path, self.data)
        # No later round may overlap a pull or inherit a broken measurement.
        if reason and "skipped" not in entry:
            fail(f"S1 round {entry['round']} invalid: {reason} (details: {shown(self.path)})")
