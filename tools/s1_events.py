"""Run one S1 phase quietly and emit a single JSON event on exit.

Use a new directory per attempt. Exit 0 means completed, 1 stopped by
the runner, 2 finished with evidence requiring review. Inspect the pilot
before using --full. The runner owns stop conditions and Docker cleanup.
"""

import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "testbed"))
import s1
from testbed import shown

CONDITIONS = {20: (0, 1, 5, 10, 19), 3: (0, 2)}


def validate(data, count, revision):
    log = (data / "runner.log").read_text().rstrip()
    if not log.endswith(" done") or log.count("-logs: no error or panic") != 2:
        raise ValueError("check runner.log and both network log reports")
    current = {}
    images = set()
    for k, cases in CONDITIONS.items():
        prefix = "sync-wan-eu" if k == 20 else "sync-k3-wan-eu"
        for liars in cases:
            name = f"{prefix}-liars{liars}"
            doc = json.loads((data / f"{name}.json").read_text())
            config, args, rounds = doc["config"], doc["args"], doc["rounds"]
            images.add(config["image_id"])
            if (doc["schema"] != s1.SCHEMA or config["image_revision"] != revision
                    or not config["image_id"] or len(images) != 1
                    or config["k"] != k or config["nodes"] != (127 if k == 20 else 10)
                    or config["profile"] != "wan-eu" or args["liars"] != liars
                    or not args["counters"] or args["rounds"] != count or len(rounds) != count):
                raise ValueError(f"{name}: unexpected configuration, image or round count")
            current[name] = 0
            for number, row in enumerate(rounds, 1):
                where = f"{name} round {number}"
                reason = row.get("invalid") or s1.invalid_reason(row)
                if reason or row["round"] != number or len(row["liars"]) != liars:
                    raise ValueError(f"{where}: {reason or 'unexpected round or neighbours'}")
                if row["counters"]["unread"] or row["counters"]["restarted"]:
                    raise ValueError(f"{where}: incomplete counters")
                if any(p["result"]["end"] in ("write_failed", "full") for p in row["sync"]["passes"]):
                    raise ValueError(f"{where}: storage failure")
                if row["holds"] == "current":
                    current[name] += 1
                elif row["holds"] != "none" or not liars:
                    raise ValueError(f"{where}: unexpected final state {row['holds']}")
    return current


def run(out, full):
    out.mkdir(parents=True, exist_ok=False)
    data = out / "data"
    command = [sys.executable, "-B", ROOT / "testbed/run_s1.py", data]
    if full:
        command.append("--full")
    event = {"phase": "full" if full else "pilot", "directory": str(shown(out)), "event": "stopped"}
    code = 1
    try:
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        event["revision"] = revision
        with (out / "console.log").open("w") as log:
            result = subprocess.run(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
        event["runner_exit"] = result.returncode
        if result.returncode:
            with (out / "console.log").open("rb") as log:
                log.seek(max(0, log.seek(0, 2) - 4096))
                lines = log.read().decode(errors="replace").splitlines()
            fallback = lines[-1] if lines else f"runner exited with {result.returncode}"
            event["reason"] = next((line for line in reversed(lines) if " stopped: " in line),
                                   fallback)[-600:]
        else:
            code = 2
            event["event"] = "review_required"
            count = 20 if full else 2
            current = validate(data, count, revision)
            event.update(event="completed", rounds=count * len(current), current=current)
            code = 0
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AttributeError) as exc:
        event["reason"] = str(exc)
    except KeyboardInterrupt:
        event["reason"] = "interrupted"
    s1.save(out / "event.json", event)
    print(json.dumps(event), flush=True)
    return code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--full", action="store_true")
    options = parser.parse_args()
    sys.exit(run(options.out.resolve(), options.full))
