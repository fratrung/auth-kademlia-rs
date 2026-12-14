"""Exercise the agent interface without Docker."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import s1_events as events


class Events(unittest.TestCase):
    def invoke(self, out, runner, full=False):
        stream = io.StringIO()
        with patch.object(subprocess, "check_output", return_value="abc"), \
                patch.object(subprocess, "run", side_effect=runner), \
                contextlib.redirect_stdout(stream):
            code = events.run(out, full)
        self.assertEqual(len(stream.getvalue().splitlines()), 1)
        event = json.loads(stream.getvalue())
        self.assertEqual(event, json.loads((out / "event.json").read_text()))
        return code, event

    def test_stop_preserves_reason_and_previous_attempt(self):
        def stop(command, stdout, **kwargs):
            print("=== now stopped: host settings", "error: exit 1", sep="\n", file=stdout)
            return subprocess.CompletedProcess(command, 1)

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "pilot"
            code, event = self.invoke(out, stop)
            self.assertEqual((code, event["event"]), (1, "stopped"))
            self.assertEqual(event["reason"], "=== now stopped: host settings")
            with self.assertRaises(FileExistsError):
                self.invoke(out, stop)
            self.assertEqual(event, json.loads((out / "event.json").read_text()))

    def test_archived_event_uses_a_repository_relative_path(self):
        with tempfile.TemporaryDirectory(dir=events.ROOT) as tmp:
            out = Path(tmp) / "pilot"
            _, event = self.invoke(out, lambda *args, **kwargs: subprocess.CompletedProcess([], 1))
            self.assertEqual(event["directory"], str(out.relative_to(events.ROOT)))

    def test_review_and_completion(self):
        def finish(command, **kwargs):
            data = command[3]
            data.mkdir()
            (data / "runner.log").write_text("net-logs: no error or panic\n" * 2 + "=== now done\n")
            count = 20 if "--full" in command else 2
            for k, cases in events.CONDITIONS.items():
                prefix = "sync-wan-eu" if k == 20 else "sync-k3-wan-eu"
                for liars in cases:
                    row = dict(liars=list(range(liars)), list_keys_sent=1,
                               counters=dict(unread=[], restarted=[]), holds="none", source="none",
                               sync=dict(finished=True, passes=[dict(neighbours=["a"],
                                         result=dict(end="complete", taken=1))]))
                    if not liars and data.parent.name != "miss":
                        row.update(holds="current", source="sync", origin={"pass": 1, "peer": "a"})
                    doc = dict(schema=events.s1.SCHEMA, config=dict(k=k, nodes=127 if k == 20 else 10,
                               profile="wan-eu", image_id="id", image_revision="abc"),
                               args=dict(rounds=count, counters=True, liars=liars),
                               rounds=[dict(row, round=i+1) for i in range(count)])
                    (data / f"{prefix}-liars{liars}.json").write_text(json.dumps(doc))
            return subprocess.CompletedProcess(command, 0)

        with tempfile.TemporaryDirectory() as tmp:
            code, event = self.invoke(Path(tmp) / "miss", finish)
            self.assertEqual((code, event["event"]), (2, "review_required"))
            for phase, rounds in (("pilot", 14), ("full", 140)):
                code, event = self.invoke(Path(tmp) / phase, finish, phase == "full")
                self.assertEqual((code, event["event"], event["rounds"]), (0, "completed", rounds))


if __name__ == "__main__":
    unittest.main()
