#!/usr/bin/env python3
"""Tests of the measurement driver that need no Docker: the nodes, the
commands and the configuration are stand-ins.

    python3 testbed/test_measure.py
"""

import argparse
import base64
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True  # no __pycache__ inside the repository
sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure  # noqa: E402

CONFIG = {"nodes": 10, "k": 3, "profile": "lan", "data_dir": False, "no_sync": False}
DID = "did:iiot:" + base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")


def sync_args(**changes):
    """The arguments of `measure.py sync` with its defaults."""
    args = {"owner": "node-1", "rounds": 1, "rotations": 1, "liars": 0, "counters": False,
            "settle": 0, "wait": 1}
    return argparse.Namespace(**(args | changes))


class FakeTestbed:
    """A testbed in which every replica holds `holds`, and the restarted
    replica holds the current key at once and has sent `list_keys`
    `ListKeys` since it started."""

    def __init__(self, holds="k1", list_keys=0):
        self.holds = holds
        self.list_keys = list_keys

    def ctl(self, node, *command, check=True):
        answers = {
            "new": {"did": DID},
            "publish": {"record": {"signing_key": "k0"}},
            "update": {"to_key": "k1"},
            "storage": {"records": []},
            "counters": {"counters": {"sent": {"ListKeys": {"datagrams": self.list_keys, "bytes": 0}}}},
        }
        return answers[command[0]]

    def run(self, out, args):
        """Run `measure.py sync` with `args` on this testbed: the JSON it
        writes."""
        with (
            mock.patch.object(measure, "load_config", return_value=CONFIG),
            mock.patch.object(measure, "ctl", side_effect=self.ctl),
            mock.patch.object(measure, "run"),
            mock.patch.object(measure, "set_liars"),
            mock.patch.object(measure, "wait_answering", return_value=True),
            mock.patch.object(measure, "keys_of", side_effect=lambda nodes, did: dict.fromkeys(nodes, self.holds)),
            mock.patch.object(measure, "record_key", return_value=self.holds),
            mock.patch.object(measure, "GENERATED", Path(out)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            measure.cmd_sync(args)
        (written,) = Path(out).glob("sync-*.json")
        return json.loads(written.read_text())


class SyncPreconditions(unittest.TestCase):
    """`sync` measures a replica restarted empty that asks its neighbours
    for its records: a testbed whose nodes keep their records on disk, or
    do not synchronize, cannot show it, and the driver stops before it
    touches a node."""

    def refused(self, **config):
        reached = AssertionError("the driver reached a node or Docker")
        errors = io.StringIO()
        with (
            mock.patch.object(measure, "load_config", return_value=CONFIG | config),
            mock.patch.object(measure, "ctl", side_effect=reached),
            mock.patch.object(measure, "run", side_effect=reached),
            contextlib.redirect_stderr(errors),
            self.assertRaises(SystemExit),
        ):
            measure.cmd_sync(sync_args())
        return errors.getvalue()

    def test_records_on_disk_are_refused(self):
        self.assertIn("--data-dir", self.refused(data_dir=True))

    def test_no_synchronization_is_refused(self):
        self.assertIn("--no-sync", self.refused(no_sync=True))


class SyncRounds(unittest.TestCase):
    """What each round of `sync` records."""

    def test_each_round_records_the_list_keys_the_replica_sent(self):
        for sent in (0, 3):
            with tempfile.TemporaryDirectory() as out:
                result = FakeTestbed(list_keys=sent).run(out, sync_args())
            self.assertEqual([r["list_keys_sent"] for r in result["rounds"]], [sent])


if __name__ == "__main__":
    unittest.main()
