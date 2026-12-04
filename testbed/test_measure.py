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
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True  # no __pycache__ inside the repository
sys.path.insert(0, str(Path(__file__).resolve().parent))
import measure  # noqa: E402
import testbed  # noqa: E402

CONFIG = {"nodes": 10, "k": 3, "profile": "lan", "data_dir": False, "no_sync": False}
DID = "did:iiot:" + base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")


def publish_args(**changes):
    args = {"owner": "node-1", "rounds": 1, "watchers": 0, "watch_ms": 10,
            "lead": 0, "counters": False, "settle": 0, "verify_copies": False}
    return argparse.Namespace(**(args | changes))


def sync_args(**changes):
    """The arguments of `measure.py sync` with its defaults."""
    args = {"owner": "node-1", "rounds": 1, "rotations": 1, "liars": 0, "counters": False,
            "settle": 0, "wait": 1}
    return argparse.Namespace(**(args | changes))


def update_args(**changes):
    """The arguments of `measure.py update` with its defaults."""
    args = {"owner": "node-1", "rounds": 1, "rotations": 1, "restart": 0, "counters": False,
            "settle": 0, "wait": 0, "liars": 0, "lie": "on"}
    return argparse.Namespace(**(args | changes))


def churn_args(**changes):
    """The arguments of `measure.py churn`, run for one sample."""
    args = {"owner": "node-1", "duration": 0.01, "rotations": 1, "liars": 0, "lie": "on",
            "churn_every": 10, "churn_among": "replicas", "republish_every": 60,
            "sample_every": 5, "settle": 0, "seed": 1}
    return argparse.Namespace(**(args | changes))


def outage_args(**changes):
    """The arguments of `measure.py outage` with its defaults."""
    args = {"owner": "node-1", "lost": [1], "rounds": 1, "rotations": 1, "settle": 0, "wait": 0,
            "reads": False, "joiners": 0, "owner_returns": False}
    return argparse.Namespace(**(args | changes))


class FakeTestbed:
    """A testbed whose owner publishes key `k0` and rotates to `k1`. In
    round `i`, `holders[i]` of the replicas asked hold `k1` and the others
    `k0` (the last count holds for later rounds); a node restarted holds
    `k1` at once, and has sent `list_keys` `ListKeys` since it started.
    The rotation ends with `rotation`, `complete` or a rejection, which
    leaves it pending."""

    def __init__(self, holders=(3,), list_keys=0, rotation="complete"):
        self.holders = list(holders)
        self.list_keys = list_keys
        self.rotation = rotation
        self.round = -1

    def ctl(self, node, *command, check=True):
        if command[0] == "new":
            self.round += 1
            return {"did": DID}
        answers = {
            "publish": {"record": {"did": DID, "seq": 0, "signing_key": "k0"},
                        "outcome": "complete", "stored": 3,
                        "stale": 0, "unavailable": 0, "ms": 1.0, "started_unix_ms": 0,
                        "expected_replicas": 3},
            "update": {"to_key": "k1", "outcome": self.rotation, "ms": 1.0,
                       "pending_rotation": self.rotation.startswith("rejected")},
            "republish": {"outcome": "complete", "ms": 1.0},
            "storage": {"records": []},
            "counters": {"counters": {"sent": {"ListKeys": {"datagrams": self.list_keys, "bytes": 0}}}},
            "get": {"record": {"signing_key": "k1"}, "found": True, "ms": 1.0, "local_copy": False},
            "push": {"answers": {}},
        }
        return answers[command[0]]

    def keys_of(self, nodes, did):
        count = self.holders[min(self.round, len(self.holders) - 1)]
        return {node: "k1" if i < count else "k0" for i, node in enumerate(nodes)}

    def run(self, out, command, args, prefix):
        """Run `command` of measure.py with `args` on this testbed: the JSON
        it writes, named `prefix-*.json`."""
        with (
            mock.patch.object(measure, "load_config", return_value=CONFIG),
            mock.patch.object(measure, "ctl", side_effect=self.ctl),
            mock.patch.object(measure, "run"),
            mock.patch.object(measure, "set_liars"),
            mock.patch.object(measure, "wait_answering", return_value=True),
            mock.patch.object(measure, "keys_of", side_effect=self.keys_of),
            mock.patch.object(measure, "record_key", return_value="k1"),
            mock.patch.object(measure, "GENERATED", Path(out)),
            mock.patch.object(measure, "all_counters", return_value={}),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            command(args)
        (written,) = Path(out).glob(f"{prefix}-*.json")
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

    def run_sync(self, testbed, args):
        with tempfile.TemporaryDirectory() as out:
            return testbed.run(out, measure.cmd_sync, args, "sync")

    def test_each_round_records_the_list_keys_the_replica_sent(self):
        for sent in (0, 3):
            result = self.run_sync(FakeTestbed(list_keys=sent), sync_args())
            self.assertEqual([r["list_keys_sent"] for r in result["rounds"]], [sent])

    def test_a_round_that_cannot_be_measured_is_recorded(self):
        result = self.run_sync(FakeTestbed(holders=[0, 3]), sync_args(rounds=2))
        self.assertEqual(len(result["rounds"]), 2)
        self.assertIn("skipped", result["rounds"][0])
        self.assertNotIn("skipped", result["rounds"][1])

    def test_rounds_none_of_which_can_be_measured_are_written_then_refused(self):
        with tempfile.TemporaryDirectory() as out:
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
                FakeTestbed(holders=[0]).run(out, measure.cmd_sync, sync_args(rounds=2), "sync")
            (written,) = Path(out).glob("sync-*.json")
            rounds = json.loads(written.read_text())["rounds"]
        self.assertEqual([("skipped" in r) for r in rounds], [True, True])


class Victims(unittest.TestCase):
    """`update` and `outage` restart replicas that hold the current version:
    a round with fewer such replicas than asked for records both counts."""

    def test_update_records_the_victims_asked_for(self):
        with tempfile.TemporaryDirectory() as out:
            result = FakeTestbed(holders=[1]).run(
                out, measure.cmd_update, update_args(restart=2), "update")
        (entry,) = result["rounds"]
        self.assertEqual((entry["victims_requested"], len(entry["victims"])), (2, 1))

    def test_outage_records_the_victims_asked_for(self):
        with tempfile.TemporaryDirectory() as out:
            result = FakeTestbed(holders=[1]).run(
                out, measure.cmd_outage, outage_args(lost=[2]), "outage")
        (entry,) = result["rounds"]
        self.assertEqual((entry["victims_requested"], len(entry["victims"])), (2, 1))


class OwnerVersions(unittest.TestCase):
    """Every key the owner signed is one of its versions, whether or not
    its rotation was taken: a node holding it holds no forgery."""

    REJECTED = "rejected: NewerVersion"

    def test_a_rejected_rotation_signs_a_version(self):
        versions = ["k0"]
        taken = measure.note_rotation({"to_key": "k1", "outcome": self.REJECTED}, versions)
        self.assertEqual((taken, versions), (False, ["k0", "k1"]))
        measure.note_rotation({"to_key": "k1", "outcome": "complete"}, versions)
        self.assertEqual(versions, ["k0", "k1"])

    def test_churn_never_counts_the_owner_s_record_as_another(self):
        with tempfile.TemporaryDirectory() as out:
            result = FakeTestbed(rotation=self.REJECTED).run(out, measure.cmd_churn, churn_args(), "churn")
        self.assertIn("k1", result["versions"])
        self.assertEqual(sum(sample["other"] for sample in result["samples"]), 0)

    def test_a_sync_round_records_the_outcome_of_its_rotations(self):
        with tempfile.TemporaryDirectory() as out:
            result = FakeTestbed(rotation=self.REJECTED).run(out, measure.cmd_sync, sync_args(), "sync")
        self.assertEqual([r["rotations"] for r in result["rounds"]], [[self.REJECTED]])


def snapshot(stores):
    """The counters of a node that has sent `stores` STOREs, and nothing else."""
    return {"sent": {"Store": {"datagrams": stores, "bytes": 10 * stores}},
            "resends_to_measured_peers": 0, "resends_to_unmeasured_peers": 0, "checks": {"accepted": stores}}


class CountersDelta(unittest.TestCase):
    """What every node sent between two snapshots: a node that restarted
    counts from zero, a node that was not read is named, and neither
    passes unseen."""

    def test_a_node_that_restarted_counts_from_zero(self):
        total = measure.counters_delta({"node-1": snapshot(12), "node-2": snapshot(5)},
                                       {"node-1": snapshot(2), "node-2": snapshot(7)})
        self.assertEqual(total["sent"]["Store"], {"datagrams": 4, "bytes": 40})
        self.assertEqual(total["checks"]["accepted"], 4)
        self.assertEqual((total["restarted"], total["unread"]), (["node-1"], []))

    def test_a_node_not_read_is_named(self):
        total = measure.counters_delta({"node-1": snapshot(1), "node-2": snapshot(1)},
                                       {"node-1": None, "node-2": snapshot(3)})
        self.assertEqual(total["sent"]["Store"]["datagrams"], 2)
        self.assertEqual((total["restarted"], total["unread"]), ([], ["node-1"]))


def done(stdout="", code=0):
    return subprocess.CompletedProcess([], code, stdout=stdout, stderr="")


class Provenance(unittest.TestCase):
    """Which source and which image produced a measurement: `build` labels
    the image with the commit it was built from, `up` writes the commit and
    the image's immutable id to the configuration every measurement saves,
    and every measurement saves its arguments."""

    def test_build_labels_the_image_with_its_commit(self):
        for status, revision in (("", "abc123"), (" M src/lib.rs\n", "abc123-dirty")):
            calls = []

            def answer(args, capture=False, check=True):
                calls.append(args)
                if args[:2] == ["git", "-C"] and "rev-parse" in args:
                    return done("abc123\n")
                if args[:2] == ["git", "-C"] and "status" in args:
                    return done(status)
                return done()

            with mock.patch.object(testbed, "run", side_effect=answer), \
                    contextlib.redirect_stdout(io.StringIO()):
                testbed.cmd_build(argparse.Namespace(tag="t:1", context="/src"))
            (build,) = [c for c in calls if c[:2] == ["docker", "build"]]
            self.assertIn(f"{testbed.REVISION_LABEL}={revision}", build)

    def test_a_source_outside_git_is_unknown(self):
        with mock.patch.object(testbed, "run", return_value=done(code=128)):
            self.assertEqual(testbed.source_revision(Path("/src")), "unknown")

    def test_up_writes_the_commit_and_the_image_id(self):
        inspect = json.dumps([{"Id": "sha256:feed", "Config": {"Labels": {testbed.REVISION_LABEL: "abc123"}}}])
        args = argparse.Namespace(nodes=4, seeds=1, k=3, alpha=3, no_build=True, image="t:1", subnet="s",
                                  profile="lan", cpus=None, data_dir=False, no_sync=False, timeout=1)
        with tempfile.TemporaryDirectory() as out:
            with (
                mock.patch.object(testbed, "GENERATED", Path(out)),
                mock.patch.object(testbed, "COMPOSE_FILE", Path(out) / "compose.yaml"),
                mock.patch.object(testbed, "CONFIG_FILE", Path(out) / "config.json"),
                mock.patch.object(testbed, "generate", return_value=""),
                mock.patch.object(testbed, "netem_values", return_value=(0, 0, 0)),
                mock.patch.object(testbed, "compose"),
                mock.patch.object(testbed, "wait_ready"),
                mock.patch.object(testbed, "run", return_value=done(inspect)),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                testbed.cmd_up(args)
            config = json.loads((Path(out) / "config.json").read_text())
        self.assertEqual((config["image_id"], config["image_revision"]), ("sha256:feed", "abc123"))

    def test_publish_saves_its_arguments(self):
        with tempfile.TemporaryDirectory() as out:
            result = FakeTestbed().run(out, measure.cmd_publish, publish_args(), "publish")
        self.assertEqual(result["args"]["rounds"], 1)


class LookupMeasurements(unittest.TestCase):
    def test_copy_samples_and_read_outcomes_are_independent(self):
        testbed = FakeTestbed()
        original_ctl = testbed.ctl
        calls = []

        def ctl(node, *command, check=True):
            calls.append((node, command[0]))
            if command[0] == "storage":
                if node == "node-5":
                    return None
                records = []
                if node in ("node-2", "node-3"):
                    records = [{"record": {"did": DID, "seq": 0 if node == "node-2" else 1, "signing_key": "k0"}}]
                return {"records": records}
            if command[0] == "get" and node == "node-4":
                return {"found": False, "local_copy": False, "ms": 2500.0}
            if command[0] == "get" and node == "node-5":
                return {"error": "command failed"}
            return original_ctl(node, *command, check=check)

        with tempfile.TemporaryDirectory() as out, mock.patch.object(testbed, "ctl", side_effect=ctl):
            result = testbed.run(out, measure.cmd_publish, publish_args(verify_copies=True), "publish")
        (round_,) = result["rounds"]
        copies = {s["node"]: s for s in round_["copy_samples"]}
        self.assertNotIn("node-1", copies)
        self.assertEqual(len(copies), CONFIG["nodes"] - 1)
        self.assertEqual([copies[f"node-{i}"]["outcome"] for i in range(2, 6)],
                         ["match", "different", "empty", "error"])
        self.assertTrue(all(0 <= s["started_after_reply_ms"] <= s["finished_after_reply_ms"]
                            for s in copies.values()))
        stages = [name for _, name in calls]
        self.assertLess(stages.index("publish"), stages.index("storage"))
        self.assertLess(max(i for i, stage in enumerate(stages) if stage == "storage"), stages.index("get"))
        reads = {s["node"]: s for s in round_["read_samples"]}
        self.assertEqual((reads["node-4"]["outcome"], reads["node-4"]["ms"]), ("empty", 2500.0))
        self.assertEqual((reads["node-5"]["outcome"], reads["node-5"]["ms"]), ("error", None))

    def test_gateway_reads_each_did_once_from_the_selected_node(self):
        dids = [DID, "did:iiot:" + "A" * 43, "did:iiot:" + "B" * 43]
        replies = [json.dumps({"did": did, "found": True, "local_copy": False, "ms": 10})
                   for did in reversed(dids[:2])]

        with tempfile.TemporaryDirectory() as out:
            publications = Path(out) / "publish.json"
            publications.write_text(json.dumps({"config": CONFIG,
                                                "rounds": [{"did": did} for did in [*dids, DID]]}))
            args = argparse.Namespace(publications=publications, node="node-2", parallel=2, counters=True)
            with (
                mock.patch.object(measure, "load_config", return_value=CONFIG),
                mock.patch.object(measure, "GENERATED", Path(out)),
                mock.patch.object(measure, "all_counters",
                                  side_effect=[{"node-2": snapshot(0)}, {"node-2": snapshot(2)}]) as counters,
                mock.patch.object(measure, "run", return_value=done("\n".join([*replies, "broken reply"]))) as run,
                contextlib.redirect_stdout(io.StringIO()) as output,
            ):
                measure.cmd_gateway(args)
            (written,) = Path(out).glob("gateway-*.json")
            result = json.loads(written.read_text())
        run.assert_called_once()
        (command,) = run.call_args.args
        self.assertEqual(command[:4], ["docker", "exec", "tb-node-2", "/bin/sh"])
        self.assertEqual(command[-4:], ["2", *dids])
        self.assertEqual([call.args[1] for call in counters.call_args_list], [["node-2"], ["node-2"]])
        self.assertEqual(result["parallel"], 2)
        self.assertEqual([r["did"] for r in result["reads"]], dids)
        self.assertEqual([r["outcome"] for r in result["reads"]], ["found", "found", "error"])
        self.assertEqual(result["counters"]["sent"]["Store"]["datagrams"], 2)
        self.assertIn("observed remote reads: {'found': 2}", output.getvalue())


if __name__ == "__main__":
    unittest.main()
