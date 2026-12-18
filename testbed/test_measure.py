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
from collections import Counter
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True  # no __pycache__ inside the repository
sys.path.insert(0, str(Path(__file__).resolve().parent))
import control  # noqa: E402
import measure  # noqa: E402
import run_s1  # noqa: E402
import s1  # noqa: E402
import testbed  # noqa: E402

CONFIG = {"nodes": 10, "k": 3, "profile": "lan", "data_dir": False, "no_sync": False}
DID = "did:iiot:" + base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")


def publish_args(**changes):
    args = {"owner": "node-1", "rounds": 1, "watchers": 0, "watch_ms": 10,
            "lead": 0, "counters": False, "settle": 0, "verify_copies": False,
            "persistent_control": False, "look_again_after": 0}
    return argparse.Namespace(**(args | changes))


def sync_args(**changes):
    """The arguments of `measure.py sync` with its defaults."""
    args = {"owner": "node-1", "rounds": 1, "rotations": 1, "liars": 0, "counters": False,
            "settle": 0, "wait": measure.SYNC_WAIT}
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
    leaves it pending. The nodes in `stopped` are not running."""

    def __init__(self, holders=(3,), list_keys=3, rotation="complete", stopped=()):
        self.holders = list(holders)
        self.list_keys = list_keys
        self.rotation = rotation
        self.stopped = set(stopped)
        self.snapshots = None
        self.sample = {}
        self.round = -1

    def live_nodes(self, nodes):
        return [node for node in nodes if node not in self.stopped]

    def ctl(self, node, *command, check=True, timeout=None):
        if command[0] == "new":
            self.round += 1
            return {"did": DID}
        if command[0] == "sync":
            peer = measure.node_id("node-1").hex()
            sample = {"sync_schema": 2, "signing_key": "k1", "records_held": 1,
                      "origin": {"peer": peer, "pass": 1},
                      "sync": {"finished": True, "lying": False,
                               "passes": [{"neighbours": [peer], "result": {"end": "complete", "taken": 1}}]}}
            return sample | self.sample if command[1] == DID else sample
        answers = {
            "publish": {"record": {"did": DID, "seq": 0, "signing_key": "k0"},
                        "outcome": "complete", "stored": 2, "already_present": 1,
                        "stale": 0, "unavailable": 0, "ms": 1.0, "started_unix_ms": 0,
                        "expected_replicas": 3},
            "update": {"to_key": "k1", "outcome": self.rotation, "ms": 1.0,
                       "pending_rotation": self.rotation.startswith("rejected")},
            "republish": {"outcome": "complete", "ms": 1.0},
            "storage": {"records": []},
            "lie": {"listening": True, "lying": False},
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
        it writes, named `prefix-*.json`. What it prints is kept in
        `self.printed`."""
        with (
            mock.patch.object(measure, "load_config", return_value=CONFIG),
            mock.patch.object(measure, "ctl", side_effect=self.ctl),
            mock.patch.object(measure, "run"),
            mock.patch.object(measure, "set_liars"),
            mock.patch.object(measure, "wait_answering", return_value=True),
            mock.patch.object(measure, "ready_after_restart", return_value=True),
            mock.patch.object(measure, "sync_instances", return_value=["container"]),
            mock.patch.object(measure, "local_signer", side_effect=lambda n, did: "k1" if
                              self.holders[min(self.round, len(self.holders) - 1)] else None),
            mock.patch.object(measure, "keys_of", side_effect=self.keys_of),
            mock.patch.object(measure, "record_key", return_value="k1"),
            mock.patch.object(measure, "GENERATED", Path(out)),
            mock.patch.object(measure, "all_counters", side_effect=self.snapshots, return_value={}),
            mock.patch.object(measure, "live_nodes", side_effect=self.live_nodes),
            contextlib.redirect_stdout(io.StringIO()) as printed,
        ):
            command(args)
        self.printed = printed.getvalue()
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

    def invalid_run(self, bed, args):
        with tempfile.TemporaryDirectory() as out:
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as stopped:
                bed.run(out, measure.cmd_sync, args, "sync")
            self.assertNotEqual(stopped.exception.code, 0)
            (path,) = Path(out).glob("sync-*.json")
            return json.loads(path.read_text())

    def test_zero_and_missing_list_keys_are_invalid(self):
        for args in (sync_args(), sync_args(counters=True)):
            result = self.invalid_run(FakeTestbed(list_keys=0), args)
            self.assertIn("ListKeys", result["rounds"][0]["invalid"])

    def test_completed_pull_without_the_record_is_valid(self):
        bed = FakeTestbed()
        bed.sample = {"origin": None, "signing_key": None, "records_held": 0}
        (result,) = self.run_sync(bed, sync_args())["rounds"]
        self.assertEqual((result["source"], result["holds"]), ("none", "none"))
        self.assertIn("current 0/1", bed.printed)

    def test_a_store_or_an_untracked_write_cannot_count_as_a_pull(self):
        for origin, expected in [(None, "unknown"), ({"peer": measure.node_id("node-2").hex(), "pass": None}, "store")]:
            bed = FakeTestbed()
            bed.sample = {"origin": origin}
            (entry,) = self.invalid_run(bed, sync_args())["rounds"]
            self.assertEqual(entry["source"], expected)
            self.assertIn("invalid", entry)

    def test_control_error_in_round_two_keeps_round_one_and_resume_does_not_repeat_it(self):
        with tempfile.TemporaryDirectory() as out:
            bed = FakeTestbed()
            original = bed.ctl

            def interrupted(node, *command, **kwargs):
                if command[0] == "new" and bed.round == 0:
                    raise SystemExit(1)
                return original(node, *command, **kwargs)

            with mock.patch.object(bed, "ctl", side_effect=interrupted), self.assertRaises(SystemExit):
                bed.run(out, measure.cmd_sync, sync_args(rounds=2), "sync")
            (path,) = Path(out).glob("sync-*.json")
            first = json.loads(path.read_text())["rounds"]
            self.assertEqual(len(first), 1)
            resume = sync_args(rounds=2, resume=str(path))
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                s1.Checkpoint(Path(out), CONFIG | {"image_id": "changed"}, resume)
            restarted = FakeTestbed()
            data = restarted.run(out, measure.cmd_sync, resume, "sync")
            self.assertEqual(data["resumed_after"], [1])
            self.assertEqual(data["rounds"][:1], first)
            self.assertEqual([r["round"] for r in data["rounds"]], [1, 2])
            self.assertEqual(restarted.round, 0)

    def test_failed_replace_leaves_the_previous_checkpoint(self):
        with tempfile.TemporaryDirectory() as out:
            path = Path(out) / "sync.json"
            s1.save(path, {"rounds": [1]})
            with mock.patch.object(s1.os, "replace", side_effect=OSError), self.assertRaises(OSError):
                s1.save(path, {"rounds": [1, 2]})
            self.assertEqual(json.loads(path.read_text()), {"rounds": [1]})
            self.assertEqual(list(Path(out).iterdir()), [path])

    def test_old_image_is_rejected_before_publication(self):
        bed = FakeTestbed()
        with (mock.patch.object(bed, "ctl", return_value={"error": "unknown command"}),
              contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
            self.run_sync(bed, sync_args())
        self.assertEqual(bed.round, -1)

    def test_failed_cleanup_checks_all_nodes_and_stops(self):
        with (mock.patch.object(measure, "ctl", side_effect=[None, {"listening": True, "lying": False}]) as command,
              contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
            measure.restore_sync_nodes(["node-2", "node-3"])
        self.assertEqual(command.call_count, 2)

    def test_a_previous_pull_must_finish_before_a_new_series(self):
        with (mock.patch.object(measure.time, "monotonic", side_effect=[0, 0, 101]),
              mock.patch.object(measure.time, "sleep"),
              mock.patch.object(measure, "ctl", return_value={"sync_schema": 2,
                                "sync": {"finished": False, "lying": False}}),
              contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
            pool = mock.Mock()
            pool.map.side_effect = map
            measure.check_sync_nodes(pool, ["node-2"])

    def test_control_deadline_applies_to_the_docker_process(self):
        with mock.patch.object(testbed.subprocess, "run", side_effect=subprocess.TimeoutExpired("docker", 2)) as run:
            self.assertIsNone(testbed.ctl("node-1", "stats", check=False, timeout=2))
            self.assertEqual(run.call_args.kwargs["timeout"], 2)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                testbed.ctl("node-1", "sync", DID, timeout=2)

    def test_inventory_requires_the_expected_image_on_every_container(self):
        names = ["node-1", "node-2"]
        with mock.patch.object(measure, "run", return_value=done("a img\nb img\n")):
            self.assertEqual(measure.sync_instances(names, "img"), ["a", "b"])
        for reply in ("a img\n", "a img\nb old\n"):
            with (mock.patch.object(measure, "run", return_value=done(reply)),
                  contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
                measure.sync_instances(names, "img")

    def test_installation_requires_the_peer_in_the_reported_pass(self):
        bed = FakeTestbed()
        bed.sample = {"origin": {"peer": measure.node_id("node-9").hex(), "pass": 1}}
        (entry,) = self.invalid_run(bed, sync_args())["rounds"]
        self.assertIn("inconsistent", entry["invalid"])

    def test_a_partial_retry_can_finish_without_finding_a_record(self):
        bed = FakeTestbed()
        step = {"neighbours": [measure.node_id("node-1").hex()], "result": {"end": "partial", "taken": 0}}
        bed.sample = {"origin": None, "signing_key": None, "records_held": 0,
                      "sync": {"finished": True, "passes": [step, step]}}
        self.run_sync(bed, sync_args())
        self.assertIn("two passes observed: 1", bed.printed)
        self.assertIn("current 0/1", bed.printed)

    def test_waits_for_the_retry_even_if_the_first_pass_restored_the_record(self):
        for early in (True, False):
            with self.subTest(early=early):
                first = {"neighbours": [measure.node_id("node-2").hex()], "result": {"end": "partial"}}
                second = {"neighbours": [measure.node_id("node-3").hex()], "result": {"end": "complete"}}
                samples = [
                    {"sync_schema": 2, "signing_key": "k1" if early else None, "records_held": int(early),
                     "sync": {"finished": False, "passes": [first]}},
                    {"sync_schema": 2, "signing_key": "k1", "records_held": 2,
                     "sync": {"finished": True, "passes": [first, second]}},
                ]
                with (
                    mock.patch.object(measure, "ctl", side_effect=samples),
                    mock.patch.object(measure.time, "monotonic", side_effect=[0, 1, 93, 94]),
                    mock.patch.object(measure.time, "sleep"),
                ):
                    result = measure.observe_sync("node-4", DID, ["k1"], ["node-2", "node-3"], measure.SYNC_WAIT)
                self.assertEqual(result["refilled_ms"], 1000 if early else 94000)
                self.assertEqual(result["observed_ms"], 94000)
                self.assertEqual(result["records_held"], 2)
                self.assertEqual([p["neighbours"] for p in result["sync"]["passes"]], [["node-2"], ["node-3"]])

    def test_a_short_observation_is_not_a_completed_miss(self):
        bed = FakeTestbed(list_keys=5)
        bed.sample = {"signing_key": None, "records_held": 0,
                      "sync": {"finished": False, "passes": [{"neighbours": [], "result": None}]}}
        result = self.invalid_run(bed, sync_args(wait=0.001, rounds=2))
        self.assertFalse(result["rounds"][0]["sync"]["finished"])
        self.assertEqual(bed.round, 0)
        self.assertIn("deadline", result["rounds"][0]["invalid"])

    def test_a_holder_selected_only_on_retry_is_distinct_from_a_missing_holder(self):
        data = {"current_holders_before": ["node-1", "node-2"], "liars": ["node-2"],
                "victim": "node-1", "sync": {"passes": [{"neighbours": ["node-2"]}]}}
        self.assertEqual(measure.sync_miss(data), "no_observed_holder")
        data["current_holders_before"].append("node-3")
        self.assertEqual(measure.sync_miss(data), "holder_not_selected")
        data["sync"]["passes"].append({"neighbours": ["node-3"]})
        self.assertEqual(measure.sync_miss(data), "holder_selected")

    def test_list_keys_and_network_counts_use_the_same_snapshot(self):
        bed = FakeTestbed(list_keys=145)
        nodes = [f"node-{i}" for i in range(1, CONFIG["nodes"] + 1)]
        replicas = measure.closest(nodes, measure.dht_key(DID), CONFIG["k"])
        victim = next(n for n in replicas if n != "node-1")
        after = snapshot(0)
        after["sent"]["ListKeys"] = {"datagrams": 132, "bytes": 11160}
        bed.snapshots = [{}, {victim: after}]
        (entry,) = self.run_sync(bed, sync_args(counters=True))["rounds"]
        self.assertEqual(entry["list_keys_sent"], 132)
        self.assertEqual(entry["counters"]["sent"]["ListKeys"]["datagrams"], 132)
        self.assertEqual(entry["current_holders_before"], replicas)

    def test_a_round_that_cannot_be_measured_is_recorded(self):
        result = self.invalid_run(FakeTestbed(holders=[0, 3]), sync_args(rounds=2))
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


class SyncRunner(unittest.TestCase):
    def test_dirty_inputs_stop_before_a_clean_build(self):
        with (mock.patch.object(run_s1, "read", return_value=" M testbed/node.rs"),
              contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
            run_s1.revision()

    def test_image_must_match_revision_and_control_schema(self):
        for answers in (["sha256:id old"], ["sha256:id new", "1"]):
            with (mock.patch.object(run_s1, "read", side_effect=answers),
                  contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit)):
                run_s1.verify_image("tag", "new")

    def test_pilot_by_default_and_only_s1_in_both_modes(self):
        for args, tail in [([], ["pilot", "sync"]), (["--full"], ["sync"])]:
            with (tempfile.TemporaryDirectory() as out,
                  mock.patch.object(sys, "argv", ["run_s1.py", out] + args),
                  mock.patch.object(Path, "is_file", return_value=True),
                  mock.patch.object(run_s1, "read", side_effect=["", "new", "", "sha256:id new", "2", "", "new"]),
                  mock.patch.object(run_s1.subprocess, "run") as call):
                run_s1.main()
            build, run = call.call_args_list
            self.assertEqual(build.kwargs["env"]["COMMIT"], "new")
            self.assertEqual(run.kwargs["env"]["IMAGE"], "sha256:id")
            self.assertEqual(run.args[0][2:], tail)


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
                                  profile="lan", cpus=None, data_dir=False, no_sync=False, timeout=1,
                                  background_bootstrap=True, max_concurrent_gets=2,
                                  delay=None, jitter=0, loss=0, log="info")
        text = testbed.generate(args)
        self.assertIn('BACKGROUND_BOOTSTRAP: "1"', text)
        self.assertIn('MAX_CONCURRENT_GETS: "2"', text)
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
        self.assertTrue(config["background_bootstrap"])
        self.assertEqual(config["max_concurrent_gets"], 2)
        self.assertEqual((config["image_id"], config["image_revision"]), ("sha256:feed", "abc123"))

    def test_publish_saves_its_arguments(self):
        with tempfile.TemporaryDirectory() as out:
            result = FakeTestbed().run(out, measure.cmd_publish, publish_args(), "publish")
        self.assertEqual(result["args"]["rounds"], 1)


class LookupMeasurements(unittest.TestCase):
    def test_persistent_publish_reuses_each_stream_and_checks_copies_each_round(self):
        testbed = FakeTestbed(stopped=("node-10",))
        original_ctl = testbed.ctl
        opened = {}
        stages = []

        def open_channel(node, timeout):
            self.assertNotIn(node, opened)
            channel = opened[node] = mock.Mock()

            def call(*command, check=True):
                stages.append((node, command[0]))
                if command == ("info",):
                    return {"name": node}
                if command[0] == "storage":
                    self.assertEqual(command, ("storage", DID))
                return original_ctl(node, *command, check=check)

            channel.call.side_effect = call
            return channel

        with (
            tempfile.TemporaryDirectory() as out,
            mock.patch.object(control, "ControlChannel", side_effect=open_channel),
            mock.patch.object(testbed, "ctl", side_effect=AssertionError("one-shot control used")),
        ):
            result = testbed.run(out, measure.cmd_publish,
                                 publish_args(rounds=2, verify_copies=True, persistent_control=True), "publish")
        self.assertEqual(set(opened), {f"node-{i}" for i in range(1, 10)})
        for channel in opened.values():
            channel.close.assert_called_once()
        self.assertEqual([stage for _, stage in stages[:9]], ["info"] * 9)
        phase = ["new", "publish"] + ["storage"] * 9 + ["get"] * 8 + ["storage"] * 3
        self.assertEqual([stage for _, stage in stages[9:]], phase * 2)
        self.assertEqual(result["absent"], ["node-10"])
        for round_ in result["rounds"]:
            self.assertEqual(len(round_["copy_samples"]), 9)
            self.assertEqual(len(round_["late_copy_samples"]), 3)
            self.assertEqual(round_["reads_found"], 8)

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
        self.assertEqual(copies["node-1"]["outcome"], "empty")
        self.assertEqual(len(copies), CONFIG["nodes"])
        self.assertEqual([copies[f"node-{i}"]["outcome"] for i in range(2, 6)],
                         ["match", "different", "empty", "error"])
        self.assertTrue(all(0 <= s["started_after_reply_ms"] <= s["finished_after_reply_ms"]
                            for s in copies.values()))
        stages = [name for _, name in calls]
        self.assertLess(stages.index("publish"), stages.index("storage"))
        first_read = stages.index("get")
        self.assertEqual(stages[:first_read].count("storage"), CONFIG["nodes"])
        last_read = max(i for i, stage in enumerate(stages) if stage == "get")
        self.assertTrue(all(stage == "storage" for stage in stages[last_read + 1:]))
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


    def test_publish_leaves_out_nodes_that_are_not_running(self):
        testbed = FakeTestbed(stopped=("node-4", "node-7"))
        asked = []
        original_ctl = testbed.ctl

        def ctl(node, *command, check=True):
            asked.append(node)
            return original_ctl(node, *command, check=check)

        with tempfile.TemporaryDirectory() as out, mock.patch.object(testbed, "ctl", side_effect=ctl):
            result = testbed.run(out, measure.cmd_publish, publish_args(verify_copies=True), "publish")
        self.assertEqual(result["absent"], ["node-4", "node-7"])
        self.assertNotIn("node-4", asked)
        self.assertNotIn("node-7", asked)
        (round_,) = result["rounds"]
        self.assertEqual(len(round_["read_samples"]), CONFIG["nodes"] - 3)
        self.assertEqual(len(round_["copy_samples"]), CONFIG["nodes"] - 2)
        self.assertFalse({"node-4", "node-7"} & set(round_["replicas_due"]))

    def test_publish_looks_again_only_at_the_replicas_due_without_a_copy(self):
        testbed = FakeTestbed()
        original_ctl = testbed.ctl
        running = [f"node-{i}" for i in range(1, CONFIG["nodes"] + 1)]
        due = measure.closest(running, measure.dht_key(DID), CONFIG["k"])
        late, looked = due[0], Counter()
        held = {"records": [{"record": {"did": DID, "seq": 0, "signing_key": "k0"}}]}

        def ctl(node, *command, check=True):
            if command[0] == "storage":
                looked[node] += 1
                # One replica due writes its copy late; nodes not due hold none.
                if node in due and (node != late or looked[node] > 1):
                    return held
                return {"records": []}
            return original_ctl(node, *command, check=check)

        with tempfile.TemporaryDirectory() as out, mock.patch.object(testbed, "ctl", side_effect=ctl):
            result = testbed.run(out, measure.cmd_publish, publish_args(verify_copies=True), "publish")
        (round_,) = result["rounds"]
        self.assertEqual(round_["replicas_due"], due)
        self.assertEqual([(s["node"], s["outcome"]) for s in round_["late_copy_samples"]], [(late, "match")])
        self.assertEqual(looked[late], 2)
        self.assertTrue(all(looked[node] == 1 for node in running if node != late))
        self.assertEqual((round_["stored"], round_["already_present"], round_["acknowledged"]), (2, 1, 3))
        self.assertIn("replicas due without a copy right after the reply: 1, in 1 rounds; "
                      "written late (none then, the copy 0 s after the reply): 1", testbed.printed)

    def test_only_a_replica_due_that_held_none_then_holds_it_wrote_late(self):
        testbed = FakeTestbed()
        original_ctl = testbed.ctl
        running = [f"node-{i}" for i in range(1, CONFIG["nodes"] + 1)]
        due = measure.closest(running, measure.dht_key(DID), CONFIG["k"])
        failed, late, replaced = due
        looked = Counter()
        held = {"records": [{"record": {"did": DID, "seq": 0, "signing_key": "k0"}}]}
        other = {"records": [{"record": {"did": DID, "seq": 1, "signing_key": "k0"}}]}

        def ctl(node, *command, check=True):
            if command[0] == "storage":
                looked[node] += 1
                # The three hold it on the second look. On the first, the
                # look at one fails, one holds none, one another record.
                if node in due and looked[node] > 1:
                    return held
                if node == failed:
                    return None
                return other if node == replaced else {"records": []}
            return original_ctl(node, *command, check=check)

        with tempfile.TemporaryDirectory() as out, mock.patch.object(testbed, "ctl", side_effect=ctl):
            result = testbed.run(out, measure.cmd_publish, publish_args(verify_copies=True), "publish")
        (round_,) = result["rounds"]
        self.assertEqual(sorted(measure.looked_again(round_)),
                         [("different", "match"), ("empty", "match"), ("error", "match")])
        self.assertIn("replicas due without a copy right after the reply: 2, in 1 rounds; "
                      "written late (none then, the copy 0 s after the reply): 1", testbed.printed)
        self.assertIn("replicas due whose first look failed, what they held then unknown: 1; "
                      "holding it 0 s after the reply: 1", testbed.printed)


class PersistentControl(unittest.TestCase):
    def test_one_process_serves_multiple_commands_and_eof_stops_the_stream(self):
        program = """
import json, sys
for line in sys.stdin:
    command = line.strip()
    if command == "drop":
        break
    print(json.dumps({"reply": command, "padding": "x" * 80_000}), flush=True)
"""
        popen = subprocess.Popen

        def start(_command, **kwargs):
            return popen([sys.executable, "-c", program], **kwargs)

        with mock.patch.object(control.subprocess, "Popen", side_effect=start) as started:
            channel = control.ControlChannel("node-1", timeout=5)
            try:
                self.assertEqual(channel.call("info")["reply"], "info")
                self.assertEqual(channel.call("get", DID)["reply"], f"get {DID}")
                self.assertIsNone(channel.call("drop", check=False))
                self.assertIsNone(channel.call("info", check=False))
            finally:
                channel.close()
        started.assert_called_once()
        self.assertEqual(started.call_args.args[0][:4], ["docker", "exec", "-i", "tb-node-1"])


def lookup(kind, end, asked, us, cut_short=False):
    return {"kind": kind, "end": end, "cut_short": cut_short, "asked": asked, "us": us}


class Lookups(unittest.TestCase):
    """`lookups` takes every running node's log of lookups and its most
    requests waiting, and sums them up by kind."""

    LOGS = {
        "node-1": {"most_waiting": 7, "waiting": 0, "dropped": 0,
                   "lookups": [lookup("nodes", "nodes", 30, 120_000),
                               lookup("value", "found", 4, 20_000)]},
        "node-2": {"most_waiting": 40, "waiting": 2, "dropped": 3,
                   "lookups": [lookup("value", "incomplete", 184, 10_000_000, cut_short=True),
                               lookup("value", "found", 6, 30_000)]},
        "node-3": None,
    }

    def test_the_summary_is_by_kind_with_the_busiest_node(self):
        result = measure.lookup_summary(self.LOGS)
        self.assertEqual(sorted(result["kinds"]), ["nodes", "value"])
        value = result["kinds"]["value"]
        self.assertEqual(value["lookups"], 3)
        self.assertEqual(value["ends"], {"found": 2, "incomplete": 1})
        self.assertEqual(value["cut_short"], 1)
        self.assertEqual((value["asked"]["median"], value["asked"]["max"]), (6, 184))
        self.assertEqual((value["ms"]["median"], value["ms"]["p99"]), (30.0, 10_000.0))
        self.assertEqual((result["most_waiting"]["max"], result["busiest_node"]), (40, "node-2"))
        self.assertEqual((result["dropped"], result["unread"]), (3, ["node-3"]))

    def run_lookups(self, out, discard):
        calls = []

        def ctl(node, *command, check=True):
            calls.append((node, command))
            return {"lookups": self.LOGS[node]} if self.LOGS.get(node) else None

        with (
            mock.patch.object(measure, "load_config", return_value=CONFIG | {"nodes": 4, "alpha": 3}),
            mock.patch.object(measure, "live_nodes", return_value=["node-1", "node-2", "node-3"]),
            mock.patch.object(measure, "ctl", side_effect=ctl),
            mock.patch.object(measure, "GENERATED", Path(out)),
            contextlib.redirect_stdout(io.StringIO()) as output,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            try:
                measure.cmd_lookups(argparse.Namespace(discard=discard))
            except SystemExit:
                pass
        return sorted(calls), output.getvalue()

    def test_lookups_asks_every_running_node_and_writes_their_logs(self):
        with tempfile.TemporaryDirectory() as out:
            calls, output = self.run_lookups(out, discard=False)
            (written,) = Path(out).glob("lookups-*.json")
            result = json.loads(written.read_text())
        self.assertEqual(calls, [(f"node-{i}", ("lookups",)) for i in (1, 2, 3)])
        self.assertEqual(result["absent"], ["node-4"])
        self.assertEqual(result["logs"]["node-2"]["most_waiting"], 40)
        self.assertEqual(result["summary"]["unread"], ["node-3"])
        self.assertIn("max 40 (node-2)", output)

    def test_discard_writes_nothing_and_names_the_nodes_not_read(self):
        with tempfile.TemporaryDirectory() as out:
            calls, output = self.run_lookups(out, discard=True)
            self.assertEqual(list(Path(out).glob("*.json")), [])
        self.assertEqual(len(calls), 3)
        self.assertIn("unread: node-3", output)


if __name__ == "__main__":
    unittest.main()
