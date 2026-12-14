"""Run only S1 from the current revision. Default to the short pilot."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

sys.dont_write_bytecode = True
from testbed import ROOT, REVISION_LABEL, fail
from s1 import SCHEMA

CAMPAIGN = Path("experiments/2026-12-13-full-campaign")


def read(*command, timeout=30):
    return subprocess.run(command, cwd=ROOT, timeout=timeout, text=True, check=True,
                          stdout=subprocess.PIPE).stdout.strip()


def revision():
    # The campaign builder checks out a commit in a fresh directory.
    # An uncommitted driver and a committed binary cannot be paired safely.
    changed = read("git", "status", "--porcelain", "--", "Cargo.toml", ".dockerignore",
                   "src", "testbed", "scripts", CAMPAIGN / "build.sh", CAMPAIGN / "run_experiments.sh",
                   "experiments/2026-12-04-lookup-bounds/node_checks.py")
    if changed:
        fail(f"S1 sources differ from HEAD. The clean build would omit these changes:\n{changed}")
    return read("git", "rev-parse", "--verify", "HEAD^{commit}")


def verify_image(tag, expected):
    label = '{{.Id}} {{index .Config.Labels "' + REVISION_LABEL + '"}}'
    image_id, _, built = read("docker", "image", "inspect", "--format", label, tag).partition(" ")
    if not image_id or built != expected:
        fail(f"S1 image {tag} has revision {built!r}, expected {expected}")
    schema = read("docker", "run", "--rm", "--network", "none", "--entrypoint",
                  "/app/testbed_node", image_id, "sync-schema")
    if schema != str(SCHEMA):
        fail(f"incompatible S1 image {image_id}, expected schema {SCHEMA}")
    return image_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="new or empty folder for this run")
    parser.add_argument("--full", action="store_true", help="20 rounds per condition (default 2)")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        fail(f"{out} must be a new or empty directory")
    rev = revision()
    if not (ROOT / "Cargo.lock").is_file():
        fail("missing Cargo.lock")
    if read("docker", "ps", "-a", "--filter", "name=tb-", "--format", "{{.Names}}"):
        fail("testbed containers already exist")
    tag = f"auth-kademlia-testbed:full-{rev[:7]}"
    env = dict(os.environ, COMMIT=rev, IMAGE=tag, OUT=str(out), S1_CHECKPOINT_DIR=str(out / "checkpoints"))
    subprocess.run(["bash", CAMPAIGN / "build.sh"], cwd=ROOT, env=env, check=True, timeout=2100)
    image_id = verify_image(tag, rev)
    if revision() != rev:
        fail("HEAD changed during the build")
    # Pin the tested image even if a later build reuses the tag.
    env["IMAGE"] = image_id
    mode = [] if args.full else ["pilot"]
    subprocess.run(["bash", CAMPAIGN / "run_experiments.sh", *mode, "sync"],
                   cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    try:
        main()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        fail(str(exc))
