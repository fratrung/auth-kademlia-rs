#!/usr/bin/env bash
# Build the campaign's image from a clean clone of one commit (COMMIT,
# default 7053285), with the Cargo.lock of this working tree, which is not
# tracked: auth-kademlia-testbed:full-<the commit's first 7 characters>,
# labelled with the commit by testbed.py build. The clone's files are new,
# so the shared Cargo cache of the Dockerfile cannot reuse a binary built
# from another revision. Prints the SHA-256 of the lock and of the two
# binaries in the image.
#
#   bash experiments/2026-12-13-full-campaign/build.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
COMMIT=${COMMIT:-7053285}
revision=$(git rev-parse --verify "$COMMIT^{commit}")
image=auth-kademlia-testbed:full-${revision:0:7}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --quiet --no-checkout . "$work/src"
git -C "$work/src" checkout --quiet "$revision"
cp Cargo.lock "$work/src/Cargo.lock"
testbed/testbed.py build --tag "$image" --context "$work/src"
docker_query() {
    python3 -I -c 'import subprocess, sys
sys.exit(subprocess.run(["docker", *sys.argv[1:]], timeout=30).returncode)' "$@"
}
label=$(docker_query image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
[[ $label == "$revision" ]] || { echo "$image is labelled $label, not $revision" >&2; exit 1; }
sha256sum Cargo.lock
docker_query run --rm --network none --entrypoint sha256sum "$image" /app/testbed_node /app/testbed_attacker
