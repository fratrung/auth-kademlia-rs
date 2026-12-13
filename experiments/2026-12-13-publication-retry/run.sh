#!/usr/bin/env bash
# Compare the parent and child in ADR 0012 with the same K1 driver.
set -eu
cd "$(dirname "$0")/../.."
export IMAGE_BEFORE=auth-kademlia-testbed:retry-6d4d965
export IMAGE_NOW=auth-kademlia-testbed:retry-1ccb034
export PUBLISH_COUNTERS=1 NODES=127 CRASHED=27 SETTLE=30 KILL_WAIT=10 EXPECTED_BACKLOG=65536
export CONFIGS="k20a3 k25a5" ROUNDS=100
case ${1:-} in
    pilot) CONFIGS=k20a3; ROUNDS=20; set -- crash ;;
    full) set -- lan wan loss crash cpu ;;
    *) echo "Usage: OUT=<new directory> bash $0 pilot|full" >&2; exit 2 ;;
esac
existing=$(docker ps -a --filter label=com.docker.compose.project=aktestbed --format '{{.Names}}')
names=$(docker ps -a --filter name=tb- --format '{{.Names}}')
if [[ -n $existing || -n $names ]]; then
    echo "Existing testbed containers found. Leaving them untouched." >&2
    exit 1
fi
check_image() {
    local image=$1 revision=$2 label
    label=$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.revision"}}' "$image")
    [[ $label == "$(git rev-parse "$revision")" ]] || { echo "Wrong image revision for $image" >&2; exit 1; }
    docker run --rm --network none --entrypoint sha256sum "$image" /app/testbed_node
}
before=$(check_image "$IMAGE_BEFORE" 6d4d965)
now=$(check_image "$IMAGE_NOW" 1ccb034)
[[ $before != "$now" ]] || { echo "Identical node binaries" >&2; exit 1; }
echo "$IMAGE_BEFORE $before"
echo "$IMAGE_NOW $now"
exec bash experiments/2026-12-04-lookup-bounds/run_experiments.sh "$@"
