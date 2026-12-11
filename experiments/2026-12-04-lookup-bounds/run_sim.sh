#!/usr/bin/env bash
# The requests an honest lookup sends, and how long it takes, in virtual
# time (lookup_sim.rs), before and after lookups without rounds: 554c71b,
# whose lookups ask in rounds within both bounds, and the commit given
# (default HEAD). No Docker and no network: the simulation is built from a
# copy of the repository at each commit, with the same seed, so both meet
# the same networks, targets and delays.
#
#   OUT=<new folder> \
#       experiments/2026-12-04-lookup-bounds/run_sim.sh <work dir> [commit]
#
# The work directory, outside the repository, holds the copies and their
# builds (about 2 GB each). The results and the log go to OUT, a folder
# that does not exist or is empty: the script will not write over another
# run, such as the one kept next to it.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
work=${1:?a work directory outside the repository}
out=${OUT:-}
[ -n "$out" ] || { echo "OUT is not set: name a new folder for the results" >&2; exit 1; }
[ -z "$(ls -A "$out" 2>/dev/null)" ] || { echo "$out is not empty: name a new folder for the results" >&2; exit 1; }
mkdir -p "$work" "$out"
work=$(cd "$work" && pwd)
out=$(cd "$out" && pwd)
log=$out/sim-runner.log
: > "$log"

BEFORE=554c71b
NOW=$(git -C "$repo" rev-parse --short "${2:-HEAD}")
SEED=${SEED:-1}
LOOKUPS=${LOOKUPS:-1000}
SIZES=${SIZES:-100 300 1000 3000 10000}
JOBS=${JOBS:-8}

step() {
    local name=$1
    shift
    echo "$(date -Is) start $name" >> "$log"
    "$@"
    echo "$(date -Is) end $name" >> "$log"
}

# build <commit> [cfg]: the simulation built from the commit, with `--cfg
# <cfg>` for its own code only, copied to $work/lookup_sim-<commit>.
build() {
    local commit=$1 cfg=${2:-}
    local src=$work/src-$commit
    if [ ! -d "$src" ]; then
        mkdir -p "$src"
        git -C "$repo" archive "$commit" | tar -x -C "$src"
    fi
    mkdir -p "$src/examples"
    cp "$here/lookup_sim.rs" "$src/examples/"
    (cd "$src" && CARGO_TARGET_DIR="$work/target-$commit" cargo rustc --release --quiet \
        -j "$JOBS" --example lookup_sim -- ${cfg:+--cfg "$cfg"})
    cp "$work/target-$commit/release/examples/lookup_sim" "$work/lookup_sim-$commit"
}

# run <commit>: one JSON line per case and kind of lookup.
run() {
    local commit=$1
    # shellcheck disable=SC2086 # the sizes are separate arguments
    "$work/lookup_sim-$commit" "$commit" "$SEED" "$LOOKUPS" $SIZES \
        > "$out/sim-$commit.jsonl" 2> "$out/sim-$commit.txt"
}

step "build $BEFORE" build "$BEFORE" lookup_sim_rounds
step "build $NOW" build "$NOW"
step "sim $BEFORE" run "$BEFORE"
step "sim $NOW" run "$NOW"
