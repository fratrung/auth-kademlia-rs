#!/usr/bin/env bash
# Two follow-ups of the ADR 0007 campaign (experiments/2026-11-26-adr0007/),
# on one image, one network at a time:
# - sync: the synchronization of a replica restarted empty, with nodes around
#   it lying in ListKeys, again, now that a join ends with a lookup in each
#   bucket further away than the node's closest neighbour (S1);
# - check: the attacks on a replica restarted empty of A1, A4 and A5 with no
#   node synchronizing at start (`up --no-sync`), so that the replica is
#   still empty when the rotation and the attack reach it, and its check of
#   a later position runs under them, as in the ADR 0006 runs, on the check
#   that fetches each claimed record as soon as it is claimed.
# Each step writes its output to $OUT/<step>.txt, the data of its rounds to
# $OUT/<step>.json, and the host's dropped datagrams to the log.
set -u
# Run from anywhere: the repository root is two levels up from this file.
cd "$(dirname "$0")/../.." || exit 1
OUT=testbed/.generated/join-runs
mkdir -p "$OUT"
LOG="$OUT/runner.log"
IMAGE=${IMAGE:-auth-kademlia-testbed:join}
ONLY=${1:-all}   # all, sync or check

drops() {
    python3 -I -c "print(sum(int(line.split()[1], 16) for line in open('/proc/net/softnet_stat')))"
}

step() {
    local name=$1
    shift
    local before after rc details
    before=$(drops)
    echo "=== $(date '+%F %T') $name: $*" | tee -a "$LOG"
    "$@" >"$OUT/$name.txt" 2>&1
    rc=$?
    after=$(drops)
    # measure.py and attack.py name the file of their rounds last.
    details=$(sed -n 's/^ *details: //p' "$OUT/$name.txt" | tail -n 1)
    [ -n "$details" ] && [ -f "$details" ] && cp "$details" "$OUT/$name.json"
    echo "=== $(date '+%F %T') $name: exit $rc, host drops $((after - before))" | tee -a "$LOG"
}

up() { # profile nodes k [options of testbed.py up]
    local profile=$1 nodes=$2 k=$3
    shift 3
    testbed/testbed.py up --nodes "$nodes" --k "$k" --alpha 3 --profile "$profile" --image "$IMAGE" --no-build "$@"
}

sync_liars() { # as S1 of the ADR 0007 campaign
    local p=sync-wan-eu
    step "$p-up" up wan-eu 127 20
    for liars in 0 1 5 10 19; do
        step "$p-liars$liars" testbed/measure.py sync --rounds 20 --liars "$liars" --counters
    done
    step "$p-down" testbed/testbed.py down
    local q=sync-k3-wan-eu
    step "$q-up" up wan-eu 10 3
    for liars in 0 2; do
        step "$q-liars$liars" testbed/measure.py sync --rounds 20 --liars "$liars" --counters
    done
    step "$q-down" testbed/testbed.py down
}

check_small() { # 10 nodes, k = 3, no synchronization: A1
    for profile in lan wan-eu wan-atlantic; do
        local p="nosync-k3-$profile"
        step "$p-up" up "$profile" 10 3 --no-sync
        step "$p-race-start" testbed/attack.py start --mode race
        step "$p-race" testbed/attack.py race --rounds 20
        step "$p-race-stop" testbed/attack.py stop
        if [ "$profile" = wan-eu ]; then
            step "$p-burst-start" testbed/attack.py start --mode burst
            step "$p-burst" testbed/attack.py race --rounds 20
            step "$p-burst-stop" testbed/attack.py stop
        fi
        step "$p-down" testbed/testbed.py down
    done
}

check_large() { # 127 nodes, k = 20, WAN Europe, no synchronization: A1, A4, A5
    local p=nosync-k20-wan-eu
    step "$p-up" up wan-eu 127 20 --no-sync
    step "$p-race-start" testbed/attack.py start --mode race
    step "$p-race" testbed/attack.py race --rounds 20
    step "$p-race-stop" testbed/attack.py stop
    step "$p-burst-start" testbed/attack.py start --mode burst
    step "$p-burst" testbed/attack.py race --rounds 20
    step "$p-burst-stop" testbed/attack.py stop
    # Liars in FindHash, as in the ADR 0006 runs.
    for liars in 0 1 12 13 18; do
        step "$p-liars$liars" testbed/measure.py update --rounds 20 --restart 1 --counters --liars "$liars"
    done
    # Spoofed answers: under guessed ids, then the control under observed ids.
    for ids in guessed observed; do
        step "$p-spoof-$ids-start" testbed/attack.py start --mode spoof --spoof-ids "$ids"
        step "$p-spoof-$ids" testbed/measure.py update --rounds 20 --restart 1 --counters
        step "$p-spoof-$ids-stop" testbed/attack.py stop
    done
    step "$p-down" testbed/testbed.py down
}

echo "=== $(date '+%F %T') start ($ONLY) on $IMAGE" | tee -a "$LOG"
case "$ONLY" in all | sync) sync_liars ;; esac
case "$ONLY" in all | check) check_small; check_large ;; esac
echo "=== $(date '+%F %T') done" | tee -a "$LOG"
