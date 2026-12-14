#!/usr/bin/env bash
# Every experiment of EXPERIMENTS.md that runs in Docker, again, on one image
# built from one commit, one network at a time: the steps of the ADR 0007
# campaign (experiments/2026-11-26-adr0007/, the results to compare with),
# and the attacks on a replica restarted empty with no node synchronizing at
# start (A1, A4 and A5 with `up --no-sync`), written in
# experiments/2026-11-27-join-and-check/ and not run until now.
#
#   OUT=<new folder> experiments/2026-12-13-full-campaign/run_experiments.sh [pilot] [section...]
#
# Sections, all of them when none is named:
#   compare  E1 to E4 on LAN, WAN Europe, WAN Atlantic, WAN Europe with loss
#   attacks  A1 to A5 and L1, every node synchronizing at start
#   check    A1, A4 and A5 with no node synchronizing at start
#   sync     S1, liars in ListKeys
#   outage   L2 and L3
#   data     D1, every node's records on disk
# `pilot` runs every step with a few rounds, to find a step that fails
# before the campaign.
#
# IMAGE (default auth-kademlia-testbed:full-<COMMIT's first 7 characters>)
# must be built by build.sh from COMMIT (default 7053285): the run checks the
# revision it is labelled with. The host must keep the neighbour table of
# testbed/README.md and a backlog of 65536 (EXPERIMENTS.md, section 19).
#
# Each step writes its output to $OUT/<step>.txt and, for a measurement, the
# data of its rounds to $OUT/<step>.json; each network ends with its nodes'
# log report, $OUT/<network>-logs.txt. The log gives each step's exit code,
# host drops, UDP receive-buffer drops on the nodes, the host's CPU use,
# load and swap. The run stops, leaving the network up, on a failed step, a
# measurement that leaves no data in OUT, host drops, UDP receive-buffer
# drops at a node while no adversary acts, or swap growth of more than
# 1 GiB. While the attacker's container runs, or nodes lie (--liars), the
# drops at the nodes are logged only: what they cause is part of what is
# measured. Nodes that lie make an empty replica fetch up to k - 1 records
# at once, whose answers can overflow its socket (README.md). An error or a panic in a node's log is
# marked in the log and does not stop the run.
set -u
cd "$(dirname "$0")/../.." || exit 1
CHECKS=experiments/2026-12-04-lookup-bounds/node_checks.py
[ -n "${OUT:-}" ] || { echo "OUT is not set: name a new folder for this run" >&2; exit 1; }
[ -z "$(ls -A "$OUT" 2>/dev/null)" ] || { echo "$OUT is not empty: name a new folder for this run" >&2; exit 1; }
COMMIT=${COMMIT:-7053285}
REVISION=$(git rev-parse --verify "$COMMIT^{commit}") || exit 1
IMAGE=${IMAGE:-auth-kademlia-testbed:full-${REVISION:0:7}}
PILOT=0
if [ "${1:-}" = pilot ]; then PILOT=1; shift; fi
SECTIONS=${*:-compare attacks check sync outage data}
for section in $SECTIONS; do
    case $section in
        compare | attacks | check | sync | outage | data) ;;
        *) echo "no section $section: compare, attacks, check, sync, outage or data" >&2; exit 2 ;;
    esac
done
if [ "$PILOT" -eq 1 ]; then
    R=2 R_LOSS=4 R_COUNTERS=2 CHURN_SECS=60 OUTAGE_ROUNDS=1
    OUTAGE_LOST="4 16" READS_LOST="8 20" DATA_LOST="4 20"
else
    R=20 R_LOSS=40 R_COUNTERS=10 CHURN_SECS=600 OUTAGE_ROUNDS=5
    OUTAGE_LOST="4 7 8 12 16" READS_LOST="8 12 16 20" DATA_LOST="4 8 12 16 20"
fi
docker_query() {
    python3 -I -c 'import subprocess, sys
sys.exit(subprocess.run(["docker", *sys.argv[1:]], timeout=30).returncode)' "$@"
}
containers=$(docker_query ps -a --filter name=tb- --format '{{.Names}}') || exit 1
if [ -n "$containers" ]; then
    echo "testbed containers are already there: take that network down first" >&2
    exit 1
fi
mkdir -p "$OUT"
LOG="$OUT/runner.log"

drops() {
    python3 -I -c "print(sum(int(line.split()[1], 16) for line in open('/proc/net/softnet_stat')))"
}

# udp_drops <before> <after>: the increase of RcvbufErrors over the nodes
# present in both, the node with the most and its increase. Sum the
# increases only: a node restarted between the two starts from zero.
udp_drops() {
    python3 -I -c '
import json
import sys

before, after = map(json.loads, sys.argv[1:3])
increases = {
    node: max(0, after[node]["RcvbufErrors"] - before[node]["RcvbufErrors"])
    for node in sorted(before.keys() & after.keys())
}
worst = max(increases, key=increases.get) if increases else "-"
peak = increases.get(worst, 0)
print(sum(increases.values()), worst if peak else "-", peak)
' "$1" "$2"
}

# The host's CPU time, busy and total, in clock ticks.
cpu_ticks() {
    awk '/^cpu /{busy = $2 + $3 + $4 + $7 + $8 + $9; print busy, busy + $5 + $6}' /proc/stat
}

swap_used_mib() {
    awk '/^SwapTotal/{t = $2} /^SwapFree/{f = $2} END{print int((t - f) / 1024)}' /proc/meminfo
}
SWAP_START=$(swap_used_mib)

stop_run() {
    echo "=== $(date '+%F %T') stopped: $*; the network is left up" | tee -a "$LOG"
    exit 1
}

check_host() {
    local want="4096 16384 32768 65536" have
    have=$(sysctl -n net.ipv4.neigh.default.gc_thresh1 net.ipv4.neigh.default.gc_thresh2 \
        net.ipv4.neigh.default.gc_thresh3 net.core.netdev_max_backlog | tr '\n' ' ')
    [ "$have" = "$want " ] || stop_run "the host's gc_thresh1/2/3 and netdev_max_backlog are $have, not $want"
}

ATTACKING=0
step() {
    local name=$1
    shift
    local before after rc details copied=1 ticks0 ticks1 busy swap
    local udp_before udp_after udp_delta udp_total=0 udp_node=- udp_peak=0 udp_log=
    udp_before=$(python3 -I "$CHECKS" udp) || stop_run "cannot read UDP counters before $name"
    before=$(drops)
    ticks0=$(cpu_ticks)
    echo "=== $(date '+%F %T') $name: $*" | tee -a "$LOG"
    "$@" >"$OUT/$name.txt" 2>&1
    rc=$?
    after=$(drops)
    ticks1=$(cpu_ticks)
    udp_after=$(python3 -I "$CHECKS" udp) || stop_run "cannot read UDP counters after $name"
    if [ "$udp_before" != '{}' ] && [ "$udp_after" != '{}' ]; then
        udp_delta=$(udp_drops "$udp_before" "$udp_after") || stop_run "cannot compare UDP counters for $name"
        read -r udp_total udp_node udp_peak <<<"$udp_delta"
        udp_log=", UDP RcvbufErrors +$udp_total (max $udp_node +$udp_peak)"
        [ "$ATTACKING" -eq 1 ] && udp_log="$udp_log under attack"
    fi
    busy=$(echo "$ticks0 $ticks1" | awk '{t = $4 - $2; print (t > 0 ? int(100 * ($3 - $1) / t) : 0)}')
    swap=$(swap_used_mib)
    # measure.py and attack.py name the file of their rounds last.
    details=$(sed -n 's/^ *details: //p' "$OUT/$name.txt" | tail -n 1)
    [ -z "$details" ] || cp "$details" "$OUT/$name.json" || copied=0
    echo "=== $(date '+%F %T') $name: exit $rc, host drops $((after - before))$udp_log, host CPU ${busy}%," \
        "load $(cut -d' ' -f1-3 /proc/loadavg), swap ${swap} MiB" | tee -a "$LOG"
    [ "$rc" -eq 0 ] || stop_run "$name exited with $rc"
    [ "$copied" -eq 1 ] || stop_run "cannot copy $details, the data of $name, to $OUT"
    [ $((after - before)) -eq 0 ] || stop_run "the host dropped $((after - before)) datagrams during $name"
    [ "$ATTACKING" -eq 1 ] || [ "$udp_total" -eq 0 ] \
        || stop_run "UDP receive buffers dropped $udp_total datagrams during $name (max $udp_node +$udp_peak)"
    [ $((swap - SWAP_START)) -le 1024 ] || stop_run "the swap grew by $((swap - SWAP_START)) MiB"
}

# measure <step> <command...>: a step whose data must reach OUT. Once the
# network is down, the data of a measurement whose file is missing is lost.
measure() {
    step "$@"
    [ -s "$OUT/$1.json" ] || stop_run "$1 left no data in $OUT"
}

attack_start() { # <step> <options of attack.py start>
    local name=$1
    shift
    ATTACKING=1
    step "$name" testbed/attack.py start "$@"
}

attack_stop() { # <step>
    step "$1" testbed/attack.py stop
    ATTACKING=0
}

lying() { # <liars> <step> <command...>: a measurement with that many liars
    local liars=$1
    shift
    [ "$liars" -eq 0 ] || ATTACKING=1
    measure "$@"
    ATTACKING=0
}

up() { # <network> <profile> <nodes> <k> <loss> [options of testbed.py up]
    local name=$1 profile=$2 nodes=$3 k=$4 loss=$5
    shift 5
    check_host
    step "$name-up" testbed/testbed.py up --nodes "$nodes" --k "$k" --alpha 3 --profile "$profile" \
        --loss "$loss" --image "$IMAGE" --no-build "$@"
}

# down <network>: every node's log, crashed nodes included, then down.
down() {
    local report="$OUT/$1-logs.txt"
    if python3 -I "$CHECKS" logs >"$report" 2>&1; then
        echo "=== $(date '+%F %T') $1-logs: no error or panic" | tee -a "$LOG"
    else
        echo "=== $(date '+%F %T') $1-logs: an error, a panic or a log not read, in $report" | tee -a "$LOG"
    fi
    step "$1-down" testbed/testbed.py down
}

compare() { # 127 nodes, k = 20: E1 to E4
    local case profile loss rounds p
    for case in lan:0:$R wan-eu:0:$R wan-atlantic:0:$R wan-eu:0.5:$R_LOSS; do
        IFS=: read -r profile loss rounds <<<"$case"
        p="compare-$profile"
        [ "$loss" != 0 ] && p="$p-loss$loss"
        up "$p" "$profile" 127 20 "$loss"
        measure "$p-e1" testbed/measure.py publish --rounds "$rounds"
        measure "$p-update" testbed/measure.py update --rounds "$R" --restart 1
        if [ "$profile" != wan-atlantic ]; then
            measure "$p-e2" testbed/measure.py publish --rounds "$rounds" --watchers 0 --counters
        fi
        measure "$p-update-counters" testbed/measure.py update --rounds "$R_COUNTERS" --restart 1 --counters
        down "$p"
    done
}

# A1 to A3 on one network, at the prefix p: the race and the burst, the
# restart without and with a persistent attacker, the successor.
restarted_replica() { # <network> [race only]
    local p=$1 race_only=${2:-}
    attack_start "$p-race-start" --mode race
    measure "$p-race" testbed/attack.py race --rounds "$R"
    attack_stop "$p-race-stop"
    [ -n "$race_only" ] && return
    attack_start "$p-burst-start" --mode burst
    measure "$p-burst" testbed/attack.py race --rounds "$R"
    attack_stop "$p-burst-stop"
    measure "$p-restart-control" testbed/attack.py restart --rounds "$R"
    attack_start "$p-persist-start" --mode persist
    measure "$p-persist" testbed/attack.py restart --rounds "$R"
    attack_stop "$p-persist-stop"
    attack_start "$p-successor-start" --mode successor
    measure "$p-successor" testbed/attack.py restart --rounds "$R" --no-crash
    attack_stop "$p-successor-stop"
}

# A4 and A5 at the prefix p: liars in FindHash, the counts of the ADR 0005
# runs (12 and 13 were below and at its quorum) and 18, every replica but
# the one restarted and the owner; then spoofed answers under guessed ids,
# and the control under observed ids.
liars_and_spoof() { # <network>
    local p=$1 liars ids
    for liars in 0 1 12 13 18; do
        lying "$liars" "$p-liars$liars" testbed/measure.py update --rounds "$R" --restart 1 --counters --liars "$liars"
    done
    for ids in guessed observed; do
        attack_start "$p-spoof-$ids-start" --mode spoof --spoof-ids "$ids"
        measure "$p-spoof-$ids" testbed/measure.py update --rounds "$R" --restart 1 --counters
        attack_stop "$p-spoof-$ids-stop"
    done
}

attacks() { # A1 to A5 and L1, every node synchronizing at start
    local profile p liars
    for profile in lan wan-eu wan-atlantic; do # 10 nodes, k = 3
        p="attacks-k3-$profile"
        up "$p" "$profile" 10 3 0
        if [ "$profile" = wan-eu ]; then restarted_replica "$p"; else restarted_replica "$p" race; fi
        down "$p"
    done
    p=attacks-k20-wan-eu # 127 nodes, k = 20
    up "$p" wan-eu 127 20 0
    restarted_replica "$p"
    liars_and_spoof "$p"
    for liars in 0 1 13; do # copies over time with churn
        lying "$liars" "$p-churn-liars$liars" testbed/measure.py churn --duration "$CHURN_SECS" --liars "$liars"
    done
    down "$p"
}

check() { # A1, A4 and A5 with no node synchronizing at start: the replica
    # restarted empty is still empty when the rotation and the attack reach
    # it, and its check of a later position runs under them.
    local profile p
    for profile in lan wan-eu wan-atlantic; do # 10 nodes, k = 3: A1
        p="check-k3-$profile"
        up "$p" "$profile" 10 3 0 --no-sync
        attack_start "$p-race-start" --mode race
        measure "$p-race" testbed/attack.py race --rounds "$R"
        attack_stop "$p-race-stop"
        if [ "$profile" = wan-eu ]; then
            attack_start "$p-burst-start" --mode burst
            measure "$p-burst" testbed/attack.py race --rounds "$R"
            attack_stop "$p-burst-stop"
        fi
        down "$p"
    done
    p=check-k20-wan-eu # 127 nodes, k = 20: A1, A4, A5
    up "$p" wan-eu 127 20 0 --no-sync
    attack_start "$p-race-start" --mode race
    measure "$p-race" testbed/attack.py race --rounds "$R"
    attack_stop "$p-race-stop"
    attack_start "$p-burst-start" --mode burst
    measure "$p-burst" testbed/attack.py race --rounds "$R"
    attack_stop "$p-burst-stop"
    liars_and_spoof "$p"
    down "$p"
}

sync_liars() { # S1: a replica restarted empty with no rotation after it,
    # and the nodes closest to it lying in ListKeys: none, one, some, half
    # of those it asks, all but the k-th.
    local p=sync-wan-eu liars
    up "$p" wan-eu 127 20 0
    for liars in 0 1 5 10 19; do
        lying "$liars" "$p-liars$liars" testbed/measure.py sync --rounds "$R" --liars "$liars" --counters
    done
    down "$p"
    # 10 nodes, k = 3: the node asks the 10 closest it knows, all the others
    # here, beyond the 3 a lookup returns; with 2 liars they may be the only
    # other replicas.
    p=sync-k3-wan-eu
    up "$p" wan-eu 10 3 0
    for liars in 0 2; do
        lying "$liars" "$p-liars$liars" testbed/measure.py sync --rounds "$R" --liars "$liars" --counters
    done
    down "$p"
}

outage() { # L2 and L3
    local p=outage-wan-eu
    up "$p" wan-eu 127 20 0
    # shellcheck disable=SC2086 # one argument per count
    measure "$p-outage" testbed/measure.py outage --lost $OUTAGE_LOST --rounds "$OUTAGE_ROUNDS" --owner-returns
    down "$p"
    # 3 more nodes stay out of the network and join it at the worst moment
    # of each round.
    p=reads-wan-eu
    up "$p" wan-eu 130 20 0
    attack_start "$p-attacker-start" --mode persist --period 1000 --did-ttl 60
    # shellcheck disable=SC2086 # one argument per count
    measure "$p-outage-reads" testbed/measure.py outage --lost $READS_LOST --rounds "$OUTAGE_ROUNDS" --reads \
        --joiners 3 --owner-returns
    step "$p-attacker-log" testbed/attack.py logs
    attack_stop "$p-attacker-stop"
    down "$p"
}

data_dir() { # D1: the crashes of A2, E4, L1 and L2 with every node's
    # records on disk.
    local p=data-wan-eu
    up "$p" wan-eu 127 20 0 --data-dir
    measure "$p-restart-control" testbed/attack.py restart --rounds "$R"
    attack_start "$p-persist-start" --mode persist
    measure "$p-persist" testbed/attack.py restart --rounds "$R"
    attack_stop "$p-persist-stop"
    measure "$p-update" testbed/measure.py update --rounds "$R" --restart 1
    measure "$p-churn" testbed/measure.py churn --duration "$CHURN_SECS" --liars 0
    # shellcheck disable=SC2086 # one argument per count
    measure "$p-outage" testbed/measure.py outage --lost $DATA_LOST --rounds "$OUTAGE_ROUNDS" --owner-returns
    down "$p"
}

echo "=== $(date '+%F %T') start ($([ "$PILOT" -eq 1 ] && echo "pilot: ")$SECTIONS) on $IMAGE," \
    "swap ${SWAP_START} MiB" | tee -a "$LOG"
provenance=$(docker_query image inspect --format \
    '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$IMAGE") \
    || stop_run "no image $IMAGE"
echo "=== $IMAGE $provenance" | tee -a "$LOG"
[ "${provenance#* }" = "$REVISION" ] || stop_run "$IMAGE is not labelled $REVISION"
# The commit of the drivers (testbed/), -dirty when they differ from it.
echo "=== testbed/ at $(git rev-parse HEAD)$([ -n "$(git status --porcelain -- testbed)" ] && echo -dirty)" \
    | tee -a "$LOG"
free -m | sed -n 2,3p >>"$LOG"
for section in $SECTIONS; do
    case $section in
        compare) compare ;;
        attacks) attacks ;;
        check) check ;;
        sync) sync_liars ;;
        outage) outage ;;
        data) data_dir ;;
    esac
done
echo "=== $(date '+%F %T') done" | tee -a "$LOG"
