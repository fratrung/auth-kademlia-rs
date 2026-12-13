#!/usr/bin/env bash
# Lookups without rounds (today's code) against lookups in rounds (554c71b,
# with both bounds of a lookup and the storage fix), on the Docker testbed:
# 127 nodes, k = 20 with alpha = 3 and k = 25 with alpha = 5, under five
# conditions, one factor changed at a time:
#   lan    LAN
#   wan    WAN Europe
#   loss   WAN Europe, 0.5% loss
#   crash  as loss, with 27 nodes crashed (no Leave) once the network has
#          formed, the same 27 on every network, KILL_WAIT seconds before
#          the first publication
#   cpu    as crash, with every container limited to 0.5 CPU
# Each network: SETTLE seconds once formed; ROUNDS publications by node-1,
# one after the other; after each, every other node looks for the new DID
# in its storage, then reads it, through one control stream per node opened
# before the first publication (measure.py publish --verify-copies
# --persistent-control: a docker exec per command and node kept the host's
# 16 cores busy); then node-10 reads the DIDs as a gateway, 16 then 64
# reads at once. Before each of the
# three parts every node's log of lookups starts again, and after it every
# node's log is taken (measure.py lookups). The two versions of each
# condition and configuration run one after the other, in alternating
# order.
#
#   OUT=<new folder> \
#       experiments/2026-12-04-lookup-bounds/run_experiments.sh [condition...]
#
# The images IMAGE_BEFORE and IMAGE_NOW must exist (README.md, Images).
# OUT must name a folder that does not exist or is empty: the script will
# not write over another run, such as the campaign's data in testbed/.
# NODES, CRASHED (the nodes that crash), CONFIGS, ROUNDS, SETTLE and
# KILL_WAIT can be set from the environment, for a short trial.
# Set PUBLISH_COUNTERS=1 for the paired retry measurements (ADR 0012).
# Leave it unset to reproduce K1 without sampling publication traffic.
# Each step writes its output to $OUT/<step>.txt and, for a measurement,
# its data to $OUT/<step>.json. The log gives each step's exit code, host
# drops, UDP receive-buffer drops on nodes present before and after the
# step, the worst affected node, the host's CPU use and load, and the swap.
# The run stops, leaving the network up, on host or UDP receive-buffer
# drops, a failed step, a measurement that leaves no data in OUT, a
# gateway read that does not find its DID, an error or panic in a node's
# log or a log Docker cannot give, or swap growth of more than 1 GiB since
# the start. In the gateway's reads, the gateway's own UDP receive-buffer
# drops are logged and do not stop the run: 16 or 64 reads at once can
# overflow its socket on one machine, the limit of DESIGN.md, section 13,
# which these reads measure. A drop at any other node still stops it.
set -u
cd "$(dirname "$0")/../.." || exit 1
HERE=experiments/2026-12-04-lookup-bounds
# Each step rewrites its files in OUT and the log grows: in a folder that
# already holds a run, the two would mix.
[ -n "${OUT:-}" ] || { echo "OUT is not set: name a new folder for this run" >&2; exit 1; }
[ -z "$(ls -A "$OUT" 2>/dev/null)" ] || { echo "$OUT is not empty: name a new folder for this run" >&2; exit 1; }
mkdir -p "$OUT"
LOG="$OUT/runner.log"
IMAGE_BEFORE=${IMAGE_BEFORE:-auth-kademlia-testbed:lookups-before-routing}
IMAGE_NOW=${IMAGE_NOW:-auth-kademlia-testbed:lookups-now-routing}
NODES=${NODES:-127}
CRASHED=${CRASHED:-27}
CONFIGS=${CONFIGS:-k20a3 k25a5}
ROUNDS=${ROUNDS:-100}
SETTLE=${SETTLE:-30}
KILL_WAIT=${KILL_WAIT:-10}
CONDITIONS=${*:-lan wan loss crash cpu}
# The CRASHED nodes that crash: neither a seed (node-1 to node-3), which is
# also the owner, nor the gateway (node-10). Drawn once with a fixed seed.
GATEWAY=node-10
KILLED=$(python3 -I -c "
import random
nodes = [f'node-{i}' for i in range(4, $NODES + 1) if f'node-{i}' != '$GATEWAY']
print(' '.join(sorted(random.Random(20261204).sample(nodes, $CRASHED), key=lambda n: int(n[5:]))))")

drops() {
    python3 -I -c "print(sum(int(line.split()[1], 16) for line in open('/proc/net/softnet_stat')))"
}

# udp_drops <before> <after> [allowed container]: the increase of
# RcvbufErrors over the nodes present in both, the node with the most and
# its increase, and the increase over every node but the allowed one. Sum
# the increases only: a counter reset must not cancel another node's drops.
udp_drops() {
    python3 -I -c '
import json
import sys

before, after = map(json.loads, sys.argv[1:3])
allowed = sys.argv[3]
increases = {
    node: max(0, after[node]["RcvbufErrors"] - before[node]["RcvbufErrors"])
    for node in sorted(before.keys() & after.keys())
}
if increases:
    worst = max(increases, key=increases.get)
    peak = increases[worst]
    others = sum(n for node, n in increases.items() if node != allowed)
    print(sum(increases.values()), worst if peak else "-", peak, others)
' "$1" "$2" "${3:-}"
}

# The reads of a gateway measurement that did not find their DID; fails
# when the file holds no read.
gateway_missed() {
    python3 -I -c '
import json
import sys

reads = json.load(open(sys.argv[1]))["reads"]
if not reads:
    sys.exit("no reads")
print(sum(read["outcome"] != "found" for read in reads))
' "$1"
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

step() {
    local name=$1
    shift
    local before after rc details copied=1 ticks0 ticks1 busy swap
    local udp_before udp_after udp_delta udp_total=0 udp_node udp_peak udp_others=0 udp_log= allowed=
    # The gateway's reads overflow its own socket: that is what they measure.
    [[ $name =~ -gateway[0-9]+$ ]] && allowed=tb-$GATEWAY
    udp_before=$(python3 -I "$HERE/node_checks.py" udp) || stop_run "cannot read UDP counters before $name"
    before=$(drops)
    ticks0=$(cpu_ticks)
    echo "=== $(date '+%F %T') $name: $*" | tee -a "$LOG"
    "$@" >"$OUT/$name.txt" 2>&1
    rc=$?
    after=$(drops)
    ticks1=$(cpu_ticks)
    udp_after=$(python3 -I "$HERE/node_checks.py" udp) || stop_run "cannot read UDP counters after $name"
    if [ "$udp_before" != '{}' ] && [ "$udp_after" != '{}' ]; then
        udp_delta=$(udp_drops "$udp_before" "$udp_after" "$allowed") \
            || stop_run "cannot compare UDP counters for $name"
        if [ -n "$udp_delta" ]; then
            read -r udp_total udp_node udp_peak udp_others <<< "$udp_delta"
            udp_log=", UDP RcvbufErrors +$udp_total (max $udp_node +$udp_peak)"
        fi
    fi
    busy=$(echo "$ticks0 $ticks1" | awk '{t = $4 - $2; print (t > 0 ? int(100 * ($3 - $1) / t) : 0)}')
    swap=$(swap_used_mib)
    # measure.py names the file of its data last.
    details=$(sed -n 's/^ *details: //p' "$OUT/$name.txt" | tail -n 1)
    [ -z "$details" ] || cp "$details" "$OUT/$name.json" || copied=0
    echo "=== $(date '+%F %T') $name: exit $rc, host drops $((after - before))$udp_log, host CPU ${busy}%," \
        "load $(cut -d' ' -f1-3 /proc/loadavg), swap ${swap} MiB" | tee -a "$LOG"
    [ "$rc" -eq 0 ] || stop_run "$name exited with $rc"
    [ "$copied" -eq 1 ] || stop_run "cannot copy $details, the data of $name, to $OUT"
    [ $((after - before)) -eq 0 ] || stop_run "the host dropped $((after - before)) datagrams during $name"
    [ "$udp_others" -eq 0 ] || stop_run "UDP receive buffers dropped $udp_others datagrams${allowed:+ outside $allowed}" \
        "during $name (max $udp_node +$udp_peak)"
    [ $((swap - SWAP_START)) -le 1024 ] || stop_run "the swap grew by $((swap - SWAP_START)) MiB"
}

# measure <step> <command...>: a step whose data must reach OUT. Once the
# network is down, the data of a measurement whose file is missing is lost.
measure() {
    step "$@"
    [ -s "$OUT/$1.json" ] || stop_run "$1 left no data in $OUT"
}

# The host must keep the neighbour table and the backlog of
# testbed/README.md ("More than about 30 nodes on one machine").
check_host() {
    local want="4096 16384 32768 ${EXPECTED_BACKLOG:-16384}" have
    have=$(sysctl -n net.ipv4.neigh.default.gc_thresh1 net.ipv4.neigh.default.gc_thresh2 \
        net.ipv4.neigh.default.gc_thresh3 net.core.netdev_max_backlog | tr '\n' ' ')
    [ "$have" = "$want " ] || stop_run "the host's gc_thresh1/2/3 and netdev_max_backlog are $have, not $want"
    free -m | sed -n 2,3p >>"$LOG"
}

# network <before|now> <condition> <k20a3|k25a5>
network() {
    local version=$1 condition=$2 config=$3
    local image k alpha profile=wan-eu loss=0 crash= cpus= missed
    case $version in before) image=$IMAGE_BEFORE ;; now) image=$IMAGE_NOW ;; esac
    case $config in k20a3) k=20 alpha=3 ;; k25a5) k=25 alpha=5 ;; esac
    case $condition in
        lan) profile=lan ;;
        wan) ;;
        loss) loss=0.5 ;;
        crash) loss=0.5 crash=1 ;;
        cpu) loss=0.5 crash=1 cpus=0.5 ;;
    esac
    local p=$condition-$config-$version
    check_host
    step "$p-up" testbed/testbed.py up --nodes "$NODES" --k "$k" --alpha "$alpha" --profile "$profile" \
        --loss "$loss" ${cpus:+--cpus "$cpus"} --image "$image" --no-build
    step "$p-settle" sleep "$SETTLE"
    if [ -n "$crash" ]; then
        # shellcheck disable=SC2086 # one argument per node
        step "$p-crash" testbed/testbed.py kill $KILLED
        step "$p-crash-wait" sleep "$KILL_WAIT"
    fi
    step "$p-cgroups-start" python3 -I "$HERE/node_checks.py" cgroups
    step "$p-publish-discard" testbed/measure.py lookups --discard
    local -a publish_options=()
    if [[ ${PUBLISH_COUNTERS:-0} == 1 ]]; then publish_options+=(--counters); fi
    measure "$p-publish" testbed/measure.py publish --rounds "$ROUNDS" --watchers 0 --verify-copies --persistent-control "${publish_options[@]}"
    measure "$p-publish-lookups" testbed/measure.py lookups
    for parallel in 16 64; do
        step "$p-gateway$parallel-discard" testbed/measure.py lookups --discard
        measure "$p-gateway$parallel" testbed/measure.py gateway "$OUT/$p-publish.json" --node "$GATEWAY" \
            --parallel "$parallel" --counters
        missed=$(gateway_missed "$OUT/$p-gateway$parallel.json") || stop_run "cannot read the reads of $p-gateway$parallel"
        [ "$missed" -eq 0 ] || stop_run "$missed reads of the gateway did not find their DID during $p-gateway$parallel"
        measure "$p-gateway$parallel-lookups" testbed/measure.py lookups
    done
    step "$p-cgroups-end" python3 -I "$HERE/node_checks.py" cgroups
    step "$p-logs" python3 -I "$HERE/node_checks.py" logs
    step "$p-down" testbed/testbed.py down
}

# test_run_experiments.sh sources the functions above and stops here.
[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0

echo "=== $(date '+%F %T') start ($CONDITIONS), $IMAGE_BEFORE against $IMAGE_NOW," \
    "$ROUNDS publications, swap ${SWAP_START} MiB" | tee -a "$LOG"
echo "=== crashed on every crash and cpu network: $KILLED" | tee -a "$LOG"
# The commit of the drivers (testbed/), -dirty when they differ from it.
echo "=== testbed/ at $(git rev-parse HEAD)$([ -n "$(git status --porcelain -- testbed)" ] && echo -dirty)" \
    | tee -a "$LOG"
for image in "$IMAGE_BEFORE" "$IMAGE_NOW"; do
    provenance=$(docker image inspect --format \
        '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}' "$image") \
        || stop_run "no image $image"
    echo "=== $image $provenance" | tee -a "$LOG"
done
pair=0
for condition in $CONDITIONS; do
    for config in $CONFIGS; do
        if [ $((pair % 2)) -eq 0 ]; then order="before now"; else order="now before"; fi
        for version in $order; do
            network "$version" "$condition" "$config"
        done
        pair=$((pair + 1))
    done
done
echo "=== $(date '+%F %T') done" | tee -a "$LOG"
