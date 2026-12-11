#!/usr/bin/env bash
# When run_experiments.sh stops on UDP receive-buffer drops: on any node in
# every step but the gateway's reads, and in those on any node but the
# gateway. Each case runs one step of the script, a command that does
# nothing, against counters a stub of node_checks.py hands out; Docker is
# not needed. Then that it stops on a measurement whose data does not reach
# its folder, that the check of the nodes' logs fails on a log Docker cannot
# give, and that the script refuses to start without a folder of its own for
# the run.
#
#   experiments/2026-12-04-lookup-bounds/test_run_experiments.sh
set -u
SCRIPT="$(dirname "$0")/run_experiments.sh"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
OUT=$WORK/out
# shellcheck source=run_experiments.sh
source "$SCRIPT"
CHECKS=$HERE/node_checks.py

# The stub hands out udp-0.json before the step and udp-1.json after it.
HERE=$WORK
cat >"$HERE/node_checks.py" <<'EOF'
import pathlib

here = pathlib.Path(__file__).parent
calls = here / "calls"
n = int(calls.read_text()) if calls.exists() else 0
calls.write_text(str(n + 1))
print((here / f"udp-{n}.json").read_text())
EOF
# The host's drops are not what these cases test.
drops() { echo 0; }

counters() {
    python3 -I -c '
import json
import sys

print(json.dumps({f"tb-{node}": {"RcvbufErrors": int(n), "InErrors": 0}
                  for node, n in (pair.split("=") for pair in sys.argv[1:])}))
' "$@"
}

failures=0
# verdict <case> <expected: goes on|stops> <command...>
verdict() {
    local case=$1 expected=$2 got
    shift 2
    rm -f "$HERE/calls"
    if ("$@") >/dev/null 2>&1; then got="goes on"; else got="stops"; fi
    if [ "$got" = "$expected" ]; then
        echo "ok: $case"
    else
        echo "FAILED: $case: the run $got, it should have: $expected"
        failures=$((failures + 1))
    fi
}

# check <case> <step> <expected> <counters before> <counters after>
check() {
    counters $4 >"$HERE/udp-0.json"
    counters $5 >"$HERE/udp-1.json"
    verdict "$1" "$3" step "$2" true
}

check "the gateway's own drops in its reads" lan-k20a3-now-gateway64 "goes on" \
    "node-4=0 node-10=100" "node-4=0 node-10=274"
check "another node's drops in the gateway's reads" lan-k20a3-now-gateway16 stops \
    "node-4=0 node-10=0" "node-4=1 node-10=0"
check "the gateway's and another node's drops in its reads" lan-k20a3-now-gateway64 stops \
    "node-4=0 node-10=0" "node-4=1 node-10=50"
check "the gateway's drops outside its reads" lan-k20a3-now-publish stops \
    "node-4=0 node-10=0" "node-4=0 node-10=1"
check "no drops" lan-k20a3-now-publish "goes on" \
    "node-4=7 node-10=7" "node-4=7 node-10=7"
check "a counter reset does not cancel the gateway's drops nor stop the run" lan-k20a3-now-gateway16 "goes on" \
    "node-4=9 node-10=0" "node-4=0 node-10=3"
check "a node present only after the step does not count" lan-k20a3-now-publish "goes on" \
    "node-4=0" "node-4=0 node-11=40"

grep -q "dropped 1 datagrams outside tb-node-10 during lan-k20a3-now-gateway16" "$OUT/runner.log" \
    && echo "ok: the stop names the drops outside the gateway" \
    || { echo "FAILED: the stop does not name the drops outside the gateway"; failures=$((failures + 1)); }

# check_data <case> <expected> <what the measurement prints>: a measurement
# that exits 0, in a folder that does not hold its data yet.
check_data() {
    counters "node-4=0" >"$HERE/udp-0.json"
    counters "node-4=0" >"$HERE/udp-1.json"
    rm -f "$OUT/lan-k20a3-now-publish-lookups.json"
    verdict "$1" "$2" measure lan-k20a3-now-publish-lookups echo "$3"
}
echo '{"logs": {}}' >"$WORK/lookups.json"
check_data "a measurement whose data is copied" "goes on" "  details: $WORK/lookups.json"
cmp -s "$WORK/lookups.json" "$OUT/lan-k20a3-now-publish-lookups.json" \
    && echo "ok: the data is in the run's folder" \
    || { echo "FAILED: the data is not in the run's folder"; failures=$((failures + 1)); }
check_data "a measurement that names a file that does not exist" stops "  details: $WORK/none.json"
check_data "a measurement that names no file" stops "lookups on 126 nodes"

# The check of the nodes' logs, against a docker that gives tb-node-4's log
# and, unless it is $UNREADABLE, tb-node-5's.
mkdir "$WORK/logs-bin"
cat >"$WORK/logs-bin/docker" <<'EOF'
#!/bin/sh
case "$1 $2" in
    "ps --format") printf 'tb-node-4\ntb-node-5\n' ;;
    "ps --all") ;;
    "logs $UNREADABLE") echo "Error response from daemon: No such container: $2" >&2; exit 1 ;;
    "logs "*) echo "2026-12-11T10:00:00Z  INFO node started" ;;
    *) exit 2 ;;
esac
EOF
chmod +x "$WORK/logs-bin/docker"
verdict "every log read" "goes on" env UNREADABLE= PATH="$WORK/logs-bin:$PATH" python3 -I "$CHECKS" logs
verdict "a log Docker cannot give" stops env UNREADABLE=tb-node-5 PATH="$WORK/logs-bin:$PATH" python3 -I "$CHECKS" logs
UNREADABLE=tb-node-5 PATH="$WORK/logs-bin:$PATH" python3 -I "$CHECKS" logs 2>/dev/null \
    | grep -qF '"tb-node-5": "Error response from daemon: No such container: tb-node-5"' \
    && echo "ok: the check names the node whose log it could not read" \
    || { echo "FAILED: the check does not name the node whose log it could not read"; failures=$((failures + 1)); }

# The script must stop before it writes anything, here in the folder of the
# cases above. Were it to go on, a docker that always fails stops it before
# any network starts.
mkdir "$WORK/bin"
printf '#!/bin/sh\nexit 1\n' >"$WORK/bin/docker"
chmod +x "$WORK/bin/docker"
# refuses <case> <message> <arguments of env>
refuses() {
    local case=$1 message=$2 files log
    shift 2
    files=$(ls -A "$OUT")
    log=$(cat "$OUT/runner.log")
    if env "$@" PATH="$WORK/bin:$PATH" bash "$SCRIPT" >"$WORK/refused.txt" 2>&1; then
        echo "FAILED: $case: the script went on"
    elif ! grep -qF "$message" "$WORK/refused.txt"; then
        echo "FAILED: $case: the script stopped without saying: $message"
    elif [ "$(ls -A "$OUT")" != "$files" ] || [ "$(cat "$OUT/runner.log")" != "$log" ]; then
        echo "FAILED: $case: the script wrote in $OUT"
    else
        echo "ok: $case"
        return
    fi
    failures=$((failures + 1))
}
refuses "a run without a folder" "OUT is not set" -u OUT
refuses "a run in a folder that holds another run" "$OUT is not empty" OUT="$OUT"

[ "$failures" -eq 0 ] && echo "all cases passed" || { echo "$failures failed"; exit 1; }
