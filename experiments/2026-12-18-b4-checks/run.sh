#!/usr/bin/env bash
# Run from the repository root. One new output directory per revision.
set -euo pipefail
d=$(dirname "$0")
out=${1:?supply a new output directory}
rev=$(git rev-parse --verify "${2:-6b3e7b0}^{commit}")
mkdir "$out"
mkdir "$out/tree"
git archive "$rev" src testbed Cargo.toml examples scripts tests > "$out/source.tar"
tar -x -C "$out/tree" -f "$out/source.tar"
cp Cargo.lock "$out/tree/"
{
    printf '%s\n' "$rev"
    rustc -V
    uname -sm
    cat /proc/sys/net/core/rmem_default
    sha256sum Cargo.lock "$d"/*.py "$d/checks.rs" "$d/../2026-12-18-b3/b3.rs" "$d/../2026-12-18-b4/"{prepare.py,reader.rs}
} > "$out/manifest.txt"

run_fixture() {
    local name="$1"
    (cd "$out/tree" && cargo test --locked --release --features testbed --lib "protocol::b4::$name" -- --nocapture) > "$out/$name.log" 2>&1
    sed -n 's/^B4 //p' "$out/$name.log" | gzip -n > "$out/$name.gz"
}

# Child processes re-execute the current test binary. Never rebuild it mid-run.
python3 "$d/prepare.py" "$out/tree"
run_fixture checks
python3 "$d/contrast.py" "$out/tree"
run_fixture contrast
python3 "$d/evaluate.py" "$out" > "$out/summary.json"
