#!/usr/bin/env bash
# Only testbed_node is needed for the paired publication measurements.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
echo "Build contexts in $work"
for commit in 6d4d965 1ccb034; do
    revision=$(git rev-parse "$commit")
    context="$work/$commit"
    mkdir "$context"
    git archive "$revision" Cargo.toml src testbed scripts | tar -xf - -C "$context"
    cp experiments/2026-12-04-lookup-bounds/control-stream-cargo.lock "$context/Cargo.lock"
    # git archive sets mtimes to the commit time. A shared Cargo cache
    # can otherwise reuse the previous revision's binary on the next build.
    sed -e '1d' -e 's/ --bin testbed_attacker//g' -e 's| target/release/testbed_attacker||g' \
        -e 's| /usr/local/bin/testbed_attacker||g' \
        -e 's|cargo build --release|find src testbed -name "*.rs" -exec touch {} + \&\& cargo build --locked --release|' \
        "$context/testbed/Dockerfile" > "$context/Dockerfile"
    docker build --progress plain --label "org.opencontainers.image.revision=$revision" \
        --tag "auth-kademlia-testbed:retry-$commit" "$context"
done
