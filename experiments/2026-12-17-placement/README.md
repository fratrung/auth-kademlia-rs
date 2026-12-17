# 2B with the receiver's placement check enabled

17 December 2026. [Placement results](placement.json), [rotation and
reads](summary.json), [raw measurements](raw/). The 127 honest nodes
use k = 20, alpha = 3 and wan-eu, as in the
[welcome comparison](../2026-12-16-rotation/welcome/README.md).
The 63 owners published fresh DIDs and stayed online. The same 64
non-owners restarted one at a time with stable IDs and empty storage.

## Findings

All 64 pulls completed on their first pass. Across these restarts,
ListKeys offered exactly the 638 intended receiver/key pairs and all
were installed. The network held all 1,260 expected copies and no
others. All 63 rotations completed. All 8,001 subsequent GETs returned
V1, including 6,741 remote reads. The host recorded zero softnet drops
and the containers recorded three UDP NoPorts and zero UDP input errors.

The placement check averaged 126 ms per restart (median 121, maximum
213). From container start through observed synchronization completion
the mean was 712 ms (median 642, maximum 1,516). This includes bootstrap
and controller polling. There were no extra offers to exclude. Different
keys and contact histories preclude attributing the difference from
the previous 130 extra placements to the filter alone.

The [controlled loopback test](../../src/protocol/sync/tests/placement.rs)
covers that missing case. A holder advertises V0 to rank 21. The
receiver discovers 20 closer respondents and skips the fetch. After
publishing V1 it verifies that all 20 holders have V1 and a GET at
rank 21 returns V1 without installing it. As a negative control we
replaced the set of exclusions with an empty set in a disposable
tree. The test failed at the unexpected installation. Changing only
the test expectations to one installation, local presence and a V0
read confirmed that the local copy hid V1. A separate test checks
that a pre-existing copy at rank 21 can still receive a rotation.

## Reproduction

Use the host settings from 2B and a disposable empty testbed. The
instrumentation exports the 2B reference tree and copies the checkout's
welcome and synchronization implementations before adding logging.
The measured Git blobs were 81ec5d7ca37319b9763c7448460807f37b722f88
(welcome.rs) and d08f271ba3f45d0a38429c4a7a3670151a386a4a (sync.rs).

```sh
set -e
p=experiments/2026-12-16-rotation
d=experiments/2026-12-17-placement
out=$(mktemp -d)
image=auth-kademlia-testbed:placement2b-bf87ed7
python3 -B "$p/instrument.py" "$out/tree" --welcome --placement
docker build -t "$image" -f "$out/tree/testbed/Dockerfile" "$out/tree"
python3 testbed/testbed.py up --nodes 127 --k 20 --alpha 3 --profile wan-eu --no-build --image "$image"
sleep 6
python3 -B "$p/prepare.py" "$out/raw" --placement
python3 -B "$p/rotate.py" "$out/raw"
python3 -B "$p/audit.py" "$out/raw"
python3 -B "$d/evaluate.py" "$out/raw" --collect
python3 testbed/testbed.py down
python3 -B "$p/summary.py" "$out/raw"
cargo test --offline --lib protocol::sync::tests::placement
```

To regenerate the two reports offline, run
`python3 -B "$d/evaluate.py" "$d/raw"` and
`python3 -B "$p/summary.py" "$d/raw"`.
