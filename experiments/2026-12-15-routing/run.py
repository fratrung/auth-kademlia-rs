"""Run independent topology seeds, in order in the archive. Standard library only."""
import argparse
import gzip
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXAMPLE = HERE.parents[1] / "target/release/examples/routing_comparison"


def run(seed):
    rows = subprocess.check_output([EXAMPLE, str(seed)])
    expected = 1024 if seed == 0 else 824
    if len(rows.splitlines()) != expected:
        raise ValueError(f"Incomplete run for seed {seed}")
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    if args.archive.exists():
        parser.error("Choose a new archive path")
    with ThreadPoolExecutor(args.workers) as pool:
        results = list(pool.map(run, range(33)))
    with args.archive.open("xb") as file:
        with gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=0) as archive:
            archive.writelines(results)
    print(f"Wrote {sum(len(r.splitlines()) for r in results)} trials to {args.archive}")
