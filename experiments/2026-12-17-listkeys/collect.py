"""Read the disposable nodes' diagnostic events before testbed teardown."""
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "2026-12-16-rotation"))
from prepare import container, nodes, save


def collect(node):
    lines = subprocess.check_output(["docker", "logs", container(node)], stderr=subprocess.STDOUT)
    return {tag: [json.loads(line.split(b" ", 1)[1]) for line in lines.splitlines()
                  if line.startswith(tag.encode() + b" ")] for tag in ("FILTER", "COST")}


with ThreadPoolExecutor(6) as pool:
    save(Path(sys.argv[1])/"filter.gz", dict(zip(nodes, pool.map(collect, nodes))))
