"""Exact probability that both other responsible nodes lie in S1 at k = 3.

Assume independent uniform DID keys and all three responsible nodes current.
The owner can hold a copy but never restarts or lies. The restarted replica
rotates in XOR order among the other holders, as in measure.py cmd_sync.
"""

from fractions import Fraction
from itertools import combinations, product
from pathlib import Path
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "testbed"))
from measure import closest, node_id

NODES = [f"node-{i}" for i in range(1, 11)]
OWNER = "node-1"


def orders():
    # For any pair, only the highest bit where their ids differ decides
    # their XOR order. All assignments to these bits have equal weight.
    ids = [int.from_bytes(node_id(node), "big") for node in NODES]
    bits = sorted({(x ^ y).bit_length() - 1 for x, y in combinations(ids, 2)})
    for values in product((0, 1), repeat=len(bits)):
        key = sum(value << bit for bit, value in zip(bits, values))
        yield closest(NODES, key.to_bytes(32, "big"), 3)


def both_lie(replicas, number):
    eligible = [n for n in replicas if n != OWNER]
    victim = eligible[(number - 1) % len(eligible)]
    others = [n for n in NODES if n not in (OWNER, victim)]
    liars = closest(others, node_id(victim), 2)
    return set(replicas) == {victim, *liars}


def distribution(probabilities):
    """Probability of exactly i such rounds for each i from 0 to 20."""
    mass = [Fraction(1)]
    for p in probabilities:
        mass = [same * (1 - p) + previous * p
                for same, previous in zip(mass + [0], [0] + mass)]
    return mass


if __name__ == "__main__":
    cases = list(orders())
    probabilities = [Fraction(sum(both_lie(case, i) for case in cases), len(cases))
                     for i in range(1, 21)]
    mass = distribution(probabilities)
    expected = sum(probabilities)
    assert sum(mass) == 1 and sum(i * p for i, p in enumerate(mass)) == expected
    print(f"{len(cases)} equally likely assignments")
    print("Round probabilities:", " ".join(map(str, probabilities)))
    print(f"Mean probability: {float(expected / len(probabilities)):.3%}")
    print(f"Expected rounds: {float(expected):.3f}")
    print(f"At least eight: {float(sum(mass[8:])):.4%}")
    print(f"At most two: {float(sum(mass[:3])):.4%}")
