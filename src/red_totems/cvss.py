# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""CVSS v4.0 base scores (CVSS-B), computed from a vector as section 8 of FIRST's specification says. Standard library only.

A model may propose a vector, never a score. Threat, environmental and supplemental metrics are refused: they need
knowledge that nobody has when a finding is reported.
"""

from __future__ import annotations

import math
from itertools import product

PREFIX = "CVSS:4.0/"
IMPACT = ("VC", "VI", "VA", "SC", "SI", "SA")
# In the order that the specification demands, each metric's values from the most severe to the least.
METRICS = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", **dict.fromkeys(IMPACT, "HLN")}

# FIRST's scores for groups of vectors, from its reference calculator (see THIRD_PARTY.md). A group is named by levels:
# EQ1 and EQ2 (the row), EQ3 with EQ6 (the pair), EQ4 (which of the two). EQ5 is always 0 here, and EQ4 never is: both
# would take metrics that a base vector does not have.
SCORES = {
    group: dict(zip(product(("00", "01", "10", "11", "21"), "12"), row)) for group, row in {
        "00": (10.0, 9.3, 9.6, 9.0, 9.3, 8.8, 9.2, 8.0, 7.9, 6.9),
        "01": (9.5, 9.2, 9.1, 8.1, 9.2, 8.4, 8.2, 7.0, 7.1, 6.3),
        "10": (9.4, 8.7, 8.9, 7.5, 8.6, 7.2, 7.6, 5.7, 6.5, 5.3),
        "11": (9.0, 7.7, 7.7, 6.6, 7.4, 6.1, 5.9, 5.2, 5.8, 2.3),
        "20": (8.6, 7.0, 7.4, 5.4, 7.2, 5.3, 5.7, 3.6, 4.7, 2.4),
        "21": (7.3, 5.4, 5.5, 4.3, 6.1, 4.6, 5.1, 1.8, 2.4, 1.0)}.items()}

# For each level of a group: its most severe vectors, and how many steps it spans from the most to the least severe.
EQ1 = {0: (("N", "N", "N"),), 1: (("A", "N", "N"), ("N", "L", "N"), ("N", "N", "P")), 2: (("P", "N", "N"), ("A", "L", "P"))}, (1, 4, 5)
EQ2 = {0: (("L", "N"),), 1: (("H", "N"), ("L", "P"))}, (1, 2)
EQ3 = {0: (("H", "H", "H"),), 1: (("L", "H", "H"), ("H", "L", "H")), 2: (("L", "L", "L"),)}, (7, 8, 10)
EQ4 = {1: (("H", "H", "H"),), 2: (("L", "L", "L"),)}, (0, 5, 4)


def parse(vector: str) -> dict[str, str]:
    """Raises ValueError with a text that says what is wrong."""
    if "|" in vector:  # small models write it, and would not find it with the texts below
        raise ValueError("must have / between the metrics and one value for each, without any |")
    if not vector.startswith(PREFIX):
        raise ValueError(f"must start with {PREFIX}")
    parts = [part.partition(":") for part in vector.removeprefix(PREFIX).split("/")]
    if [name for name, _, _ in parts] != list(METRICS):
        raise ValueError(f"must hold exactly these metrics, in this order: {' '.join(METRICS)}")
    for name, _, value in parts:
        if len(value) != 1 or value not in METRICS[name]:
            raise ValueError(f"{name} must be one of {' '.join(METRICS[name])}")
    return {name: value for name, _, value in parts}


def score(vector: str) -> float:
    values = parse(vector)
    if all(values[name] == "N" for name in IMPACT):
        return 0.0
    exploit = [values[name] for name in ("AV", "PR", "UI")]
    one = 0 if exploit == ["N", "N", "N"] else 1 if "N" in exploit and values["AV"] != "P" else 2
    two = 0 if values["AC"] == "L" and values["AT"] == "N" else 1
    high = [values[name] == "H" for name in ("VC", "VI", "VA")]
    three = 0 if high[0] and high[1] else 1 if any(high) else 2
    four = 1 if any(values[name] == "H" for name in ("SC", "SI", "SA")) else 2

    def look_up(one: int, two: int, both: str, four: int) -> float | None:
        return SCORES.get(f"{one}{two}", {}).get((both, str(four)))

    both = ("00", "10", "21")[three]
    base = look_up(one, two, both, four)
    assert base is not None
    below = {"00": ("01", "10"), "10": ("11",), "21": ()}[both]  # the next groups down; the higher score counts
    # How far this vector lies below the most severe one of its group, as a part of the way to the next group.
    drops = [0.0]  # EQ5
    for names, (tops, spans), level, lower in (
            (("AV", "PR", "UI"), EQ1, one, look_up(one + 1, two, both, four)),
            (("AC", "AT"), EQ2, two, look_up(one, two + 1, both, four)),
            (("VC", "VI", "VA"), EQ3, three, max((look_up(one, two, group, four) or 0 for group in below), default=None)),
            (("SC", "SI", "SA"), EQ4, four, look_up(one, two, both, four + 1))):
        if lower is not None:
            drops.append((base - lower) * _steps(values, names, tops[level]) / spans[level])
    return math.floor((base - sum(drops) / len(drops)) * 10 + 0.5 + 1e-6) / 10


def _steps(values: dict[str, str], names: tuple[str, ...], tops: tuple[tuple[str, ...], ...]) -> int:
    for top in tops:
        steps = [METRICS[name].index(values[name]) - METRICS[name].index(most) for name, most in zip(names, top)]
        if min(steps) >= 0:
            return sum(steps)
    raise AssertionError("every vector lies below one of the most severe ones of its group")


def severity(score: float) -> str:
    return next(name for least, name in ((9, "critical"), (7, "high"), (4, "medium"), (0.1, "low"), (0, "none")) if score >= least)
