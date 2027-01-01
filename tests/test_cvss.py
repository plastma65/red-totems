# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
import hashlib
from itertools import product

import pytest

from red_totems import cvss, cwe

WORST = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"


@pytest.mark.parametrize("vector, score, severity", [
    ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0, "critical"),
    ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", 9.3, "critical"),
    ("AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", 7.1, "high"),
    ("AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 5.3, "medium"),
    ("AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0, "low"),
    ("AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0, "none")])
def test_known_scores(vector, score, severity):
    assert cvss.score(cvss.PREFIX + vector) == score and cvss.severity(score) == severity


def test_every_base_vector_scores_as_in_an_independent_implementation():
    """The hash is over all 104,976 scores of Red Hat's `cvss` 3.x library, one per line, which was run once for this."""
    scores = hashlib.sha256()
    for values in product(*cvss.METRICS.values()):
        vector = cvss.PREFIX + "/".join(f"{name}:{value}" for name, value in zip(cvss.METRICS, values))
        scores.update(f"{cvss.score(vector)}\n".encode())
    assert scores.hexdigest() == "c03fa30a63957b282f68e73d0c6419de1af387cdb80a36e0a9e0c00e666f46a3"


@pytest.mark.parametrize("vector", [
    "", "9.8", WORST.replace("4.0", "3.1"), WORST + "/E:A", WORST.replace("/AT:N", ""), WORST.replace("AV:N", "AV:X"),
    WORST.replace("AV:N/AC:L", "AC:L/AV:N"), WORST.replace("SA:H", "SA:S"), WORST + "/", WORST.replace("AV:N", "AV:"), WORST + "\n",
    WORST.replace("AV:N", "AV:NA"), WORST.lower()])
def test_anything_but_a_base_vector_is_refused(vector):
    with pytest.raises(ValueError):
        cvss.score(vector)


@pytest.mark.parametrize("vector", [
    WORST.replace("/", "|"), WORST.replace("/", "|").replace("4.0|", "4.0/"), WORST.replace("AV:N", "AV:N|A")])
def test_a_bar_is_named_as_what_is_wrong(vector):
    """Small models put it between the metrics. Told only about names and order, they sent the same again."""
    with pytest.raises(ValueError, match=r"must have / between the metrics and one value for each, without any \|$"):
        cvss.parse(vector)


def test_cwe_leads_to_the_owasp_top_10():
    assert cwe.owasp(89) == "A05:2025 Injection" and cwe.owasp(639) == "A01:2025 Broken Access Control"
    assert cwe.owasp(1) == "" and len(cwe.CATEGORY) == 249
