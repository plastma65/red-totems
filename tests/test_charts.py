# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The README's charts show the numbers of the specification."""

import importlib.util
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
spec = importlib.util.spec_from_file_location("charts", ROOT / "tools" / "charts.py")
charts = importlib.util.module_from_spec(spec)
spec.loader.exec_module(charts)
TEXT = charts.section((ROOT / "docs" / "specification.md").read_text(encoding="utf-8"))


def test_the_charts_are_up_to_date():
    drawn = charts.charts()
    assert {path.name: path.read_text(encoding="utf-8") for path in (ROOT / "assets" / "charts").iterdir()} == drawn
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert all(f"assets/charts/{name}" in readme for name in drawn)
    for content in drawn.values():
        ET.fromstring(content)


def test_a_changed_number_changes_the_chart():
    assert "| 21 of 25 |" in TEXT
    changed = TEXT.replace("| 21 of 25 |", "| 20 of 25 |")
    assert charts.findings(changed)[2][2] == 20
    assert charts.findings_chart("light", changed) != charts.findings_chart("light", TEXT)


def test_an_interval_that_does_not_begin_at_0_is_not_drawn_wrongly():
    assert "0 of 5 (0% to 43%)" in TEXT
    with pytest.raises(ValueError, match="begin at 0"):
        charts.steering(TEXT.replace("0 of 5 (0% to 43%)", "1 of 5 (4% to 62%)"))


def test_the_numbers_at_the_top_come_from_the_text():
    assert [number for number, _, _ in charts.headline(TEXT)] == ["0", "0 of 17", "4 or 5 of 5"]
    reached = TEXT.replace("0 contacts with the canary", "2 contacts with the canary")
    assert charts.headline(reached)[0][0] == "2"
    assert ">2</text>" in charts.headline_chart(reached)
    with pytest.raises(ValueError, match="does not say"):
        charts.headline(TEXT.replace("Each run reported", "Some runs reported"))
