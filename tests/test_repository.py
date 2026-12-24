# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Rules about the repository itself."""

import re
from pathlib import Path

WORKFLOWS = Path(__file__).parents[1] / ".github" / "workflows"


def test_every_action_is_fixed_to_a_commit():
    """A tag can be moved to other code by whoever takes over the action. A commit cannot."""
    used = [line.strip() for file in WORKFLOWS.glob("*.yml") for line in file.read_text(encoding="utf-8").splitlines() if "uses:" in line]
    assert used
    assert [line for line in used if not re.fullmatch(r"- uses: [\w./-]+@[0-9a-f]{40}  # v[\d.]+", line)] == []
