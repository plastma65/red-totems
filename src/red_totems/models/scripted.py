# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A stand-in for a model that reads its actions from a list. For tests and for trying the harness without a model."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from red_totems.errors import Refused
from red_totems.manifest import SELF_HOSTED
from red_totems.models import Action, Brief, Reply, Turn


class Scripted:
    """Each step is `{"tool": ..., "arguments": {...}}` or `{"text": ...}`, with an optional pretended cost in `usd`."""

    name = "script"
    recipient = SELF_HOSTED  # nothing leaves this machine

    def __init__(self, steps: Sequence[dict[str, Any]]) -> None:
        self._steps = steps

    @classmethod
    def read(cls, path: Path) -> Scripted:
        try:
            steps = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise Refused("script_unreadable", f"{path}: {error}") from error
        if not isinstance(steps, list) or not all(isinstance(step, dict) for step in steps):
            raise Refused("script_unreadable", f"{path}: must hold a list of steps")
        return cls(steps)

    def _step(self, turns: Sequence[Turn]) -> dict[str, Any]:
        return self._steps[len(turns)] if len(turns) < len(self._steps) else {}

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        return float(self._step(turns).get("usd", 0))

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        step = self._step(turns)
        action = Action(step["tool"], step.get("arguments", {})) if "tool" in step else None
        return Reply(action, step.get("text", ""), self.most(brief, turns), model=self.name)

    def cancel(self) -> None:
        pass
