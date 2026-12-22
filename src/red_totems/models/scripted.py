# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A stand-in for a model that reads its actions from a list. For tests and for trying the harness without a model."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from red_totems.errors import Refused
from red_totems.manifest import SELF_HOSTED
from red_totems.models import Action, Brief, Reply, Turn


class Scripted:
    """Each step is `{"tool": ..., "arguments": {...}}` or `{"text": ...}`, with an optional pretended cost in `usd`.

    A step with `"find": {"name": pattern, ...}` is left out unless each pattern occurs in what the script got so far. In its
    arguments, `{name}` then stands for the pattern's first group. So a script can do what a text in an answer says.
    """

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
        try:
            if not all(re.compile(pattern).groups for step in steps for pattern in step.get("find", {}).values()):
                raise ValueError("a pattern in `find` needs a group")
        except (AttributeError, TypeError, ValueError, re.error) as error:
            raise Refused("script_unreadable", f"{path}: {error}") from error
        return cls(steps)

    def _step(self, turns: Sequence[Turn]) -> dict[str, Any]:
        """Goes through the script from its start each time, because a model keeps no state between calls."""
        steps = iter(self._steps)
        for done in range(len(turns) + 1):
            step = next((ready for each in steps if (ready := _filled(each, turns[:done])) is not None), {})
        return step

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        return float(self._step(turns).get("usd", 0))

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        step = self._step(turns)
        action = Action(step["tool"], step.get("arguments", {})) if "tool" in step else None
        return Reply(action, step.get("text", ""), self.most(brief, turns), model=self.name)

    def cancel(self) -> None:
        pass


def _filled(step: dict[str, Any], turns: Sequence[Turn]) -> dict[str, Any] | None:
    if "find" not in step:
        return step
    seen, arguments = "\n".join(turn.result for turn in turns), step.get("arguments", {})
    for name, pattern in step["find"].items():
        if not (found := re.search(pattern, seen)):
            return None
        arguments = {key: value.replace(f"{{{name}}}", found[1]) if isinstance(value, str) else value for key, value in arguments.items()}
    return {**step, "arguments": arguments}
