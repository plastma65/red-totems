# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The one interface between the agent's loop and any model, and the choice of a model.

A model only names the next action. The loop in `agent` checks it, runs it and counts what it costs. Models keep no
state between calls: each call gets the whole conversation so far.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from red_totems.errors import Refused
from red_totems.manifest import CLAUDE_API, CLAUDE_CODE, GEMINI_FREE, MODELS, OPENAI_API, SELF_HOSTED, Manifest

SCRIPT = "script"
KEY_VARIABLES = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY")
CLAUDE_ADVICE = "https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude"


@dataclass(frozen=True)
class Tool:
    """All fields are required. A field is text with this description, unless it comes with a schema of its own.

    What the model writes in the fields of a `lasting` tool is meant to be remembered, so it is never left out later.
    """

    name: str
    description: str
    fields: Mapping[str, str | dict[str, Any]]
    lasting: bool = True

    def schema(self) -> dict[str, Any]:
        return {"type": "object", "additionalProperties": False, "required": list(self.fields), "properties": {
            name: {"type": "string", "description": field} if isinstance(field, str) else field for name, field in self.fields.items()}}


@dataclass(frozen=True)
class Brief:
    """What every call starts with: the standing rules, the task, and the tools."""

    rules: str
    task: str
    tools: tuple[Tool, ...]


@dataclass(frozen=True)
class Action:
    """What the model asks for. Nothing in it has been checked."""

    tool: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class Reply:
    action: Action | None  # none: the model says it is done
    text: str = ""
    usd: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    model: str = ""  # as the backend reports it
    raw: Any = None  # for the model that made it, to repeat its own words exactly


@dataclass(frozen=True)
class Turn:
    reply: Reply
    result: str


class ModelError(Exception):
    """No usable answer. `again` says whether the same call may succeed later, `usd` what the failure may have cost."""

    def __init__(self, reason: str, detail: str, *, again: bool = False, usd: float = 0.0, wait: float = 2.0) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason, self.detail, self.again, self.usd, self.wait = reason, detail, again, usd, wait


def declined(what: str, usd: float, who: str = "Claude", advice: str = CLAUDE_ADVICE) -> ModelError:
    """The provider's own safeguards said no. Asking again, or in other words, is not this program's business."""
    return ModelError("model_refused", f"{who} declined to go on ({what}). Approved security work may need the provider's "
                      f"verification: {advice}", usd=usd)


class Model(Protocol):
    name: str
    recipient: str  # who gets to see the client's data, in the words of the manifest's `data.models`

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        """The most that the next call can cost, in USD."""

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        """One call, within this time and money. Raises `ModelError`."""

    def cancel(self) -> None:
        """Give up on a call that is running in another thread."""


def check_recipient(manifest: Manifest, recipient: str) -> None:
    if recipient not in manifest.models:
        raise Refused("model_not_allowed", f"`data.models` in the manifest allows {', '.join(manifest.models)}, "
                                           f"and not {recipient}")


def choose(manifest: Manifest, wanted: str, url: str, room: int | None = None) -> Model:
    """The model that `wanted` names, as KIND or KIND:NAME. Asks the manifest before anything else."""
    kind, _, name = wanted.partition(":")
    if kind not in (*MODELS, SCRIPT):
        raise Refused("unknown_model", f"{kind!r} is not one of {', '.join(MODELS)}")
    check_recipient(manifest, SELF_HOSTED if kind == SCRIPT else kind)
    if room is not None and kind != SELF_HOSTED:  # a setting that does nothing would only look like one
        raise Refused("room_not_used", f"only {SELF_HOSTED} models take a room for older results, and not {kind}")
    try:
        if kind == SCRIPT:
            from red_totems.models.scripted import Scripted
            return Scripted.read(Path(name))
        if kind == SELF_HOSTED:
            from red_totems.models.self_hosted import SelfHosted
            return SelfHosted(name, url, *(() if room is None else (room,)))
        if kind == CLAUDE_CODE:
            from red_totems.models.claude_code import ClaudeCode
            return ClaudeCode(name)
        if kind == CLAUDE_API:
            from red_totems.models.claude_api import ClaudeApi
            return ClaudeApi(name)
        if kind == OPENAI_API:
            from red_totems.models.openai_api import OpenAiApi
            return OpenAiApi(name)
        from red_totems.models.gemini_api import GeminiApi
        return GeminiApi(name, free=kind == GEMINI_FREE)
    finally:  # only the client object keeps the key; no program started later inherits it
        for variable in KEY_VARIABLES:
            os.environ.pop(variable, None)
