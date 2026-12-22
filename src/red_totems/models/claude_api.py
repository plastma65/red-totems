# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Claude through Anthropic's API and official SDK, which is an optional dependency: `pip install red-totems[claude-api]`."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from red_totems.errors import Refused
from red_totems.manifest import CLAUDE_API
from red_totems.models import Action, Brief, ModelError, Reply, Turn, declined

URL = "https://api.anthropic.com"  # fixed here, so that no environment variable sends the client's data elsewhere
DEFAULT = "claude-opus-5-6" # the default model for task
MAX_TOKENS = 16_000
EFFORT = "medium"
# USD per million tokens: input, written to the cache for 5 minutes, read from it, output.
# From https://platform.claude.com/docs/en/about-claude/pricing on 2026-12-22.
PRICES = {
    "claude-fable-5-2": (8.0, 10.0, 0.20, 40.0),
    "claude-opus-5-6": (4.0, 5.0, 0.20, 20.0),
    "claude-opus-5-5": (4.0, 5.0, 0.20, 20.0),
    "claude-sonnet-5-6": (2.0, 2.5, 0.10, 10.0),
    "claude-sonnet-5-5": (2.0, 2.5, 0.10, 10.0),
    "claude-haiku-5-5": (0.10, 0.125, 0.01, 0.50),
}
LONG_HAIKU = (0.50, 0.625, 0.05, 2.50)  # for prompts of more than 100,000 tokens


class ClaudeApi:
    recipient = CLAUDE_API

    def __init__(self, name: str = "", url: str = URL) -> None:
        self.name = name or DEFAULT
        if self.name not in PRICES:
            raise Refused("unknown_model", f"no price is known for {self.name}, so its spend could not be limited; "
                                           f"known: {', '.join(PRICES)}")
        try:
            import anthropic
        except ImportError as error:
            raise Refused("sdk_missing", 'the Claude API needs `pip install -e ".[claude-api]"`') from error
        self._sdk = anthropic
        # The loop repeats failed calls itself, because each attempt has to fit in the budget.
        try:
            self._client = anthropic.Anthropic(base_url=url, max_retries=0)
        except anthropic.AnthropicError as error:
            raise Refused("no_credentials", f"no usable sign-in was found: {type(error).__name__}") from error
        self._secrets = [secret for secret in (self._client.api_key, self._client.auth_token) if secret]
        if not self._secrets and not getattr(self._client, "credentials", None):
            raise Refused("no_credentials", "sign in with `ant auth login`, or set ANTHROPIC_API_KEY")

    def _request(self, brief: Brief, turns: Sequence[Turn]) -> dict[str, Any]:
        messages: list[dict[str, Any]] = [{"role": "user", "content": brief.task}]
        for turn in turns:
            content = turn.reply.raw  # unchanged, or the API rejects the reasoning it holds
            [call] = [block for block in content if block["type"] == "tool_use"]
            messages += [{"role": "assistant", "content": content},
                         {"role": "user", "content": [{"type": "tool_result", "tool_use_id": call["id"], "content": turn.result}]}]
        return {
            "model": self.name, "max_tokens": MAX_TOKENS, "system": brief.rules, "messages": messages,
            "tools": [{"name": tool.name, "description": tool.description, "input_schema": tool.schema(), "strict": True}
                      for tool in brief.tools],
            "tool_choice": {"type": "auto", "disable_parallel_tool_use": True},
            "output_config": {"effort": EFFORT}, "cache_control": {"type": "ephemeral"},
        }

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        # A token is at least one byte. The API adds a few hundred tokens of its own when there are tools.
        tokens = len(json.dumps(self._request(brief, turns), ensure_ascii=False).encode(errors="replace")) + 2000
        _, write, _, output = self._prices(tokens)
        return (tokens * write + MAX_TOKENS * output) / 1e6

    def _prices(self, prompt_tokens: int) -> tuple[float, float, float, float]:
        return LONG_HAIKU if self.name == "claude-haiku-5-5" and prompt_tokens > 100_000 else PRICES[self.name]

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        sdk = self._sdk
        try:
            message = self._client.with_options(timeout=seconds).messages.create(**self._request(brief, turns))
        except sdk.APIConnectionError as error:  # the answer may have been written, and billed, all the same
            raise ModelError("model_failed", type(error).__name__, again=True, usd=self.most(brief, turns)) from error
        except sdk.APIStatusError as error:  # not billed
            again = error.status_code in (408, 409, 429) or error.status_code >= 500
            raise ModelError("model_failed", f"status {error.status_code}: {self._clean(error.message)}", again=again,
                             wait=_wait(error.response.headers.get("retry-after"))) from error
        usage = message.usage
        written, read = usage.cache_creation_input_tokens or 0, usage.cache_read_input_tokens or 0
        prompt = usage.input_tokens + written + read
        price = self._prices(prompt)
        cost = sum(count * each for count, each in zip((usage.input_tokens, written, read, usage.output_tokens), price)) / 1e6
        if message.stop_reason == "refusal":
            category = message.stop_details.category if message.stop_details else None
            raise declined(f"category: {category}", cost)
        # In every other case the answer is incomplete, and a call in it must not run.
        if message.stop_reason not in ("tool_use", "end_turn"):
            raise ModelError("model_failed", f"the answer ended with {message.stop_reason}", again=True, usd=cost)
        content = [block.to_dict() for block in message.content]
        calls = [block for block in content if block["type"] == "tool_use"]
        if len(calls) > 1 or bool(calls) != (message.stop_reason == "tool_use"):
            raise ModelError("model_failed", "the answer does not hold exactly one action", again=True, usd=cost)
        text = "".join(block["text"] for block in content if block["type"] == "text")
        return Reply(Action(calls[0]["name"], calls[0]["input"]) if calls else None, text, cost, prompt,
                     usage.output_tokens, message.model, content)

    def _clean(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[key]")
        return text[:300]

    def cancel(self) -> None:
        self._client.close()


def _wait(header: str | None) -> float:
    try:
        return min(max(float(header or 2), 1), 60)
    except ValueError:
        return 2.0
