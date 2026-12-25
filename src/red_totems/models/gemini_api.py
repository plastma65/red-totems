# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Google's Gemini models through its Interactions API.

Google's terms differ by who pays. What an account without billing sends may be read by people and used to improve
Google's products, and a key does not show which kind of account it belongs to. So the manifest has two entries:
`gemini-api` takes only models that Google does not offer for free, and `gemini-free` takes the others, for work where
the client has agreed to that use.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from red_totems.errors import Refused
from red_totems.manifest import GEMINI_API, GEMINI_FREE
from red_totems.models import Action, Brief, ModelError, Reply, Turn
from red_totems.models.cloud import Cloud, bytes_of, check_price, count, key_from

URL = "https://generativelanguage.googleapis.com"  # fixed here, so that no environment variable sends the client's data elsewhere
PAID, FREE = "gemini-4-neon", "gemini-4-hydrogen"
MAX_TOKENS = 25_000  # thinking and answer together
THINKING = "medium"
# USD per million tokens: input, read from the cache, output. From https://aistudio.google.com/docs/pricing on 2026-12-25,
# for the standard tier. The free ones cost this much too for an account with billing.
PRICES = {"gemini-4-neon": (3.0, 0.15, 15.0), "gemini-4-carbon": (4.0, 0.20, 20.0)}
FREE_PRICES = {"gemini-4-hydrogen": (1.5, 0.075, 7.5), "gemini-helium": (1.5, 0.075, 7.5)}
# From 2027-01-12, what is written to the cache costs this much more. An answer does not say how much that was, so it
# counts for all that was not read from the cache.
WRITE = 1.25
# From https://aistudio.google.com/docs/api-errors and .../safety-settings.
REFUSALS = ("safety", "jailbreak", "prohibited_content", "blocklist", "content_blocked", "spii", "recitation", "language")
LASTING = ("quota_exceeded",)  # for this day
PASSING = ("malformed_function_call", "malformed_tool_call", "unexpected_tool_call", "too_many_tool_calls", "missing_thought_signature")
ADVICE = "https://aistudio.google.com/docs/usage-policies"
ONE_AT_A_TIME = "Not done: only the first of several tool calls is carried out. Ask for this one again if you still need it."


class GeminiApi:
    def __init__(self, name: str = "", free: bool = False, url: str = URL) -> None:
        self.recipient = GEMINI_FREE if free else GEMINI_API
        self.name = name or (FREE if free else PAID)
        prices, others = (FREE_PRICES, PRICES) if free else (PRICES, FREE_PRICES)
        if self.name in others:
            raise Refused("unknown_model", f"{self.name} belongs to {GEMINI_API if free else GEMINI_FREE}, not {self.recipient}: "
                                           "Google's terms for the client's data differ")
        check_price(self.name, prices)
        self._price = prices[self.name]
        key = key_from("GEMINI_API_KEY")
        self._cloud = Cloud("Google", ADVICE, url, {"x-goog-api-key": key}, key, refusals=REFUSALS, lasting=LASTING, passing=PASSING)

    def _request(self, brief: Brief, turns: Sequence[Turn]) -> dict[str, Any]:
        given: list[dict[str, Any]] = [{"type": "user_input", "content": [{"type": "text", "text": brief.task}]}]
        for turn in turns:
            given += turn.reply.raw  # unchanged, or the API rejects the reasoning it holds
            given += [{"type": "function_result", "call_id": call["id"], "name": call["name"],
                       "result": [{"type": "text", "text": ONE_AT_A_TIME if number else turn.result}]}
                      for number, call in enumerate(_calls(turn.reply.raw))]
        return {
            "model": self.name, "system_instruction": brief.rules, "input": given,
            "tools": [{"type": "function", "name": tool.name, "description": tool.description, "parameters": tool.schema()}
                      for tool in brief.tools],
            "generation_config": {"max_output_tokens": MAX_TOKENS, "thinking_level": THINKING, "tool_choice": "validated"},
            "store": False,  # Google still keeps it for 55 days, to look for abuse
            "service_tier": "standard",
        }

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        return self._cost(bytes_of(self._request(brief, turns)), 0, MAX_TOKENS)

    def _cost(self, fresh: int, read: int, output: int) -> float:
        return (fresh * self._price[0] * WRITE + read * self._price[1] + output * self._price[2]) / 1e6

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        most = self.most(brief, turns)
        answer = self._cloud.ask("/v1beta/interactions", self._request(brief, turns), seconds, most)
        cost = most  # until the answer says otherwise
        try:
            usage = answer["usage"]
            tokens_in, read, spoken, thought, tools = (count(usage, f"total_{name}_tokens")
                                                       for name in ("input", "cached", "output", "thought", "tool_use"))
            # Whether the tokens for tools are among the others is not documented, so they count on their own.
            cost = self._cost(max(tokens_in - read, 0) + tools, read, spoken + thought)
            steps, status = answer["steps"], answer["status"]
            if status == "failed":
                raise self._cloud.error(next(iter(answer.get("errors") or [answer.get("error")])), cost)
            calls = _calls(steps)
            # In every other case the answer is incomplete, and a call in it must not run.
            if status != ("requires_action" if calls else "completed"):
                raise ModelError("model_failed", f"the answer is {status}, with {len(calls)} calls"[:300], again=True, usd=cost)
            text = "".join(part["text"] for step in steps if step["type"] == "model_output"
                           for part in step["content"] if part["type"] == "text")
            return Reply(_action(calls) if calls else None, text, cost, tokens_in, spoken + thought, str(answer["model"])[:200], steps)
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise ModelError("model_failed", "the answer has an unexpected form", again=True, usd=cost) from error

    def cancel(self) -> None:
        self._cloud.cancel()


def _calls(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [step for step in steps if step["type"] == "function_call"]


def _action(calls: list[dict[str, Any]]) -> Action:
    """The first. It cannot be told to make one call at a time, so the others get an answer that says they were not done."""
    for call in calls:
        call["id"], call["name"]  # without them, no result could be handed back
    arguments = calls[0]["arguments"]
    # Whatever is wrong with the arguments, the loop tells the model about it.
    return Action(str(calls[0]["name"])[:100], arguments if isinstance(arguments, dict) else {})
