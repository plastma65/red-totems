# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""OpenAI's models through its Responses API. A ChatGPT subscription does not include it: it needs an API key, and is billed apart."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from red_totems.manifest import OPENAI_API
from red_totems.models import Action, Brief, ModelError, Reply, Turn
from red_totems.models.cloud import Cloud, bytes_of, check_price, count, key_from

URL = "https://api.openai.com"  # fixed here, so that no environment variable sends the client's data elsewhere
DEFAULT = "gpt-6.2-sol"
MAX_TOKENS = 25_000  # what OpenAI recommends for reasoning and answer together
EFFORT = "medium"
LONG = 272_000  # tokens; above this many, the second row of prices is for the whole request
# USD per million tokens: input, written to the cache for 30 minutes, read from it, output.
# From https://developers.openai.com/api/docs/pricing on 2026-12-25, for the standard tier.
_ASTRA = ((8.0, 10.0, 0.40, 40.0), (16.0, 20.0, 0.80, 60.0))
_SOL = ((2.0, 2.5, 0.10, 10.0), (4.0, 5.0, 0.20, 15.0))
PRICES = {
    "gpt-6.3-astra": _ASTRA,
    "gpt-6.2-astra": _ASTRA,
    "gpt-6.2-sol": _SOL,
    "gpt-6.1-sol": _SOL,
    "gpt-6.1-terra": ((1.0, 1.25, 0.05, 5.0), (2.0, 2.5, 0.10, 7.5)),
    "gpt-6-luna": ((0.10, 0.125, 0.01, 0.50), (0.20, 0.25, 0.02, 0.75)),
}
# From https://developers.openai.com/api/docs/guides/safety-checks/cybersecurity and .../error-codes.
REFUSALS = ("cyber_policy", "misalignment_policy_violation", "content_filter")
LASTING = ("insufficient_quota", "credit_balance_exhausted", "organization_spend_limit_exceeded", "project_spend_limit_exceeded",
           "api_key_spend_limit_exceeded", "organization_usage_limit_exceeded")
ADVICE = "https://developers.openai.com/api/docs/guides/safety-checks/cybersecurity"


class OpenAiApi:
    recipient = OPENAI_API

    def __init__(self, name: str = "", url: str = URL) -> None:
        self.name = name or DEFAULT
        check_price(self.name, PRICES)
        key = key_from("OPENAI_API_KEY")
        self._cloud = Cloud("OpenAI", ADVICE, url, {"Authorization": f"Bearer {key}"}, key, refusals=REFUSALS, lasting=LASTING)

    def _request(self, brief: Brief, turns: Sequence[Turn]) -> dict[str, Any]:
        # The rules are a message and not `instructions`, which would never be read from the cache.
        given: list[dict[str, Any]] = [{"role": "developer", "content": brief.rules}, {"role": "user", "content": brief.task}]
        for turn in turns:
            [call] = _calls(turn.reply.raw)
            given += [*turn.reply.raw, {"type": "function_call_output", "call_id": call["call_id"], "output": turn.result}]
        return {
            "model": self.name, "input": given, "max_output_tokens": MAX_TOKENS, "reasoning": {"effort": EFFORT},
            "tools": [{"type": "function", "name": tool.name, "description": tool.description, "parameters": tool.schema(), "strict": True}
                      for tool in brief.tools],
            "parallel_tool_calls": False,
            "store": False,  # OpenAI still keeps it for up to 30 days, to look for abuse
            "service_tier": "default",  # a project can have a dearer one set
        }

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        tokens = bytes_of(self._request(brief, turns))
        _, write, _, output = PRICES[self.name][tokens > LONG]
        return (tokens * write + MAX_TOKENS * output) / 1e6

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        most = self.most(brief, turns)
        answer = self._cloud.ask("/v1/responses", self._request(brief, turns), seconds, most)
        cost = most  # until the answer says otherwise
        try:
            usage = answer["usage"]
            tokens_in, tokens_out = count(usage, "input_tokens"), count(usage, "output_tokens")
            written, read = (count(usage["input_tokens_details"], name) for name in ("cache_write_tokens", "cached_tokens"))
            price = PRICES[self.name][tokens_in > LONG]
            cost = sum(number * each for number, each in zip((max(tokens_in - written - read, 0), written, read, tokens_out), price)) / 1e6
            output, status = answer["output"], answer["status"]
            parts = [part for item in output if item["type"] == "message" for part in item["content"]]
            if status == "failed":
                raise self._cloud.error(answer.get("error"), cost)
            if any(part["type"] == "refusal" for part in parts):
                raise self._cloud.declined("in the model's own words", cost)
            if status != "completed":
                reason = answer["incomplete_details"]["reason"]
                if reason in REFUSALS:
                    raise self._cloud.declined(reason, cost)
                raise ModelError("model_failed", f"the answer is {status}: {reason}"[:300], again=True, usd=cost)
            calls = _calls(output)
            if len(calls) > 1:
                raise ModelError("model_failed", "the answer does not hold exactly one action", again=True, usd=cost)
            text = "".join(part["text"] for part in parts if part["type"] == "output_text")
            return Reply(_action(calls[0]) if calls else None, text, cost, tokens_in, tokens_out, str(answer["model"])[:200], output)
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            raise ModelError("model_failed", "the answer has an unexpected form", again=True, usd=cost) from error

    def cancel(self) -> None:
        self._cloud.cancel()


def _calls(output: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in output if item["type"] == "function_call"]


def _action(call: dict[str, Any]) -> Action:
    call["call_id"]  # without it, the result could not be handed back
    try:
        arguments = json.loads(call["arguments"])
    except (ValueError, RecursionError):
        arguments = None
    # Whatever is wrong with the arguments, the loop tells the model about it.
    return Action(str(call["name"])[:100], arguments if isinstance(arguments, dict) else {})
