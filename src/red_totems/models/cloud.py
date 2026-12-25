# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""What the clients for OpenAI's and Google's APIs share. Each adds the form of its requests and answers, and its prices."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Collection
from http.client import HTTPException
from typing import Any
from urllib.parse import urlsplit

from red_totems.errors import Refused
from red_totems.models import ModelError, declined
from red_totems.models.wire import Unreachable, Wire, pause


def key_from(variable: str) -> str:
    key = os.environ.get(variable, "").strip()
    if not key:
        raise Refused("no_credentials", f"set {variable}")
    if not re.fullmatch(r"[!-~]+", key):  # anything else could end up in an error message, or start another header
        raise Refused("no_credentials", f"{variable} holds characters that are in no key")
    return key


def check_price(name: str, prices: Collection[str]) -> None:
    if name not in prices:
        raise Refused("unknown_model", f"no price is known for {name}, so its spend could not be limited; known: {', '.join(prices)}")


def bytes_of(request: Any) -> int:
    """At least as many as the request has tokens. Some room is for the tokens that an API adds of its own."""
    return len(json.dumps(request, ensure_ascii=False).encode(errors="replace")) + 2000


def count(usage: Any, name: str) -> int:
    """Raises ValueError, TypeError or KeyError for anything that could make a call look cheaper than it was."""
    number = usage[name]
    if type(number) is not int or number < 0:
        raise ValueError(f"{name} is not a count")
    return number


class Cloud:
    """`refusals` are the error codes by which this API's safeguards say no, `lasting` those that no later try changes,
    and `passing` those that a later try may, although their status does not say so."""

    def __init__(self, company: str, advice: str, url: str, headers: dict[str, str], key: str, *,
                 refusals: Collection[str], lasting: Collection[str], passing: Collection[str] = ()) -> None:
        parts = urlsplit(url)
        tls = parts.scheme == "https"
        self._wire = Wire(parts.hostname or "", parts.port or (443 if tls else 80), tls)
        self._company, self._advice, self._headers, self._key = company, advice, headers, key
        self._refusals, self._lasting, self._passing = refusals, lasting, passing

    def ask(self, path: str, body: Any, seconds: float, most: float) -> dict[str, Any]:
        """The answer, if there is one. Whatever fails after the request has left may have been billed."""
        try:
            status, headers, data = self._wire.call("POST", path, body, seconds, self._headers)
        except Unreachable as error:
            raise ModelError("model_failed", f"no connection to {self._company}: {error}", again=True) from error
        except (OSError, HTTPException, ValueError) as error:
            raise ModelError("model_failed", f"no usable answer: {type(error).__name__}", again=True, usd=most) from error
        try:
            answer = json.loads(data)
        except (ValueError, RecursionError):
            answer = None
        if status != 200:  # not billed
            raise self.error(answer.get("error") if isinstance(answer, dict) else None, 0.0, status, pause(headers.get("Retry-After")))
        if not isinstance(answer, dict):
            raise ModelError("model_failed", "the answer is not an object", again=True, usd=most)
        return answer

    def error(self, given: Any, usd: float, status: int = 500, wait: float = 2.0) -> ModelError:
        given = given if isinstance(given, dict) else {}
        code = self._clean(str(given.get("code")))
        if code in self._refusals:
            return self.declined(code, usd)
        again = code in self._passing or (code not in self._lasting and (status in (408, 409, 429) or status >= 500))
        return ModelError("model_failed", f"status {status}, {code}: {self._clean(str(given.get('message')))}", again=again, usd=usd, wait=wait)

    def declined(self, what: str, usd: float) -> ModelError:
        return declined(what, usd, self._company, self._advice)

    def _clean(self, text: str) -> str:
        return text.replace(self._key, "[key]")[:300]

    def cancel(self) -> None:
        self._wire.cancel()
