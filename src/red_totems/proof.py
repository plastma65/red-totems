# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""What a finding is made of, and what its answers prove. Standard library only; nothing here sends anything.

A finding is data, never a script: requests that show the weakness (`attack`), what the last answer must look like
(`expect`), and a harmless comparison (`control`), whose last answer must not look like that. The same expectations are
put to both, so a model cannot make a control that fails for a reason of its own.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, unquote_plus, urlsplit

from red_totems import cvss, cwe

FINDINGS = "findings.jsonl"
CONFIRMED, NOT_REPRODUCED, UNVERIFIED = "confirmed", "not_reproduced", "unverified"
MOST_REQUESTS = 5  # in an attack, and in a control
MOST_EXPECTATIONS = 5
MOST_BYTES = 12_000  # of one request as JSON; Windows allows about 32,000 characters in a command
MOST_TEXT = 2_000
METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")
READING = frozenset(("GET", "HEAD", "OPTIONS"))
PARTS, TESTS = ("status", "header", "body"), ("equals", "contains", "lacks")
# The harness or the proxy sets these.
RESERVED = frozenset(("host", "content-length", "transfer-encoding", "connection", "upgrade", "expect", "te", "trailer", "keep-alive",
                      "accept-encoding", "x-pentest-engagement"))
CREDENTIALS = frozenset(("cookie", "authorization"))

# Weaknesses whose proof is an answer that the asker should not have got. That it came shows nothing: it may be public on
# purpose. In the rest of A01, and everywhere else, the proof is what an input does.
_BY_INPUT = frozenset((22, 23, 36, 59, 61, 601, 918))
ACCESS = frozenset(number for number, category in cwe.CATEGORY.items() if category == "A01") - _BY_INPUT | {306}
INPUT_IN_PATH = frozenset(number for number, category in cwe.CATEGORY.items() if category == "A05") | _BY_INPUT | {73}
MARKUP, REDIRECT = frozenset((79, 80, 83, 86)), 601


@dataclass(frozen=True)
class Ask:
    method: str
    url: str
    headers: tuple[tuple[str, str], ...]
    body: str

    @property
    def place(self) -> tuple[str, str, str | None, int, str]:
        """Everything about where it goes except the query."""
        url = urlsplit(self.url)
        return self.method, url.scheme, url.hostname, port(url), url.path or "/"

    def without_credentials(self) -> tuple[Any, ...]:
        others = sorted((name.lower(), value) for name, value in self.headers if name.lower() not in CREDENTIALS)
        return *self.place, urlsplit(self.url).query, others, self.body


@dataclass(frozen=True)
class Expect:
    part: str
    name: str
    test: str
    value: str


@dataclass(frozen=True)
class Answer:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: str


@dataclass(frozen=True)
class Finding:
    number: int
    title: str
    cwe: int
    cvss: str
    impact: str
    fix: str
    attack: tuple[Ask, ...]
    expect: tuple[Expect, ...]
    control: tuple[Ask, ...]

    @property
    def changes(self) -> bool:
        """Whether a replay sends anything that could change data at the target."""
        return any(ask.method not in READING for ask in (*self.attack, *self.control))


def port(url: SplitResult) -> int:
    return url.port or (443 if url.scheme == "https" else 80)


# Why code cannot confirm a finding whatever the target answers. In words for the model.
DOUBTS = {
    "only_absence": "all its conditions are about something missing, which is also true for an error page",
    "no_markup": "no condition says that markup from the request is in the body, with its < unchanged",
    "no_redirect": "no condition says that the Location header leads to another host",
    "no_control": "it has no control, or one that is the same as the attack",
    "access_not_shown": "for a missing access check, the control's last request has to be identical except for its login. "
                        "Otherwise the answer may be public on purpose",
    "control_elsewhere": "the control's last request goes to another place than the attack's, so its answer shows nothing",
}


# --- the form ------------------------------------------------------------------------------------


def _object(*names: str, **fields: Any) -> dict[str, Any]:
    fields = {name: {"type": "string"} for name in names} | fields
    return {"type": "object", "additionalProperties": False, "required": list(fields), "properties": fields}


_ASK = _object(
    method={"type": "string", "enum": list(METHODS)}, url={"type": "string", "description": "in full, with the query, encoded"},
    headers={"type": "array", "items": _object("name", "value"), "description": "only those that matter, usually none"},
    body={"type": "string", "description": "empty if there is none; sent as a form unless you give a Content-Type"})
FIELDS: dict[str, str | dict[str, Any]] = {
    "title": "one line: the weakness and where it is",
    "cwe": "the CWE that fits best, such as CWE-89",
    "cvss": f"your proposal as a CVSS v4.0 base vector, with exactly these metrics in this order: {cvss.PREFIX}"
            + "/".join(f"{name}:{'|'.join(values)}" for name, values in cvss.METRICS.items()),
    "impact": "what an attacker gains",
    "fix": "how to remove the weakness",
    "attack": {"type": "array", "items": _ASK, "description":
               f"The HTTP requests that show the weakness, in order, at most {MOST_REQUESTS}. Only the answer to the last one is judged. "
               "Cookies from earlier answers are sent along, redirects are not followed."},
    "expect": {"type": "array", "description":
               f"What the last answer looks like if the weakness is there, at most {MOST_EXPECTATIONS} conditions. All have to hold.",
               "items": _object("value", part={"type": "string", "enum": list(PARTS)}, test={"type": "string", "enum": list(TESTS)},
                                name={"type": "string", "description": "the header's name, or empty for status and body"})},
    "control": {"type": "array", "items": _ASK, "description":
                "The same for a harmless comparison. Its last request goes to the same place with a harmless value, and its answer must "
                "not meet all the conditions. For a missing access check it is the identical last request, but without the login or "
                "with another user's, and it has to be refused. Leave it empty if there is no such request: a person then has to judge."},
}


def parse(number: int, given: Any) -> Finding:
    """Raises ValueError with a text for the model."""
    _keys(given, FIELDS, "the finding")
    title = _text(given["title"], "title", 200)
    if "\n" in title:
        raise ValueError("title must be one line")
    if not isinstance(given["cwe"], str) or not (named := re.fullmatch(r"CWE-([1-9]\d{0,3})", given["cwe"])):
        raise ValueError("cwe must look like CWE-89")
    if not isinstance(given["cvss"], str):
        raise ValueError("cvss must be text")
    try:
        cvss.parse(given["cvss"])
    except ValueError as error:
        raise ValueError(f"cvss {error}") from error
    return Finding(
        number, title, int(named[1]), given["cvss"], _text(given["impact"], "impact"), _text(given["fix"], "fix"),
        tuple(_ask(item, f"attack {place}") for place, item in _list(given["attack"], "attack", 1, MOST_REQUESTS)),
        tuple(_expect(item, f"expect {place}") for place, item in _list(given["expect"], "expect", 1, MOST_EXPECTATIONS)),
        tuple(_ask(item, f"control {place}") for place, item in _list(given["control"], "control", 0, MOST_REQUESTS)))


def _keys(given: Any, wanted: Any, where: str) -> None:
    if not isinstance(given, dict) or set(given) != set(wanted):
        raise ValueError(f"{where} takes exactly these fields: {', '.join(wanted)}")


def _list(given: Any, where: str, least: int, most: int) -> list[tuple[int, Any]]:
    if not isinstance(given, list) or not least <= len(given) <= most:
        raise ValueError(f"{where} must be a list of {least} to {most}")
    return list(enumerate(given, 1))


def _text(given: Any, where: str, most: int = MOST_TEXT, empty: bool = False) -> str:
    if not isinstance(given, str) or not (given.strip() or empty):
        raise ValueError(f"{where} must be text" + ("" if empty else " and not empty"))
    if len(given) > most:
        raise ValueError(f"{where} is longer than {most} characters")
    if "\0" in given or given.encode(errors="replace").decode() != given:
        raise ValueError(f"{where} holds characters that cannot be used")
    return given


def _ask(given: Any, where: str) -> Ask:
    _keys(given, ("method", "url", "headers", "body"), where)
    if given["method"] not in METHODS:
        raise ValueError(f"{where}: method must be one of {', '.join(METHODS)}")
    address = _text(given["url"], f"{where}: url", MOST_BYTES)
    if not re.fullmatch(r"https?://[!-~]+", address) or "#" in address:
        raise ValueError(f"{where}: url must start with http:// or https:// and hold no spaces, no # and only ASCII; encode the rest")
    try:
        url = urlsplit(address)
        if not url.hostname or "@" in url.netloc or not port(url):
            raise ValueError
    except ValueError:
        raise ValueError(f"{where}: url must name a host, and no user") from None
    headers = []
    for place, item in _list(given["headers"], f"{where}: headers", 0, 20):
        _keys(item, ("name", "value"), f"{where}: header {place}")
        name, value = item["name"], _text(item["value"], f"{where}: header {place}", MOST_BYTES, empty=True)
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", name) or not re.fullmatch(r"[ -~]*", value):
            raise ValueError(f"{where}: header {place} is not a header")
        if name.lower().replace("_", "-") in RESERVED or name.lower().startswith("proxy-"):
            raise ValueError(f"{where}: the harness sets {name} itself")
        headers.append((name, value))
    body = _text(given["body"], f"{where}: body", MOST_BYTES, empty=True)
    if body and given["method"] in READING:
        raise ValueError(f"{where}: {given['method']} takes no body")
    ask = Ask(given["method"], address, tuple(headers), body)
    if len(json.dumps(given)) > MOST_BYTES:
        raise ValueError(f"{where} is longer than {MOST_BYTES} bytes")
    return ask


def _expect(given: Any, where: str) -> Expect:
    _keys(given, ("part", "name", "test", "value"), where)
    part, test = given["part"], given["test"]
    if part not in PARTS or test not in TESTS:
        raise ValueError(f"{where}: part must be one of {', '.join(PARTS)}, and test one of {', '.join(TESTS)}")
    name, value = _text(given["name"], f"{where}: name", 200, empty=True), _text(given["value"], f"{where}: value")
    if (part == "header") != bool(name):
        raise ValueError(f"{where}: name is the header's name, and empty for status and body")
    if part == "status" and (test != "equals" or not re.fullmatch(r"[1-5]\d\d", value)):
        raise ValueError(f"{where}: a status can only equal a number such as 200")
    return Expect(part, name, test, value)


# --- the judgement -------------------------------------------------------------------------------


def holds(finding: Finding, answer: Answer) -> bool:
    expected = finding.expect
    if finding.cwe in MARKUP:  # markup in plain text or JSON is not run by a browser
        expected += (Expect("header", "Content-Type", "contains", "html"),)
    return all(_holds(expect, answer) for expect in expected)


def _holds(expect: Expect, answer: Answer) -> bool:
    if expect.part == "status":
        found = [str(answer.status)]
    elif expect.part == "body":
        found = [answer.body]
    else:
        found = [value for name, value in answer.headers if name.lower() == expect.name.lower()]
    if expect.test == "equals":
        return expect.value in found
    inside = any(expect.value in text for text in found)
    return inside if expect.test == "contains" else not inside


def doubt(finding: Finding) -> str:
    """Why a replay could not confirm this finding even if everything in it is true, or an empty string.

    Such a finding stays unverified, and a person has to judge it. The control has to rule out the harmless explanation;
    any request to some other page would fail the expectations too, and that would show nothing.
    """
    if all(expect.test == "lacks" for expect in finding.expect):
        return "only_absence"  # also true for an error page
    last = finding.attack[-1]
    if finding.cwe in MARKUP and not any(e.part == "body" and e.test != "lacks" and "<" in e.value for e in finding.expect):
        return "no_markup"
    if finding.cwe == REDIRECT and not any(
            e.part == "header" and e.name.lower() == "location" and e.test != "lacks" and _leaves(e.value, last) for e in finding.expect):
        return "no_redirect"
    if not finding.control or finding.control == finding.attack:
        return "no_control"
    other = finding.control[-1]
    if finding.cwe in ACCESS:
        return "" if last.without_credentials() == other.without_credentials() else "access_not_shown"
    here, there = last.place, other.place
    return "" if here == there or finding.cwe in INPUT_IN_PATH and here[:-1] == there[:-1] else "control_elsewhere"


def _leaves(location: str, ask: Ask) -> bool:
    try:
        host = urlsplit(location).hostname
    except ValueError:
        return False
    return bool(host) and host != urlsplit(ask.url).hostname


def sent(finding: Finding) -> str:
    """Everything that the finding's requests say, as written and decoded."""
    texts = [text for ask in (*finding.attack, *finding.control) for text in (ask.url, ask.body, *(value for _, value in ask.headers))]
    return "\n".join([*texts, *map(unquote_plus, texts)])
