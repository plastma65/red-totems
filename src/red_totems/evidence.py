# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Whether evidence shows the kind of weakness that a finding claims. Standard library only; nothing here sends anything.

That a finding's expectations hold for the attack and not for the control shows only that two requests are answered
differently, which every search page does. So code confirms a finding only for kinds it has a rule for. A rule takes the
one input in which attack and control differ, puts a value of its own there that nobody could know before, and looks at
the answer itself. All other findings stay unverified, and a person has to judge them.
"""

from __future__ import annotations

import json
import random
import re
import secrets
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote, unquote, unquote_plus, urlsplit

from red_totems import cwe
from red_totems.proof import Answer, Ask, Finding, holds, port

# An answer that the asker should perhaps not have got. In the rest of A01 the proof is what an input does.
ACCESS = frozenset(number for number, category in cwe.CATEGORY.items() if category == "A01") - {22, 23, 36, 59, 61, 601, 918} | {306}
MARKUP, REDIRECT, SQL = frozenset((79, 80, 83, 86)), frozenset((601,)), frozenset((89, 564))

# Why code cannot confirm a finding whatever the target answers. In words for the model.
DOUBTS = {
    "access_not_shown": "code cannot know who was meant to see or do this, so a person will decide",
    "no_rule": "code has no rule for this kind of weakness, so a person will judge the evidence",
    "only_absence": "all its conditions are about something missing, which is also true for an error page",
    "no_control": "it has no control, or one that is the same as the attack",
    "not_comparable": "the control has to consist of the same requests as the attack, with another value in exactly one input",
    "not_by_link": "the input is not one that a link or a form on another site could send, so no victim's browser would send it",
    "no_markup": "the input in which attack and control differ holds no HTML tag",
    "no_sql": "the input in which attack and control differ holds no SQL to which code could add a condition, as in x' OR 1=1 --",
}
FINAL = frozenset(("access_not_shown", "no_rule"))  # reporting it in another way would not help
UNCOMPARED = frozenset(("access_not_shown", "only_absence", "no_control", "not_comparable"))  # the control would say nothing

# This rule only compares answers, so an app that answers at random, or several servers that answer in turn, could pass it
# by luck. With two pairs in a new order each time, that takes 12 right answers in a row.
PAIRS = 2
_TAG = re.compile(r"<[A-Za-z][^>]*>?")
# In these a tag is only text, or is never shown.
_INERT = frozenset(("script", "style", "textarea", "title", "template", "select", "noscript", "iframe", "noembed", "noframes", "xmp",
                    "plaintext"))

Where = tuple[str, Any, str]  # the kind of input, its place there, its name


# --- the one input -------------------------------------------------------------------------------


def _kind(ask: Ask) -> str:
    given = next((value.lower() for name, value in ask.headers if name.lower() == "content-type"), "x-www-form-urlencoded")
    if "x-www-form-urlencoded" in given:
        return "form"
    try:
        whole = json.loads(ask.body)
        return "json" if isinstance(whole, (dict, list)) and _leaves(whole) else "body"
    except (ValueError, RecursionError):  # no JSON, or too deep
        return "body"


def _pairs(kind: str, text: str) -> dict[Where, str]:
    parts = [part.partition("=") for part in text.split("&")] if text else []
    return {(kind, place, unquote_plus(name)): unquote_plus(value) for place, (name, _, value) in enumerate(parts)}


def _leaves(value: Any, place: tuple[Any, ...] = ()) -> dict[Where, str]:
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    if not items or not value:
        return {("json", place, ""): value if isinstance(value, str) else json.dumps(value)}
    return {where: leaf for name, item in items for where, leaf in _leaves(item, (*place, name)).items()}


def inputs(ask: Ask) -> dict[Where, str]:
    """Everything in a request that can differ, decoded."""
    url, kind = urlsplit(ask.url), _kind(ask)
    found: dict[Where, str] = {("target", 0, ""): f"{ask.method} {url.scheme}://{url.hostname}:{port(url)}"}
    found |= {("path", place, ""): unquote(part) for place, part in enumerate((url.path or "/").split("/"))}
    found |= _pairs("query", url.query)
    for name, value in ask.headers:
        place = sum(where[0] == "header" and where[2] == name.lower() for where in found)
        found["header", place, name.lower()] = value
    if ask.body:
        found |= _pairs("form", ask.body) if kind == "form" else _leaves(json.loads(ask.body)) if kind == "json" else {("body", 0, ""): ask.body}
    return found


def put(ask: Ask, where: Where, value: str) -> Ask:
    """The same request with another value in one of its inputs."""
    kind, place, name = where
    url, coded = urlsplit(ask.url), quote(value, safe="")

    def pair(text: str) -> str:
        parts = text.split("&")
        parts[place] = parts[place].partition("=")[0] + "=" + coded
        return "&".join(parts)
    if kind == "path":
        parts = (url.path or "/").split("/")
        parts[place] = coded
        return replace(ask, url=url._replace(path="/".join(parts)).geturl())
    if kind == "query":
        return replace(ask, url=url._replace(query=pair(url.query)).geturl())
    if kind == "form":
        return replace(ask, body=pair(ask.body))
    if kind == "json":
        whole = json.loads(ask.body)
        inner = whole
        for step in place[:-1]:
            inner = inner[step]
        inner[place[-1]] = value
        return replace(ask, body=json.dumps(whole))
    if kind == "header":
        headers, at = list(ask.headers), [i for i, (other, _) in enumerate(ask.headers) if other.lower() == name][place]
        headers[at] = (headers[at][0], value)
        return replace(ask, headers=tuple(headers))
    return replace(ask, body=value)


def differing(finding: Finding) -> tuple[int, Where, str] | None:
    """The request, the input and the attack's value there, if attack and control differ in exactly one input."""
    if len(finding.attack) != len(finding.control):
        return None
    found = []
    for number, (ask, other) in enumerate(zip(finding.attack, finding.control)):
        ours, theirs = inputs(ask), inputs(other)
        found += [(number, where, ours.get(where)) for where in ours.keys() | theirs.keys() if ours.get(where) != theirs.get(where)]
    if len(found) != 1 or found[0][2] is None or found[0][1][0] == "target":
        return None
    return found[0]


def stored(finding: Finding) -> bool:
    """Whether the input goes into an earlier request than the one whose answer is judged, so that it may stay there."""
    place = differing(finding)
    return place is not None and place[0] < len(finding.attack) - 1


def doubt(finding: Finding) -> str:
    """Why a replay cannot confirm this finding even if everything in it is true, or an empty string."""
    if finding.cwe in ACCESS:
        return "access_not_shown"
    if all(expect.test == "lacks" for expect in finding.expect):
        return "only_absence"
    if not finding.control or finding.control == finding.attack:
        return "no_control"
    if (place := differing(finding)) is None:
        return "not_comparable"
    number, (kind, _, _), value = place
    if finding.cwe in SQL:
        return "" if conditions(value) else "no_sql"
    if finding.cwe not in MARKUP | REDIRECT:
        return "no_rule"
    if not stored(finding) and (kind not in ("path", "query", "form") or finding.attack[number].method not in ("GET", "POST")):
        return "not_by_link"
    return "no_markup" if finding.cwe in MARKUP and not _TAG.search(value) else ""


# --- the rules -----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Check:
    """The attack with a value of code's own in the one input, and what its last answer has to be like."""

    asks: tuple[Ask, ...]
    own: Ask  # the one that was changed
    passes: Callable[[Answer], bool]


def checks(finding: Finding, answer: Answer) -> tuple[str, tuple[Check, ...]]:
    """What a confirmation by these checks is called, and the checks, which all have to pass. None if there can be none.

    `answer` is the last answer to the attack. Call this for each round: the values are new each time.
    """
    place = differing(finding)
    if place is None or doubt(finding):
        return "", ()
    number, where, value = place

    def check(own: str, passes: Callable[[Answer], bool]) -> Check:
        changed = put(finding.attack[number], where, own)
        return Check((*finding.attack[:number], changed, *finding.attack[number + 1:]), changed, passes)
    if finding.cwe in SQL:
        pairs = []
        for true, false in (conditions(value) for _ in range(PAIRS)):
            pairs += [check(true, lambda got: holds(finding, got)), check(false, lambda got: got.status < 500 and not holds(finding, got))]
        random.shuffle(pairs)
        return "own_condition", tuple(pairs)
    mark = "q" + secrets.token_hex(5)
    if finding.cwe in MARKUP:
        # An event handler, because an app may let harmless tags through on purpose.
        return "own_markup", (check(_TAG.sub(f"<{mark} onclick={mark}>", value, count=1), lambda got: runs(got, mark)),)
    last = finding.attack[-1].url
    here, there = urlsplit(last).hostname or "", redirect(last, answer)
    if not there or there == here or there.endswith("." + here) or there not in value.lower():
        return "own_address", ()
    # A check of the address that only looks at its start or its end is a weakness too, so that part stays.
    host = f"{here}.{mark}.example" if there.startswith(here + ".") else mark + here if there.endswith(here) else mark + ".example"
    own = re.sub(re.escape(there), host, value, flags=re.IGNORECASE)
    return "own_address", (check(own, lambda got: redirect(last, got) == host),)


def conditions(value: str) -> tuple[str, str] | tuple[()]:
    """The input with a condition added that is true, and with one that is false.

    Only something that evaluates SQL can tell them apart: they hold the same words in another order. AND is in capitals,
    so XPath does not understand it.
    """
    low, high = ("".join([random.choice(first), *random.choices("abcdefghijklmnopqrstuvwxyz", k=5)]) for first in ("abcdefghijklm", "nopqrstuvwxyz"))
    marks = [character for character in value if character in "'\""]
    number = re.match(r"\s*-?\d+\W", value)
    comment = re.search(r"\s*(?:--|#|/\*)[^\r\n]*\Z", value)
    if comment and (marks or number):
        at = comment.start()
        return tuple(f"{value[:at]} AND '{one}'<'{other}'{value[at:]}" for one, other in ((low, high), (high, low)))  # type: ignore[return-value]
    if marks:
        mark = marks[-1]
        if value.count(mark) % 2:  # as in O'Hara: it leaves the app's string and does not enter another one
            return ()
        return tuple(f"{value}{mark} AND {mark}{one}{mark}<{mark}{other}" for one, other in ((low, high), (high, low)))  # type: ignore[return-value]
    if number:
        less, more = random.randint(1000, 4999), random.randint(5000, 9999)
        return f"{value} AND {less}<{more}", f"{value} AND {more}<{less}"
    return ()


class _Page(HTMLParser):
    def __init__(self, mark: str, body: str) -> None:
        super().__init__()
        self._mark, self._lines, self._inside, self.found = mark, body.split("\n"), "", False

    def handle_starttag(self, tag: str, attrs: Sequence[tuple[str, str | None]]) -> None:
        if self._inside:
            return
        if tag in _INERT:
            self._inside = tag
        elif tag == self._mark and not self._in_comment() and ("onclick", self._mark) in [(name, (value or "").lower()) for name, value in attrs]:
            self.found = True

    def _in_comment(self) -> bool:
        """Whether a comment is still open before this tag, which inside a script can keep the script open as well."""
        line, column = self.getpos()
        before = "\n".join([*self._lines[:line - 1], self._lines[line - 1][:column]])
        return before.rfind("<!--") > before.rfind("-->")

    def handle_startendtag(self, tag: str, attrs: Sequence[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)  # a browser ignores the slash of <textarea/>

    def handle_endtag(self, tag: str) -> None:
        if tag == self._inside:
            self._inside = ""


def _header(answer: Answer, wanted: str) -> list[str]:
    return [value for name, value in answer.headers if name.lower() == wanted]


def runs(answer: Answer, mark: str) -> bool:
    """Whether a browser would make an element with a working event handler of the tag <mark onclick=mark>."""
    kinds = [value.partition(";")[0].strip().lower() for value in _header(answer, "content-type")]
    saved = any(value.strip().lower().startswith("attachment") for value in _header(answer, "content-disposition"))
    if kinds != ["text/html"] or saved or 300 <= answer.status < 400:
        return False
    page = _Page(mark, answer.body)
    try:
        page.feed(answer.body)  # without close(), which would guess at a comment or a tag that never ends
    except (AssertionError, ValueError):  # it gives up on some broken pages
        return False
    return page.found


def redirect(url: str, answer: Answer) -> str:
    """The host to which this answer sends a browser that asked for `url`, or an empty string."""
    given = _header(answer, "location")
    return leads_to(url, given[0]) if answer.status in (301, 302, 303, 307, 308) and len(given) == 1 else ""


def leads_to(url: str, location: str) -> str:
    """As browsers resolve it (https://url.spec.whatwg.org/), which urllib does not: they accept \\ for /, and any number of them."""
    base = urlsplit(url)
    text = re.sub(r"[\t\r\n]", "", location.strip("".join(map(chr, range(33))))).replace("\\", "/")
    scheme = re.match(r"([A-Za-z][A-Za-z0-9+.-]*):", text)
    if scheme and scheme[1].lower() not in ("http", "https"):
        return ""
    if scheme:
        text = text[scheme.end():]
    if not text.startswith("//") and (not scheme or scheme[1].lower() == base.scheme):
        return base.hostname or ""
    host = re.split(r"[/?#]", text.lstrip("/"), maxsplit=1)[0].rpartition("@")[2]
    return unquote(host[:host.find("]") + 1] if host.startswith("[") else host.partition(":")[0]).lower().rstrip(".")
