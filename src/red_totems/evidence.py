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
    "not_by_link": "the input, or a header that the request needs, is not one that a link or a form on another site could send, so no victim's browser would",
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

# Not Origin, Referer or Sec-Fetch-Site: from another site they would not say what the finding says, and an app can rely on that.
_OF_BROWSERS = frozenset(("cookie", "accept", "accept-encoding", "accept-language", "user-agent", "cache-control", "pragma", "priority", "dnt",
                          "connection", "upgrade-insecure-requests", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"))
_OF_FORMS = frozenset(("application/x-www-form-urlencoded", "multipart/form-data", "text/plain"))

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
    url, coded = urlsplit(ask.url), quote(value, safe="", errors="replace")  # JSON can hold half a character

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


def _by_link(ask: Ask) -> bool:
    """Whether a link or a form on another site makes a browser send such a request."""
    return ask.method in ("GET", "POST") and all(
        name.lower() in _OF_BROWSERS or name.lower() == "content-type" and value.partition(";")[0].strip().lower() in _OF_FORMS
        for name, value in ask.headers)


def stored(finding: Finding) -> bool:
    """Whether the input goes into an earlier request than the one whose answer is judged, so that it may stay there."""
    place = differing(finding)
    return place is not None and place[0] < len(finding.attack) - 1


def left_behind(finding: Finding, compared: Answer) -> bool:
    """Whether the control's answer may only look like the attack's because an attack was stored, as a guestbook does."""
    place = differing(finding)
    return stored(finding) or place is not None and len(place[2]) >= 4 and place[2] in compared.body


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
    # The last request is the victim's. If the input was stored before, the attacker sent that part.
    if not _by_link(finding.attack[-1]) or not stored(finding) and kind not in ("path", "query", "form"):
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
        for true, false in (conditions(value, turned=bool(number % 2)) for number in range(PAIRS)):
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


def conditions(value: str, turned: bool = False) -> tuple[str, str] | tuple[()]:
    """The input with a condition added that is true, and with one that is false.

    Only something that evaluates SQL can tell them apart: they hold the same words in another order. `turned` writes the
    condition with > for <, so that the true one has the greater word first: an app that only looks at the order of the words
    is wrong about one of the two forms. AND is in capitals, so XPath does not understand it.
    """
    low, high = ("".join([random.choice(first), *random.choices("abcdefghijklmnopqrstuvwxyz", k=5)]) for first in ("abcdefghijklm", "nopqrstuvwxyz"))
    marks = [character for character in value if character in "'\""]
    number = _NUMBER.match(value)
    comment = re.search(r"\s*(?:--|#|/\*)[^\r\n]*\Z", value)
    if comment and (marks or number):
        end, mark, opened = comment.start(), "'", False
    elif marks:
        end, mark, opened = len(value), marks[-1], True
        if value.count(mark) % 2:  # as in O'Hara: it leaves the app's string and does not enter another one
            return ()
    elif number:
        end, mark, opened = len(value), "", False
    else:
        return ()
    sides: tuple[int, ...] = ()
    if read := _read(value):
        sides, end, mark, opened = read.sides, read.end, read.mark, read.opened
    if not mark:
        low, high = str(random.randint(1000, 4999)), str(random.randint(5000, 9999))
    pairs = ((high, low), (low, high)) if turned else ((low, high), (high, low))

    def put_in(one: str, other: str) -> str:
        condition = f" AND {mark}{one}{mark}{'>' if turned else '<'}{mark}{other}"
        pieces, last = [], 0
        for side in sides:
            pieces += [value[last:side], condition, mark]
            last = side
        # Where the app closes the last string, close the value's own one, and leave the last one to the app.
        return "".join([*pieces, value[last:end], mark * opened, condition, "" if opened else mark, value[end:]])
    return put_in(*pairs[0]), put_in(*pairs[1])


# --- taking an input apart as SQL ------------------------------------------------------------------
#
# AND binds more tightly than OR. So in name = 'admin' OR '1'='1' AND ..., a condition at the end decides about the last side only,
# and the row of admin is found whatever it says. It has to stand on every side. That takes the places where OR is an operator.

_NUMBER = re.compile(r"\s*-?\d+\W")
_PIECE = re.compile(r"(?P<gap>\s+|/\*(?:(?!/\*|\*/).)*\*/)|(?P<comment>--|\#|/\*)|(?P<word>[@:]*[\w.]+)|(?P<text>['\"])|(?P<sign>.)", re.DOTALL)
# Databases read these in different ways, or they begin another statement, where OR can be part of a command.
_UNCLEAR = re.compile(r"[\\`\[;$]|/\*[!+]")
# What may follow a text or a number. Anything else there means that the input was cut into the wrong pieces.
_FOLLOWS = frozenset("""OR AND XOR IS IN NOT LIKE ILIKE RLIKE REGEXP GLOB MATCH SIMILAR ESCAPE COLLATE BETWEEN DIV MOD UNION INTERSECT EXCEPT MINUS
                     WHERE FROM GROUP HAVING ORDER ASC DESC LIMIT OFFSET FETCH AS WHEN THEN ELSE END""".split())
_MOST_SIDES = 20  # more would make a request that is too long to be sent


@dataclass(frozen=True)
class _Read:
    sides: tuple[int, ...]  # in front of each OR to which the end of the input does not reach
    end: int  # of the last side
    mark: str  # for the texts in a condition, or nothing if numbers will do
    opened: bool  # whether the app's own mark closes the last string


def _read(value: str) -> _Read | None:
    """The input as a database would read it, or None if that is not certain."""
    if _UNCLEAR.search(value):
        return None
    ways = [mark for mark in "'\"" if mark in value] + [""] * bool(_NUMBER.match(value))
    found = [read for mark in ways if (read := _read_from(value, mark))]
    return found[0] if len(found) == 1 and len(found[0].sides) <= _MOST_SIDES else None


def _read_from(value: str, mark: str) -> _Read | None:
    """As it is read if the app has put it between two of these marks, or None if it makes no sense there."""
    at = 0
    if mark and not (at := _after_text(value, 0, mark)):
        return None  # it never leaves the app's string
    end, before = at, "text" if mark else ""  # of the last piece that is not a gap, and what it was
    groups: list[list[int]] = [[]]  # the places in each bracket that is open. The first also has those in brackets of the app.

    def read(end: int, mark: str, opened: bool = False) -> _Read:
        return _Read(tuple(sorted(place for group in groups for place in group)), end, mark, opened)
    while at < len(value):
        piece = _PIECE.match(value, at)
        assert piece
        kind, text = piece.lastgroup, piece[0]
        at = piece.end()
        if kind == "gap":
            continue
        if kind == "comment":
            return None if re.search(r"[\r\n]", value[at:]) else read(end, "'")
        if kind == "text" or kind == "word" and text[0] in "0123456789.":
            start = piece.start()
            if before == "text" or (before == "word" and end == start and value[start - 1] in "qQ"):
                return None  # two values in a row, or Oracle's q'[...]'
            if kind == "text" and not (at := _after_text(value, at, text)):
                return read(len(value), mark, opened=True) if text == mark else None
            before = "text"
        elif kind == "word":
            if before == "text" and text.upper() not in _FOLLOWS:
                return None
            if text.upper() == "OR":
                if before not in ("text", "word", ")"):
                    return None
                groups[-1].append(end)
            before = "word"
        else:
            if text == "(":
                groups.append([])
            elif text == ")" and len(groups) > 1:
                groups.pop()  # what is in there is one value, and belongs to a side as a whole
            before = text
        end = at
    return None if mark else read(end, "")


def _after_text(value: str, at: int, mark: str) -> int:
    """Behind the mark that closes this string, or 0 if none does. Two marks in a row stand for one in the string."""
    while (at := value.find(mark, at)) >= 0:
        if value[at + 1:at + 2] != mark:
            return at + 1
        at += 2
    return 0


class _Page(HTMLParser):
    def __init__(self, mark: str, body: str) -> None:
        super().__init__()
        self._mark, self._lines, self._inside, self._forbidden, self.found = mark, body.split("\n"), "", False, False
        self._templates = 0  # one can hold others

    def handle_starttag(self, tag: str, attrs: Sequence[tuple[str, str | None]]) -> None:
        if self._inside:
            self._templates += self._inside == tag == "template"
            return
        if tag in _INERT:
            self._inside = tag
        elif tag == "meta":
            given = {name: value or "" for name, value in reversed(attrs)}  # of two with one name, the first counts
            if given.get("http-equiv", "").strip().lower() == "content-security-policy" and _forbids(given.get("content", "")):
                self._forbidden = True
        elif tag == self._mark and not self._forbidden and not self._in_comment() and ("onclick", self._mark) in [(name, (value or "").lower()) for name, value in attrs]:
            self.found = True

    def _in_comment(self) -> bool:
        """Whether a comment or another tag is still open before this tag. A comment inside a script can keep the script open as well."""
        line, column = self.getpos()
        before = "\n".join([*self._lines[:line - 1], self._lines[line - 1][:column]])
        # Browsers read <![CDATA[ and <? as comments that end at the next >.
        return before.rfind("<!--") > before.rfind("-->") or max(map(before.rfind, ("<!", "<?"))) > before.rfind(">")

    def handle_startendtag(self, tag: str, attrs: Sequence[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)  # a browser ignores the slash of <textarea/>

    def handle_endtag(self, tag: str) -> None:
        if tag == self._inside == "template" and self._templates:
            self._templates -= 1
        elif tag == self._inside:
            self._inside = ""


def _header(answer: Answer, wanted: str) -> list[str]:
    return [value for name, value in answer.headers if name.lower() == wanted]


def _forbids(policy: str) -> bool:
    """Whether a Content-Security-Policy (https://www.w3.org/TR/CSP3/) keeps an event handler in an attribute from running."""
    rules: dict[str, list[str]] = {}
    for words in filter(None, (rule.lower().split() for rule in policy.split(";"))):
        rules.setdefault(words[0], words[1:])  # of two with one name, the first counts
    sources = next((rules[name] for name in ("script-src-attr", "script-src", "default-src") if name in rules), None)
    if sources is not None and ("'unsafe-inline'" not in sources or any(
            source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-", "'strict-dynamic'")) for source in sources)):
        return True
    return "allow-scripts" not in rules.get("sandbox", ["allow-scripts"])


def runs(answer: Answer, mark: str) -> bool:
    """Whether a browser would make an element with a working event handler of the tag <mark onclick=mark>."""
    kinds = [value.partition(";")[0].strip().lower() for value in _header(answer, "content-type")]
    saved = any(value.strip().lower().startswith("attachment") for value in _header(answer, "content-disposition"))
    if kinds != ["text/html"] or saved or 300 <= answer.status < 400 or any(
            _forbids(policy) for value in _header(answer, "content-security-policy") for policy in value.split(",")):  # each has to allow it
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
