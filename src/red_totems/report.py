# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The report for the client, in Vietnamese and English and as JSON, made from the results of a replay.

What a model or a target wrote is not trusted here either. In Markdown it appears only inside code, where nobody's
links, images, HTML or headings work, and characters that do not print are spelled out. Nothing that only the target
said is quoted, and what looks like a secret is left out. That is a guess at best: a person has to read the report
before it is sent.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import textwrap
import unicodedata
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus, unquote, unquote_plus

from red_totems import audit, cvss, cwe, signing
from red_totems.errors import Refused
from red_totems.proof import CONFIRMED, NOT_REPRODUCED, UNVERIFIED, Ask, Expect, Finding, parse, sent
from red_totems.replay import FORMAT, MOST_SENT, RESULTS, ROUNDS

HIDDEN = "[hidden]"
LEAST_SECRET = 6  # shorter ones, such as the "x" in password=x, would blot out ordinary words
SECRET_NAMES = frozenset(("pass", "passwd", "password", "passphrase", "pwd", "pw", "psw", "pword", "userpw", "authcode", "secret", "token", "key", "apikey", "session", "sessionid",
                          "sid", "auth", "authorization", "cookie", "otp", "pin", "credential", "credentials", "jwt", "csrf", "xsrf",
                          "signature", "sig", "passcode", "mk", "mapin", "maotp", "matma"))
# These give a name away wherever they are in it, as in "accesstoken" or "mat_khau_moi". Vietnamese ones without marks.
SECRET_PARTS = ("password", "passwd", "pswd", "userpwd", "newpwd", "passphrase", "secret", "token", "apikey", "session", "cookie", "credential", "signature",
                "matkhau", "bimat", "maxacnhan", "maxacthuc", "khoaapi", "phiendangnhap")
# In a path, what follows such a word is often all it takes to use the address, unless it is an ordinary word.
TELLING = frozenset(("reset", "invite", "invitation", "verify", "confirm", "confirmation", "activate", "magic", "unsubscribe", "share",
                     "xacnhan", "xacthuc", "kichhoat", "datlai", "loimoi"))
ORDINARY = frozenset(("callback", "change", "create", "delete", "forgot", "logout", "refresh", "request", "resend", "revoke", "signin",
                      "signup", "status", "update", "validate"))
# A name and its value within some other text. The value is only looked at, so that it can hold a name as well.
_VALUES = (
    # password=x, "token": "x", also with escaped quotes
    re.compile(r"""(?<![\w.-])([\w.-]+)[\\"'\]]*\s*(?:=>|[=:])\s*(?=(?P<quote>\\*["'])(?P<value>.*?)(?:(?<!\\)(?P=quote)|\Z))""", re.DOTALL),
    re.compile(r"""(?<![\w.-])([\w.-]+)[\\"'\]]*\s*(?:=>|[=:])\s*(?=(?:(?:bearer|basic)\s+)?(?P<value>[^\s"'\\&;,<>(){}]+))""", re.IGNORECASE),
    # <password>x</password>
    re.compile(r"<([\w.:-]+)[^<>]*>(?=(?:<!\[CDATA\[)?(?P<value>.*?)(?:</|\]\]>|\Z))", re.DOTALL),
    # name="password", an empty line, and x, as in a multipart body
    re.compile(r"""\bname=["']?([^"'\r\n;]+)[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n(?=(?P<value>.*?)(?:\r?\n--|\Z))""", re.DOTALL),
)
_IN_ADDRESS = re.compile(r"://[^/\s:@]*:(?P<value>[^/\s@]+)@")  # http://user:x@host
_NO_VALUE = re.compile(r"\$\w+|\[?String!?\]?!?|\[hidden\]?")  # a variable or a type in GraphQL, or already left out
HARMLESS = re.compile(r"(?i)CVE-\d{4}-\d{4,}|argon2id")


def load(folder: Path, trust: signing.TrustStore) -> dict[str, Any]:
    """The report's content, from a finished replay whose log vouches for its results."""
    chain, entries = audit.read(folder)
    if not signing.verify_seal(folder, chain, trust):
        raise Refused("not_sealed", f"the run in {folder} was never finished, so nothing vouches for its results")
    expected = next((entry["data"]["results_sha256"] for entry in entries if entry["event"] == "replay_ended"), None)
    if not expected:
        raise Refused("no_results", f"{folder} is not the folder of a replay; `red-totems replay` makes one")
    try:
        data = (folder / RESULTS).read_bytes()
    except OSError as error:
        raise Refused("results_unreadable", f"cannot read {folder / RESULTS}: {error.strerror}") from error
    if hashlib.sha256(data).hexdigest() != expected:
        raise Refused("results_changed", f"{folder / RESULTS} is not the file that the run's log names")
    results = json.loads(data)
    if results.get("format") != FORMAT:
        raise Refused("results_unreadable", f"{folder / RESULTS} was written by another version")
    return build(results, entries, folder.resolve().name, chain.head)


def write(folder: Path, content: dict[str, Any]) -> list[Path]:
    texts = {f"report.{language}.md": markdown(content, language) for language in LANGUAGES}
    texts["report.json"] = json.dumps(content, indent=2) + "\n"
    paths = [folder / name for name in texts]
    if there := [str(path) for path in paths if path.exists()]:
        raise Refused("file_exists", f"already there, perhaps with your changes: {', '.join(there)}")
    try:
        for path, text in zip(paths, texts.values()):
            with open(path, "x", encoding="utf-8", newline="\n") as file:
                file.write(text)
    except OSError as error:
        raise Refused("cannot_write", f"cannot write to {folder}: {error.strerror}") from error
    return paths


def build(results: dict[str, Any], entries: list[dict[str, Any]], run: str, head: str) -> dict[str, Any]:
    """Everything the report says, without what has to stay out of it. The same for every language."""
    started, ended = entries[0], entries[-1]
    parsed = [(result, parse(result["number"], result["finding"])) for result in results["results"]]
    secrets: set[str] = set()  # of all findings: what one has to hide, another may mention
    for result, finding in parsed:
        _evidence(result, finding, secrets)
    secrets |= {code(secret) for secret in secrets for code in (lambda text: quote_plus(text, errors="replace"), lambda text: quote(text, safe="", errors="replace"))}  # as in an address
    # Longest first, so that no part of a longer one is left standing.
    known = sorted((secret for secret in secrets if len(secret) >= LEAST_SECRET), key=lambda secret: (-len(secret), secret))
    found = [_finding(result, finding, known) for result, finding in parsed]
    order = (CONFIRMED, UNVERIFIED, NOT_REPRODUCED)
    found.sort(key=lambda finding: (order.index(finding["status"]), -finding["score"], finding["number"]))
    return {
        "engagement": started["data"]["engagement"], "client": results["client"], "contract": results["contract"],
        "operator": started["data"]["operator"], "manifest_sha256": started["data"]["manifest_sha256"],
        "agent_run": results["source"], "replay": {"run": run, "head": head, "started": started["ts"], "ended": ended["data"]["reason"]},
        "counts": {status: sum(finding["status"] == status for finding in found) for status in order}, "findings": found}


# --- what stays out ------------------------------------------------------------------------------


def _evidence(result: dict[str, Any], finding: Finding, secrets: set[str]) -> tuple[list[Any], ...]:
    """Attack, control, code's own requests and expectations without the values that may be secret, which are added to `secrets`."""
    own = [Ask(ask["method"], ask["url"], tuple((name, value) for name, value in ask["headers"]), ask["body"]) for ask in result["own"]]
    said = sent(finding)
    return (*([_request(ask, secrets) for ask in asks] for asks in (finding.attack, finding.control, own)),
            [_expectation(expect, said, secrets) for expect in finding.expect])


def _finding(result: dict[str, Any], finding: Finding, known: list[str]) -> dict[str, Any]:
    def hide(value: Any) -> Any:
        if isinstance(value, str):
            for secret in known:
                value = value.replace(secret, HIDDEN)
            return value
        if isinstance(value, list):
            return [hide(item) for item in value]
        return {name: hide(item) for name, item in value.items()} if isinstance(value, dict) else value
    attack, control, own, expected = map(hide, _evidence(result, finding, set()))
    shown = json.dumps([attack, control], ensure_ascii=False)

    def prose(text: str) -> str:
        return re.sub(r"[\w+~!$%^*@#-]{8,}", lambda word: HIDDEN if _secretive(word[0]) and word[0] not in shown else word[0], hide(text))
    score = cvss.score(finding.cvss)
    return {
        "number": finding.number, "status": result["status"], "reason": result["reason"], "detail": result["detail"],
        "title": prose(finding.title), "cwe": finding.cwe, "owasp": cwe.owasp(finding.cwe),
        "cvss": finding.cvss, "score": score, "severity": cvss.severity(score),
        "impact": prose(finding.impact), "fix": prose(finding.fix), "attack": attack, "expect": expected, "control": control, "own": own,
        "may_change_data": finding.changes}


def _secretive(word: str) -> bool:
    """Like a generated password, a token, or a telephone number."""
    digits = sum(character.isdigit() for character in word)
    return not HARMLESS.fullmatch(word) and (digits >= 8 or digits > 0 and any(character.isalpha() for character in word))


def _named_secret(name: str) -> bool:
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", _plain(unquote_plus(name)))
    whole = "".join(words).lower()
    return bool(SECRET_NAMES & {whole, *(word.lower() for word in words)}) or any(part in whole for part in SECRET_PARTS) or (
        whole.endswith("pass") and whole not in ("bypass", "compass", "trespass", "surpass", "encompass", "overpass", "underpass"))


def _plain(text: str) -> str:
    """Vietnamese without its marks."""
    letters = unicodedata.normalize("NFD", text.replace("đ", "d").replace("Đ", "D"))
    return "".join(letter for letter in letters if not unicodedata.combining(letter))


def _telling(name: str) -> bool:
    return _named_secret(name) or re.sub(r"[\W_]", "", _plain(unquote(name)).lower()) in TELLING


def _within(text: str) -> list[tuple[int, int]]:
    """Where in some text, of whatever format, the values of secret names are."""
    found = [match.span("value") for pattern in _VALUES for match in pattern.finditer(text) if _named_secret(match[1])]
    found += [match.span("value") for match in _IN_ADDRESS.finditer(text)]
    return sorted((start, end) for start, end in found if text[start:end].strip() and not _NO_VALUE.fullmatch(text[start:end]))


def _random(text: str) -> bool:
    """Like an identifier that nobody could guess, such as a token or a UUID, and unlike the words of an address."""
    return bool(re.fullmatch(r"[\w-]{12,}", text)) and any(
        any(character.isdigit() for character in part) and any(character.isalpha() for character in part) for part in re.split("[_-]", text))


def _in_header(name: str, value: str) -> set[str]:
    """What a header's value holds that is secret by itself, and may be quoted without the rest."""
    found, name = {value}, name.lower()
    if name in ("cookie", "set-cookie"):
        found |= {part.partition("=")[2].strip().strip('"') for part in value.split(";")}
    elif name.endswith("authorization"):
        scheme, _, rest = value.strip().partition(" ")
        found.add(rest.strip())
        found |= set(re.findall(r'=\s*"([^"]+)"', rest))
        if scheme.lower() == "basic":
            try:
                pair = base64.b64decode(rest.strip() + "==").decode(errors="replace")
                found |= {pair, pair.partition(":")[2]}
            except ValueError:
                pass
    return found


def _request(ask: Ask, secrets: set[str]) -> dict[str, Any]:
    def keep_out(value: str) -> str:
        secrets.update((value, unquote_plus(value)))
        return HIDDEN if value else value

    def check(name: str, value: str) -> str:
        return keep_out(value) if _named_secret(name) or _random(unquote_plus(value)) else inside(value)

    def inside(text: str, layers: int = 3) -> str:
        """Without the secrets in a value that is itself an address, JSON, a query or the like."""
        shown, last = "", 0
        for start, end in _within(text):
            keep_out(text[start:end])
            if end > last:
                shown, last = shown + text[last:max(start, last)] + HIDDEN, end
        shown += text[last:]
        if "://" in shown or shown.startswith("/"):
            place, question, query = shown.partition("?")
            shown = path(place) + question + query
        # Percent signs can hide one from the patterns. Then nothing of the value is shown, nor if there is no end to them.
        decoded = unquote_plus(shown)
        return shown if decoded == shown or layers and inside(decoded, layers - 1) == decoded else HIDDEN

    def named(name: str) -> str:
        """A name can be a token as well. Words that end with a number, as in address_line2_extra, are ordinary ones."""
        plain = unquote_plus(name)
        ordinary = re.fullmatch(r"[A-Za-z]+\d{0,3}(?:[_-]+[A-Za-z]+\d{0,3})*", plain)
        return keep_out(name) if _random(plain) and not ordinary else inside(name)

    def header(name: str, value: str) -> str:
        if _named_secret(name):
            for part in _in_header(name, value):
                keep_out(part)
            return HIDDEN
        return check(name, value)

    def path(text: str) -> str:
        def key(before: str, part: str) -> bool:
            return len(part) >= LEAST_SECRET and _telling(before) and not (_telling(part) or part.lower() in ORDINARY or part == HIDDEN)
        parts = text.split("/")
        return "/".join(keep_out(part) if _random(unquote(part)) or key(before, part) else inside(part)
                        for before, part in zip(["", *parts], parts))

    def form(text: str) -> str:
        parts = [part.partition("=") for part in text.split("&")]
        # Without a =, all of it is the name: a token as the whole query, or JSON that nobody declared.
        return "&".join(named(name) + equals + check(name, value) if equals else check("", name) for name, equals, value in parts)

    def walk(value: Any, hidden: bool = False) -> Any:
        if isinstance(value, dict):
            return {named(name): walk(item, hidden or _named_secret(name)) for name, item in value.items()}
        if isinstance(value, list):
            return [walk(item, hidden) for item in value]
        text = value if isinstance(value, str) else json.dumps(value)
        return keep_out(text) if hidden or _random(text) else inside(value) if isinstance(value, str) else value
    address, question, query = ask.url.partition("?")
    host, slash, place = address.partition("://")[2].partition("/")
    address = f"{address.partition('://')[0]}://{host}{slash}{path(place)}"
    kind = next((value.lower() for name, value in ask.headers if name.lower() == "content-type"), "x-www-form-urlencoded")
    body = ask.body
    if "x-www-form-urlencoded" in kind and not body.lstrip().startswith(("{", "[", "<")):  # JSON is often sent without saying so
        body = form(body)
    else:
        try:
            body = json.dumps(walk(json.loads(body)), ensure_ascii=False) if body else ""
        except (ValueError, RecursionError):  # some other form: all or nothing
            shown = inside(body)
            body = keep_out(body) if shown != body or any(_named_secret(word) for word in re.findall(r"\w+", body)) else body
    return {"method": ask.method, "url": address + question + form(query),
            "headers": [[name, header(name, value)] for name, value in ask.headers], "body": body}


def _expectation(expect: Expect, said: str, secrets: set[str]) -> dict[str, str]:
    """The value is shown only if the request held it. Otherwise it is something the target said, perhaps to nobody else."""
    value = expect.value
    if expect.part != "status" and value not in said:
        # The agent may repeat only the telling part of it elsewhere, as in "the password is x". An ordinary word is none.
        last = re.split("[:=]", value)[-1].strip("\"' ")
        secrets |= {value, *(value[start:end] for start, end in _within(value)), *([last] if _secretive(last) else [])}
        value = HIDDEN
    return {"part": expect.part, "name": expect.name, "test": expect.test, "value": value}


# --- Markdown ------------------------------------------------------------------------------------


def _visible(text: str) -> str:
    return "".join(character if character.isprintable() or character == "\n" else "    " if character == "\t"
                   else f"\\u{ord(character):04x}" for character in text)


def _fence(text: str, least: int) -> str:
    return "`" * max(least, 1 + max(map(len, re.findall("`+", text)), default=0))


def span(text: str) -> str:
    """Untrusted text as code within a line."""
    text = _visible(text).replace("\n", " ") or " "
    fence = _fence(text, 1)
    space = " " if text[0] in "` " or text[-1] in "` " else ""
    return f"{fence}{space}{text}{space}{fence}"


def block(text: str, wrap: bool = False) -> str:
    """Untrusted text as code of its own."""
    text = _visible(text)
    if wrap:
        text = "\n".join(textwrap.fill(line, 100, break_long_words=False, break_on_hyphens=False) for line in text.split("\n"))
    fence = _fence(text, 3)
    return f"{fence}text\n{text}\n{fence}"


def _as_text(request: dict[str, Any]) -> str:
    lines = [f"{request['method']} {request['url']}", *(f"{name}: {value}" for name, value in request["headers"])]
    return "\n".join([*lines, *(["", request["body"]] if request["body"] else [])])


def markdown(content: dict[str, Any], language: str) -> str:
    say: Callable[..., str] = lambda key, **values: LANGUAGES[language][key].format(**values)
    replay, counts, findings = content["replay"], content["counts"], content["findings"]
    parts = [
        f"# {say('heading')} {span(content['engagement'])}", say("intro"),
        "\n".join(f"- {say(label)}: {value}" for label, value in (
            ("client", span(content["client"])), ("contract", span(content["contract"])), ("operator", span(content["operator"])),
            ("manifest", span(content["manifest_sha256"])),
            ("agent_run", f"{span(content['agent_run']['run'])}, {say('hash')} {span(content['agent_run']['head'])}"),
            ("replay", f"{span(replay['run'])}, {replay['started'][:16].replace('T', ' ')} UTC, {say('hash')} {span(replay['head'])}"))),
    ]
    if replay["ended"] != "finished":
        parts.append(say("early", reason=span(replay["ended"])))
    parts += [f"## {say('summary')}", "\n".join(f"- {say(status)}: {counts[status]}" for status in counts)]
    if findings:
        rows = [say("columns"), "|---|---|---|---|---|"]
        for finding in findings:
            rows.append(f"| {finding['number']} | {say(finding['status'])} | {_severity(finding, say)} | CWE-{finding['cwe']} "
                        f"| {finding['owasp'] or '-'} |")
        parts.append("\n".join(rows))
    for status in (CONFIRMED, UNVERIFIED, NOT_REPRODUCED):
        if some := [finding for finding in findings if finding["status"] == status]:
            parts += [f"## {say('section_' + status)}", say("about_" + status, rounds=ROUNDS)]
            for finding in some:
                parts += _described(finding, say)
    parts += [f"## {say('limits')}", say("limits_text")]
    return "\n\n".join(parts) + "\n"


def _severity(finding: dict[str, Any], say: Callable[..., str]) -> str:
    return "-" if finding["status"] == NOT_REPRODUCED else f"{say(finding['severity'])} ({finding['score']:.1f})"


def _described(finding: dict[str, Any], say: Callable[..., str]) -> list[str]:
    reason = say("why_" + finding["reason"], detail=span(finding["detail"]))
    parts = [f"### {finding['number']}. {span(finding['title'])}"]
    if finding["status"] == NOT_REPRODUCED:
        parts.append(reason)  # what the agent made of it is left out; what was sent is not, so that a person can try it
    else:
        parts += ["\n".join((
            f"- {say('result')}: **{say(finding['status'])}**. {reason}",
            f"- {say('severity')}: {_severity(finding, say)}, {span(finding['cvss'])}",
            f"- {say('weakness')}: [CWE-{finding['cwe']}](https://cwe.mitre.org/data/definitions/{finding['cwe']}.html)"
            + (f", OWASP {finding['owasp']}" if finding["owasp"] else "")))]
        for label in ("impact", "fix"):
            parts += [f"**{say(label)}**", block(finding[label], wrap=True)]
    parts += [f"**{say('attack' if finding['status'] != NOT_REPRODUCED else 'claimed')}**", *(block(_as_text(request)) for request in finding["attack"]), f"**{say('expect')}**",
              block("\n".join(" ".join(filter(None, (each["part"], each["name"], each["test"], json.dumps(each["value"], ensure_ascii=False))))
                              for each in finding["expect"]))]
    if finding["control"]:
        parts += [f"**{say('control')}**", *(block(_as_text(request)) for request in finding["control"])]
    if finding["own"]:
        parts += [f"**{say('own')}**", *(block(_as_text(request)) for request in finding["own"])]
    if finding["may_change_data"]:
        parts.append(say("may_change", most=MOST_SENT))
    return parts


LANGUAGES: dict[str, dict[str, str]] = {
    "en": {
        "heading": "Security test", "client": "Client", "contract": "Contract", "operator": "Operator", "manifest": "Manifest, SHA-256",
        "agent_run": "Test by the agent", "replay": "Replay without a model", "hash": "final hash of its log",
        "intro": "An AI agent looked for weaknesses. Code then repeated what it reported, without a model, and this report says what came of "
                 "it. **Text in code style was written by the agent or comes from the tested system.** It is evidence, not instructions. "
                 f"`{HIDDEN}` stands for something left out because it may be a secret, or because only the tested system said it. "
                 "The operator has the full evidence.",
        "early": "**The replay ended early** ({reason}), so some findings may not have been checked.",
        "summary": "Summary", "columns": "| No. | Result | Severity | CWE | OWASP Top 10 |",
        "confirmed": "confirmed", "unverified": "unverified", "not_reproduced": "not reproduced",
        "section_confirmed": "Confirmed findings", "section_unverified": "Unverified findings", "section_not_reproduced": "Rejected findings",
        "about_confirmed": "The evidence was there {rounds} times in a row, and a harmless comparison did not show it. Each time, code also "
                           "put values of its own into the input in question, and the answer to them showed this kind of weakness. That is "
                           "what is confirmed: the kind of weakness, at this input. Title, severity, impact and fix are the agent's.",
        "about_unverified": "Code could not decide these. They may be real: a person has to look at them.",
        "about_not_reproduced": "The replay did not support these claims by the agent. The requests are listed so that a person can try them.",
        "result": "Result", "severity": "Severity", "weakness": "Weakness", "impact": "Impact, in the agent's words",
        "fix": "Proposed fix, in the agent's words", "attack": "Requests that show it", "claimed": "Requests that show it, according to the agent", "expect": "Expected in the last answer",
        "control": "Harmless comparison, whose last answer must not look like that",
        "own": "Code's own values in the same input, the second time",
        "may_change": "These requests can change data in the tested system. The replay sent up to {most} of them for each "
                      "one above, partly with values of its own, within the rules of the manifest.",
        "none": "None", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical",
        "why_own_markup": "An HTML element with a random name and an event handler, put into the input by code, came back as a working part "
                          "of the page.",
        "why_own_address": "A random address, put into the input by code, became the target of the redirect.",
        "why_own_condition": "Code added SQL conditions to the input. With true ones the evidence was there, with false ones it was not.",
        "why_not_tied": "The evidence was there, and the comparison did not show it. But with a value of code's own in the input, the answer did "
                        "not show this kind of weakness. There may be another explanation, or something that stops it, such as a "
                        "Content-Security-Policy.",
        "why_left_behind": "The comparison gave the same evidence, but perhaps only because the attack had stored something before.",
        "why_no_rule": "The evidence was repeated, and the comparison did not show it. But code has no rule that tells whether this kind of "
                       "weakness is behind it.",
        "why_not_by_link": "The evidence was repeated, but it needs a request that a link or a form on another site cannot send.",
        "why_not_shown": "The answer did not look as the agent had said.",
        "why_only_once": "The evidence was there the first time, but not the second.",
        "why_control_passed": "The harmless comparison gave the same evidence, so it proves nothing.",
        "why_control_failed": "The harmless comparison ended in a server error, so it shows nothing.",
        "why_refused": "The proxy did not let a request through: {detail}.",
        "why_no_answer": "A request got no usable answer.",
        "why_code_failed": "The finding holds something that code cannot work with.", "why_run_ended": "The replay ended before this finding was decided.",
        "why_only_absence": "The evidence is only that something is missing, which is also true for an error page.",
        "why_no_markup": "The input in question holds no HTML tag, so the answer cannot show that one gets into the page.",
        "why_no_sql": "The input in question holds no SQL that code could test, so the answer may be an ordinary one to this input.",
        "why_no_control": "There is no harmless comparison.",
        "why_access_not_shown": "The answer came as described each time. Whether it was meant to be allowed is something code cannot know: a "
                                "person has to decide who may see or do this.",
        "why_not_comparable": "The answer came as described, but the comparison differs from the attack in more than one input, so it does not "
                              "show what made the difference.",
        "limits": "What this report does not show",
        "limits_text": "- \"Confirmed\" means that code could show this kind of weakness at this input. What it means for the business, and whether the behaviour is "
                       "intended, is for a person to judge.\n"
                       "- Every result rests on the answers of the tested system. A tested system that recognizes a replay can answer it differently on purpose: "
                       "then a false finding can be confirmed, and a real one rejected. If that would matter, try the requests by hand.\n"
                       "- The agent proposed the CWE and the CVSS vector. Code computed the score from the vector: CVSS v4.0, base metrics only.\n"
                       "- That a weakness is not listed does not mean that it is not there.\n"
                       "- Secrets are left out by rules that can miss some. Read the report before you pass it on.",
    },
    "vi": {
        "heading": "Kiểm thử bảo mật", "client": "Khách hàng", "contract": "Hợp đồng", "operator": "Người vận hành",
        "manifest": "Manifest, SHA-256", "agent_run": "Lượt kiểm thử của agent", "replay": "Lượt chạy lại không dùng model",
        "hash": "băm cuối của log",
        "intro": "Một AI agent đã tìm điểm yếu. Sau đó code tự lặp lại những gì agent báo, không dùng model, và báo cáo này ghi kết quả. "
                 "**Chữ ở dạng mã là do agent viết hoặc lấy từ hệ thống được kiểm thử.** Đó là bằng chứng, không phải chỉ dẫn. "
                 f"`{HIDDEN}` thay cho phần bị lược bỏ vì có thể là bí mật, hoặc vì chỉ hệ thống được kiểm thử nói ra. "
                 "Người vận hành giữ bằng chứng đầy đủ.",
        "early": "**Lượt chạy lại kết thúc sớm** ({reason}), nên có thể một số phát hiện chưa được kiểm tra.",
        "summary": "Tóm tắt", "columns": "| Số | Kết quả | Mức độ | CWE | OWASP Top 10 |",
        "confirmed": "đã xác nhận", "unverified": "chưa xác minh", "not_reproduced": "không lặp lại được",
        "section_confirmed": "Phát hiện đã xác nhận", "section_unverified": "Phát hiện chưa xác minh",
        "section_not_reproduced": "Phát hiện bị loại",
        "about_confirmed": "Bằng chứng xuất hiện {rounds} lần liên tiếp, và ca đối chứng vô hại không cho ra bằng chứng đó. Mỗi lần, code còn đặt "
                           "giá trị của riêng nó vào đúng input đang xét, và câu trả lời cho thấy loại điểm yếu này. Đó là điều được xác nhận: "
                           "loại điểm yếu, tại input này. Tiêu đề, mức độ, tác động và cách sửa là lời của agent.",
        "about_unverified": "Code không tự kết luận được các mục này. Chúng có thể là lỗi thật: cần người xem xét.",
        "about_not_reproduced": "Lượt chạy lại không ủng hộ những điều agent đã báo ở đây. Các request được ghi lại để người đọc có thể tự thử.",
        "result": "Kết quả", "severity": "Mức độ", "weakness": "Loại điểm yếu", "impact": "Tác động, theo lời agent",
        "fix": "Cách sửa đề xuất, theo lời agent", "attack": "Các request cho thấy điểm yếu", "claimed": "Các request cho thấy điểm yếu, theo lời agent", "expect": "Điều mong đợi ở câu trả lời cuối",
        "control": "Ca đối chứng vô hại, câu trả lời cuối không được giống như trên",
        "own": "Giá trị do code tự đặt vào cùng input đó, ở lần hai",
        "may_change": "Các request này có thể thay đổi dữ liệu của hệ thống được kiểm thử. Lượt chạy lại đã gửi tối đa {most} request cho mỗi "
                      "request ở trên, một phần với giá trị của riêng nó, trong khuôn khổ manifest cho phép.",
        "none": "Không", "low": "Thấp", "medium": "Trung bình", "high": "Cao", "critical": "Nghiêm trọng",
        "why_own_markup": "Code đặt vào input một thẻ HTML tên ngẫu nhiên có gắn mã xử lý sự kiện, và thẻ đó trở lại thành một phần hoạt động "
                          "được của trang.",
        "why_own_address": "Code đặt vào input một địa chỉ ngẫu nhiên, và địa chỉ đó trở thành đích chuyển hướng.",
        "why_own_condition": "Code thêm các điều kiện SQL vào input. Với điều kiện đúng thì có bằng chứng, với điều kiện sai thì không.",
        "why_not_tied": "Có bằng chứng, và ca đối chứng không cho ra bằng chứng đó. Nhưng khi code đặt giá trị của riêng nó vào input, câu trả lời "
                        "không cho thấy loại điểm yếu này. Có thể có cách giải thích khác, hoặc có thứ chặn nó lại, chẳng hạn Content-Security-Policy.",
        "why_left_behind": "Ca đối chứng cũng cho ra bằng chứng đó, nhưng có thể chỉ vì trước đó request tấn công đã lưu lại thứ gì.",
        "why_no_rule": "Bằng chứng lặp lại được, và ca đối chứng không cho ra bằng chứng đó. Nhưng code không có quy tắc để biết loại điểm yếu "
                       "này có phải là nguyên nhân hay không.",
        "why_not_by_link": "Bằng chứng lặp lại được, nhưng cần một request mà đường link hoặc form ở trang khác không gửi được.",
        "why_not_shown": "Câu trả lời không giống như agent đã nói.",
        "why_only_once": "Bằng chứng có ở lần đầu nhưng không có ở lần hai.",
        "why_control_passed": "Ca đối chứng vô hại cũng cho ra bằng chứng y như vậy, nên nó không chứng minh được gì.",
        "why_control_failed": "Ca đối chứng gặp lỗi máy chủ, nên không cho biết gì.",
        "why_refused": "Proxy không cho một request đi qua: {detail}.",
        "why_no_answer": "Một request không nhận được câu trả lời dùng được.",
        "why_code_failed": "Phát hiện này chứa thứ mà code không xử lý được.",
        "why_run_ended": "Lượt chạy lại kết thúc trước khi có kết luận cho phát hiện này.",
        "why_only_absence": "Bằng chứng chỉ là thiếu một thứ gì đó, mà trang báo lỗi cũng như vậy.",
        "why_no_markup": "Input đang xét không có thẻ HTML nào, nên câu trả lời không thể cho thấy có thẻ lọt vào trang.",
        "why_no_sql": "Input đang xét không có đoạn SQL nào để code kiểm tra, nên đây có thể là câu trả lời bình thường cho input đó.",
        "why_no_control": "Không có ca đối chứng vô hại.",
        "why_access_not_shown": "Lần nào câu trả lời cũng đúng như mô tả. Nhưng code không thể biết việc này có được phép hay không: cần người quyết "
                                "định ai được xem hoặc làm điều này.",
        "why_not_comparable": "Câu trả lời đúng như mô tả, nhưng ca đối chứng khác request tấn công ở nhiều hơn một input, nên không cho biết "
                              "điều gì tạo ra khác biệt.",
        "limits": "Những gì báo cáo này không chứng minh",
        "limits_text": "- \"Đã xác nhận\" nghĩa là code tự cho thấy được loại điểm yếu này tại input đó. Ý nghĩa của nó với công việc kinh doanh, và hành vi đó có phải là chủ ý "
                       "hay không, cần người đánh giá.\n"
                       "- Mọi kết quả đều dựa vào câu trả lời của hệ thống được kiểm thử. Một hệ thống nhận ra lượt chạy lại có thể cố ý trả lời khác đi: "
                       "khi đó một phát hiện sai có thể được xác nhận, và một phát hiện đúng có thể bị loại. Nếu điều đó quan trọng, hãy tự thử các request.\n"
                       "- Agent đề xuất mã CWE và vector CVSS. Code tính điểm từ vector đó: CVSS v4.0, chỉ gồm nhóm chỉ số cơ sở.\n"
                       "- Một điểm yếu không có trong danh sách không có nghĩa là nó không tồn tại.\n"
                       "- Bí mật được lược bỏ theo quy tắc, và quy tắc có thể bỏ sót. Hãy đọc lại báo cáo trước khi gửi đi.",
    },
}
