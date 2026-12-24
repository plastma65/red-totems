# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Repeats an agent's findings without a model, and says what came of each.

It is a task for `controller.Run` like any other, so its requests go through the same sandbox, proxy, pace, lease and
log, and the manifest's rules hold for them. Nothing here opens a connection.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import threading
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from red_totems import audit, signing
from red_totems.audit import AuditLog
from red_totems.controller import Containers, logged_run
from red_totems.errors import Refused
from red_totems.evidence import PAIRS, UNCOMPARED, checks, doubt, left_behind
from red_totems.jsonl import Lines
from red_totems.manifest import Manifest
from red_totems.proof import CONFIRMED, FINDINGS, NOT_REPRODUCED, UNVERIFIED, Answer, Ask, Finding, holds, parse

RESULTS, ANSWERS = "results.json", "answers.jsonl"
FORMAT = "red-totems-results/2"
ROUNDS = 2
MOST_SENT = (2 + 2 * PAIRS) * ROUNDS  # to the same place: attack, control and code's own values, for an SQL injection
SECONDS = 60  # for one request, with its wait for a turn at the proxy
MOST_BODY = 500_000
MOST_DATA = 18_000  # a request with the cookies that the target added; Windows allows about 32,000 characters in a command
# These come from something between here and the target's own code, so they say nothing about a weakness.
NO_ANSWER = frozenset((408, 429, 502, 503, 504))

# Runs in the sandbox. It sends one request, given as data, and prints the answer as data.
SENDER = """
import base64, http.client, json, os, ssl, sys
from urllib.parse import urlsplit
ask = json.loads(base64.b64decode(sys.argv[2]))
proxy, url = urlsplit(os.environ["http_proxy"]), urlsplit(ask["url"])
path = (url.path or "/") + ("?" + url.query if url.query else "")
if url.scheme == "https":
    link = http.client.HTTPSConnection(proxy.hostname, proxy.port, timeout=45, context=ssl.create_default_context())
    link.set_tunnel(url.hostname, url.port or 443)
else:
    link, path = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=45), "http://" + url.netloc + path
link.putrequest(ask["method"], path, skip_host=True, skip_accept_encoding=True)
for name, value in [["Host", url.netloc], *ask["headers"]]:
    link.putheader(name, value)
body = ask["body"].encode()
if body or ask["method"] in ("POST", "PUT", "PATCH"):
    link.putheader("Content-Length", str(len(body)))
link.endheaders(body or None)
answer = link.getresponse()
body = answer.read(%d)
print(json.dumps({"status": answer.status, "headers": answer.getheaders(), "body": base64.b64encode(body).decode()}))
""" % (MOST_BODY + 1)


class Unclear(Exception):
    """The request got no answer that could prove anything. `reason` is a code, `detail` the proxy's reason if it has one."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason, self.detail = reason, detail


@dataclass(frozen=True)
class Source:
    """The agent's run that the findings come from."""

    folder: str
    head: str
    findings: tuple[tuple[dict[str, Any], Finding], ...]  # as written, and as understood


def load(folder: Path, manifest: Manifest, trust: signing.TrustStore) -> Source:
    """Only from a finished run of the same engagement, and only if the log vouches for the file."""
    chain, entries = audit.read(folder)
    if not signing.verify_seal(folder, chain, trust):
        raise Refused("not_sealed", f"the run in {folder} was never finished, so nothing vouches for its findings")
    events = {entry["event"]: entry["data"] for entry in entries}
    if events.get("run_started", {}).get("engagement") != manifest.id:
        raise Refused("wrong_engagement", f"the run in {folder} belongs to another engagement than {manifest.id}")
    expected = events.get("agent_ended", {}).get("findings_sha256")
    if not expected:
        raise Refused("no_findings", f"the run in {folder} reported no findings in a form that can be replayed")
    try:
        data = (folder / FINDINGS).read_bytes()
    except OSError as error:
        raise Refused("findings_unreadable", f"cannot read {folder / FINDINGS}: {error.strerror}") from error
    if hashlib.sha256(data).hexdigest() != expected:
        raise Refused("findings_changed", f"{folder / FINDINGS} is not the file that the run's log names")
    found = []
    try:
        for line in data.splitlines():
            entry = json.loads(line)
            given = {name: value for name, value in entry.items() if name not in ("number", "step", "status")}
            found.append((given, parse(entry["number"], given)))
    except (ValueError, KeyError, AttributeError) as error:
        raise Refused("findings_unreadable", f"{folder / FINDINGS}: {error}") from error
    return Source(folder.resolve().name, chain.head, tuple(found))


PACKED = re.compile(r"(?i)\b(?:x-)?(?:gzip|compress|deflate|br|zstd)\b")


def _utf8(value: str) -> str:
    """A header as most servers mean it. `http.client` reads each byte as one character."""
    try:
        return value.encode("latin-1").decode()
    except UnicodeError:
        return value


class Replay:
    """A task for `controller.Run`."""

    def __init__(self, source: Source, manifest: Manifest, folder: Path, show: Callable[[str], None] = lambda text: None) -> None:
        self._source, self._manifest, self._folder, self._show = source, manifest, folder, show
        self._over = threading.Event()
        self.counts = dict.fromkeys((CONFIRMED, NOT_REPRODUCED, UNVERIFIED), 0)

    def cancel(self) -> None:
        self._over.set()

    def work(self, box: Containers, log: AuditLog) -> str:
        findings = self._source.findings
        log.append("replay", "replay_started", run=self._source.folder, head=self._source.head, findings=len(findings))
        answers = Lines(self._folder / ANSWERS)
        results = []
        try:
            for given, finding in findings:
                try:
                    status, reason, detail, own = self._judge(box, log, answers, finding)
                except (ArithmeticError, AttributeError, LookupError, RecursionError, TypeError, ValueError) as error:
                    status, reason, detail, own = UNVERIFIED, "code_failed", type(error).__name__, ()  # the other findings must not be lost with it
                self.counts[status] += 1
                log.append("replay", "finding_replayed", number=finding.number, status=status, reason=reason)
                self._show(f"{finding.number}. {status} ({reason}{': ' + detail if detail else ''}) {finding.title}")
                results.append({"number": finding.number, "status": status, "reason": reason, "detail": detail, "finding": given,
                                "own": [asdict(ask) for ask in own]})
        finally:
            kept = answers.close()
        data = json.dumps({"format": FORMAT, "client": self._manifest.client, "contract": self._manifest.contract,
                           "source": {"run": self._source.folder, "head": self._source.head}, "results": results}, indent=1).encode("ascii")
        (self._folder / RESULTS).write_bytes(data)
        log.append("replay", "replay_ended", **self.counts, results_sha256=hashlib.sha256(data).hexdigest(), answers_sha256=kept)
        return "stopped" if self._over.is_set() else "finished"

    def _judge(self, box: Containers, log: AuditLog, answers: Lines, finding: Finding) -> tuple[str, str, str, tuple[Ask, ...]]:
        """The verdict, its reason, a detail, and the requests with which code itself showed the weakness."""
        doubtful, shown_by, own = doubt(finding), "", ()

        def sent(part: str, asks: Sequence[Ask]) -> Answer:
            return self._last(box, log, answers, finding, turn, part, asks)
        try:
            for turn in range(1, ROUNDS + 1):
                # The second time in another order. Otherwise a target that answers in turns, such as two servers of
                # which one is out of date, could give each answer at the right moment.
                for part in ("attack", "control") if turn % 2 else ("control", "attack"):
                    if part == "attack":
                        last = sent(part, finding.attack)
                        if not holds(finding, last):
                            return NOT_REPRODUCED, "not_shown" if turn == 1 else "only_once", "", ()
                    elif doubtful not in UNCOMPARED:
                        compared = sent(part, finding.control)
                        if holds(finding, compared):
                            # What an attack has stored may still be there.
                            return (UNVERIFIED, "left_behind", "", ()) if left_behind(finding, compared) else (NOT_REPRODUCED, "control_passed", "", ())
                        if compared.status >= 500:  # it did not work, and so shows nothing about what is harmless
                            return UNVERIFIED, "control_failed", "", ()
                if doubtful:
                    continue
                shown_by, tests = checks(finding, last)
                if not tests or not all(test.passes(sent("check", test.asks)) for test in tests):
                    return UNVERIFIED, "not_tied", "", ()
                own = tuple(test.own for test in tests)
        except Unclear as unclear:
            return UNVERIFIED, unclear.reason, unclear.detail, ()
        return (UNVERIFIED, doubtful, "", ()) if doubtful else (CONFIRMED, shown_by, "", own)

    def _last(self, box: Containers, log: AuditLog, answers: Lines, finding: Finding, turn: int, part: str,
              asks: Sequence[Ask]) -> Answer:
        """Sends the requests in order, with a cookie jar of their own, and returns the last answer."""
        jar: dict[tuple[str | None, str], str] = {}
        for place, ask in enumerate(asks, 1):
            where = {"finding": finding.number, "round": turn, "part": part, "request": place}
            if part == "check":  # not in the finding, so say what was sent
                where["sent"] = asdict(ask)
            try:
                answer = self._send(box, log, ask, jar)
            except Unclear as unclear:
                answers.add(**where, problem=unclear.reason, detail=unclear.detail)
                raise
            answers.add(**where, status=answer.status, headers=answer.headers, body=answer.body)
        return answer

    def _send(self, box: Containers, log: AuditLog, ask: Ask, jar: dict[tuple[str | None, str], str]) -> Answer:
        if self._over.is_set():
            raise Unclear("run_ended")
        host = urlsplit(ask.url).hostname
        headers = list(ask.headers)
        names = {name.lower() for name, _ in headers}
        if "cookie" not in names and (cookies := [f"{name}={value}" for (owner, name), value in jar.items() if owner == host]):
            headers.append(("Cookie", "; ".join(cookies)))
        if ask.body and "content-type" not in names:
            headers.append(("Content-Type", "application/x-www-form-urlencoded"))
        data = json.dumps({"method": ask.method, "url": ask.url, "headers": headers, "body": ask.body})
        if len(data) > MOST_DATA:
            raise Unclear("no_answer")
        code, given = (base64.b64encode(text.encode()).decode() for text in (SENDER, data))
        # Both parts are base64, so nothing in a finding is ever read by the shell or as code.
        result = logged_run(box, log, f"python -I -c 'import base64,sys; exec(base64.b64decode(sys.argv[1]))' {code} {given}", SECONDS)
        if not result.alive:
            self._over.set()
        if self._over.is_set():
            raise Unclear("run_ended")
        # What the proxy told the controller counts, not the answer: a target could imitate the proxy's refusals.
        if len(result.judged) != 1:
            raise Unclear("no_answer")
        [(event, entry)] = result.judged
        if event != "request" or not entry.get("allowed"):
            raise Unclear("refused", str(entry.get("reason")))
        try:
            answer = json.loads(result.output)
            body = base64.b64decode(answer["body"])
            found = Answer(answer["status"], tuple((name, _utf8(value)) for name, value in answer["headers"]), body.decode(errors="replace"))
        except (ValueError, KeyError, TypeError) as error:
            raise Unclear("no_answer") from error
        packed = body and any(name.lower() == "content-encoding" and PACKED.search(value) for name, value in found.headers)
        if found.status in NO_ANSWER or len(body) > MOST_BODY or packed:  # nothing here unpacks, so nothing would be found in it
            raise Unclear("no_answer")
        for name, value in found.headers:
            if name.lower() == "set-cookie":
                cookie, _, content = value.partition(";")[0].partition("=")
                jar[host, cookie.strip()] = content.strip()
        return found
