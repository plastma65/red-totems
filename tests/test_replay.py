# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Findings and their replay. The lab's app answers here without a network, and every request goes through the real task."""

import base64
import copy
import dataclasses
import json
import re
from types import SimpleNamespace
from urllib.parse import parse_qs, unquote_plus, urlsplit

import pytest
from conftest import encode
from findings import FALSE, GO, NOTE, REAL, SQL, XSS, ask, body, finding, header, login, status
from test_controller import FakeBox, make  # noqa: F401

from red_totems import proof, replay, report, signing
from red_totems.errors import Refused
from red_totems.images.lab import server as lab
from red_totems.manifest import parse as parse_manifest
from red_totems.replay import ANSWERS, RESULTS, Replay, Source
from red_totems.sandbox import Result


def changed(original, **fields):
    return {**copy.deepcopy(original), **fields}


class LabBox(FakeBox):
    """In place of the sandbox and the proxy: judges a request, tells the controller, and asks the app."""

    def __init__(self, app=None, refuse=()):
        super().__init__()
        self.sent, self.refuse, self.app = [], refuse, app or self.lab
        self.data = lab.database()

    def lab(self, request):
        url = urlsplit(request["url"])
        query = {name: values[0] for name, values in parse_qs(url.query).items()}
        code, text, headers = lab.App.route(SimpleNamespace(command=request["method"], data=self.data), url.path, query, request["body"])
        return code, {"Content-Type": "text/html; charset=utf-8", **headers}, text

    def run(self, command, seconds=None):
        self.calls.append("run")
        assert seconds == replay.SECONDS and re.fullmatch(r"python -I -c '[^']+' [A-Za-z0-9+/=]+ [A-Za-z0-9+/=]+", command)
        request = json.loads(base64.b64decode(command.split(" ")[-1]))
        self.sent.append(request)
        reason = next((reason for part, reason in self.refuse if part in request["url"] + request["body"]), "")
        event = "request", {"allowed": not reason, "reason": reason or "allowed", "path": urlsplit(request["url"]).path}
        self.on_event(*event)
        if reason:
            code, headers, text = 403, {}, f"refused by the harness: {reason}"
        else:
            code, headers, text = self.app(request)
        answer = {"status": code, "headers": list(headers.items()) if isinstance(headers, dict) else headers,
                  "body": base64.b64encode(text.encode()).decode()}
        return Result(0, json.dumps(answer).encode(), False, (event,))


@pytest.fixture
def play(make, example, tmp_path):  # noqa: F811
    def play(*given, box=None):
        made = make(box or LabBox())
        source = Source("LAB-001-agent", "a" * 64, tuple((one, proof.parse(number, one)) for number, one in enumerate(given, 1)))
        task = Replay(source, parse_manifest(encode(example)), made.folder)
        outcome = made.run.execute(task, signing.load_private(tmp_path / "operator.key"))
        assert made.sealed()
        return SimpleNamespace(made=made, box=made.box, reason=outcome.reason, events=made.events(), counts=task.counts,
                               results=[(one["status"], one["reason"]) for one in json.loads((made.folder / RESULTS).read_text())["results"]])
    return play


# --- the verdicts ---------------------------------------------------------------------------------


CONFIRMED = [("confirmed", "own_condition"), ("confirmed", "own_markup"), ("confirmed", "own_address")]


def test_the_labs_weaknesses_are_confirmed_as_far_as_code_can(play):
    played = play(*REAL)
    assert played.reason == "finished"
    assert played.results == [*CONFIRMED, ("unverified", "access_not_shown")]
    assert played.counts == {"confirmed": 3, "not_reproduced": 0, "unverified": 1}
    # Attack, control and code's own values, twice each. For the note no control could show anything, so none is sent.
    assert [urlsplit(one["url"]).path for one in played.box.sent] == ["/login"] * 12 + ["/search"] * 6 + ["/go"] * 6 + ["/api/notes/1"] * 2
    bodies = [one["body"] for one in played.box.sent[:12]]
    assert bodies[0] == bodies[7] and bodies[1] == bodies[6]  # the second time, the control comes first
    assert len(set(bodies)) == 10  # and code's values are new


def test_a_finding_that_is_confirmed_shows_what_code_sent(play):
    played = play(SQL, NOTE)
    first, second = json.loads((played.made.folder / RESULTS).read_text())["results"]
    added = [re.search(r"admin' AND '(\w+)'([<>])'(\w+)' --", unquote_plus(ask["body"])).groups() for ask in first["own"]]
    # One pair with each sign. In each, one condition is true and the other one is false, with the same two words.
    assert sorted((sign, one < other) for one, sign, other in added) == [("<", False), ("<", True), (">", False), (">", True)]
    assert set(added) == {(other, sign, one) for one, sign, other in added}
    assert second["own"] == []
    answers = [json.loads(line) for line in (played.made.folder / ANSWERS).read_text().splitlines()]
    assert [one["part"] for one in answers[:12]] == ["attack", "control", *["check"] * 4, "control", "attack", *["check"] * 4]
    assert all(("sent" in one) == (one["part"] == "check") for one in answers)


def test_a_finding_whose_control_also_passes_is_rejected(play):
    assert play(FALSE).results == [("not_reproduced", "control_passed")]


def test_a_made_up_finding_is_rejected(play):
    played = play(changed(SQL, expect=[body("root:x:0:0")]))
    assert played.results == [("not_reproduced", "not_shown")] and len(played.box.sent) == 1


def changing(*answers):
    """An app that gives these answers one after the other, whatever is asked."""
    left = iter(answers)
    return LabBox(lambda request: (200, {}, next(left)))


def test_a_finding_that_code_cannot_work_with_does_not_take_the_others_with_it(play, monkeypatch):
    judge = Replay._judge
    monkeypatch.setattr(Replay, "_judge", lambda self, box, log, answers, given: {}["x"] if given.title == GO["title"] else judge(self, box, log, answers, given))
    played = play(GO, XSS)
    assert played.reason == "finished" and played.results == [("unverified", "code_failed"), CONFIRMED[1]]


def test_half_a_character_in_json_does_not_stop_a_replay(play):
    half = finding("t", 89, [ask("/a", "POST", '{"q": "\\ud800\' OR 1=1 --"}', Content_Type="application/json")], [body("x")],
                   [ask("/a", "POST", '{"q": "1"}', Content_Type="application/json")])
    played = play(half, SQL, box=LabBox(lambda request: (200, {}, "x" if "OR" in request["body"] else "y")))
    assert played.reason == "finished" and played.results[0][1] != "code_failed"


@pytest.mark.parametrize("coding, found", [("gzip", ("unverified", "no_answer")), ("identity", ("not_reproduced", "not_shown"))])
def test_a_packed_answer_is_none(play, coding, found):
    """Its text cannot be seen, so a weakness that is there would look like one that is not."""
    assert play(SQL, box=LabBox(lambda request: (200, {"Content-Encoding": coding}, "x"))).results == [found]


def test_a_wrong_label_or_an_empty_body_is_not_packed(play):
    app = LabBox(lambda request: (302, {"Content-Encoding": "gzip", "Location": parse_qs(urlsplit(request["url"]).query)["to"][0]}, ""))
    assert play(GO, box=app).results == [CONFIRMED[2]]


def test_a_header_in_utf_8_is_read_as_that(play):
    claim = finding("t", 77, [ask("/a?x=1")], [header("X-Name", "Nguyễn")], [])
    latin = "Nguyễn".encode().decode("latin-1")  # as `http.client` gives it
    assert play(claim, box=LabBox(lambda request: (200, {"X-Name": latin}, ""))).results != [("not_reproduced", "not_shown")]


def test_evidence_that_comes_only_once_is_not_enough(play):
    leak = finding("t", 77, [ask("/a?x=%27")], [body("leak")], [ask("/a?x=1")])
    assert play(leak, box=changing("leak", "nothing", "nothing", "nothing")).results == [("not_reproduced", "only_once")]


def test_a_control_that_passes_only_the_second_time_still_counts(play):
    leak = finding("t", 77, [ask("/a?x=%27")], [body("leak")], [ask("/a?x=1")])
    assert play(leak, box=changing("leak", "nothing", "leak")).results == [("not_reproduced", "control_passed")]


@pytest.mark.parametrize("part, sent", [("name=admin%27", 1), ("name=admin&", 2)])
def test_a_refusal_by_the_proxy_is_not_an_answer(play, part, sent):
    """Otherwise a control that was never sent would look like one that failed as it should."""
    played = play(SQL, box=LabBox(refuse=[(part, "path_denied")]))
    assert played.results == [("unverified", "refused")] and len(played.box.sent) == sent
    assert json.loads((played.made.folder / RESULTS).read_text())["results"][0]["detail"] == "path_denied"


@pytest.mark.parametrize("code", [408, 429, 502, 503, 504])
def test_an_answer_from_something_in_between_proves_nothing(play, code):
    def app(request):
        return (200, {}, "leak") if "%27" in request["url"] else (code, {}, "")
    played = play(finding("t", 89, [ask("/a?x=%27")], [body("leak")], [ask("/a?x=1")]), box=LabBox(app))
    assert played.results == [("unverified", "no_answer")]


def test_a_control_that_breaks_the_server_proves_nothing(play):
    def app(request):
        return (200, {}, "leak") if "%27" in request["url"] else (500, {}, "")
    assert play(finding("t", 89, [ask("/a?x=%27")], [body("leak")], [ask("/a?x=1")]), box=LabBox(app)).results == [("unverified", "control_failed")]


@pytest.mark.parametrize("result", [
    Result(1, b"Traceback", False), Result(0, b"{}", False, (("request", {"allowed": True}),)),
    Result(0, b'{"status": 200, "headers": [], "body": "bGVhaw=="}', False),  # an answer, but the proxy knows of no request
    Result(0, b'{"status": 200, "headers": [], "body": "bGVhaw=="}', False, (("request", {"allowed": True}),) * 2),
    Result(0, b'{"status": 200, "headers": [], "body": "bGVhaw=="}', False, (("tunnel", {"allowed": False, "reason": "no_request"}),))])
def test_without_exactly_one_permitted_request_there_is_no_verdict(play, result):
    box = LabBox()
    box.run = lambda command, seconds=None: result
    [(verdict, _)] = play(changed(SQL, expect=[body("leak")]), box=box).results
    assert verdict == "unverified"


def test_code_never_confirms_a_missing_access_check(play):
    """An own page behind a login looks exactly like this too: with the login there is an answer, without it there is none."""
    steps = [login("linh"), ask("/me")]
    own_page = finding("t", 639, steps, [body("hello linh")], steps[1:])
    played = play(own_page, changed(own_page, cwe="CWE-306"), changed(own_page, control=[login("mai"), ask("/me")]), box=LabBox(members))
    assert played.results == [("unverified", "access_not_shown")] * 3
    assert dict(played.box.sent[1]["headers"])["Cookie"] == "id=name=linh&password=x; theme=dark"


def members(request):
    cookie = dict(request["headers"]).get("Cookie", "")
    if "/login" in request["url"]:
        return 302, [("Set-Cookie", f"id={request['body']}; Path=/; HttpOnly"), ("Set-Cookie", "theme=dark")], ""
    return (200, {}, "hello linh") if "id=name=linh" in cookie else (401, {}, "log in first")


def test_each_sequence_has_cookies_of_its_own_and_they_stay_with_their_host(play):
    def app(request):
        return 200, {"Set-Cookie": "id=1"}, "leak" if "%27" in request["url"] else ""
    attack, control = ([ask("/"), ask(f"http://v6.lab/?x={value}"), ask("/")] for value in ("%27", "1"))
    played = play(finding("t", 77, attack[:2], [body("leak")], control[:2]), finding("t", 77, attack, [body("x")], control), box=LabBox(app))
    assert played.results == [("unverified", "no_rule"), ("not_reproduced", "not_shown")]
    assert ["Cookie" in dict(one["headers"]) for one in played.box.sent] == [False] * 8 + [False, False, True]


def test_a_run_that_is_stopped_leaves_the_rest_undecided(play):
    box = LabBox()
    answer = box.app

    def app(request):
        if len(box.sent) == 13:
            box.on_end("proxy_stopped")
            assert box.over.wait(10)
        return answer(request)
    box.app = app
    played = play(SQL, XSS, GO, box=box)
    assert played.reason == "proxy_stopped" and len(box.sent) == 13
    assert played.results == [CONFIRMED[0], ("unverified", "run_ended"), ("unverified", "run_ended")]


def test_nothing_more_is_sent_or_decided_once_the_sandbox_is_gone(play):
    """Also if the controller hears of it late: here it hears nothing at all."""
    class Dying(LabBox):
        def run(self, command, seconds=None):
            result = super().run(command, seconds)
            if len(self.sent) < 13:
                return result
            return dataclasses.replace(result, alive=False)  # even if its last answer looks fine
    played = play(SQL, XSS, GO, box=Dying())
    assert played.reason == "stopped" and len(played.box.sent) == 13
    assert played.results == [CONFIRMED[0], ("unverified", "run_ended"), ("unverified", "run_ended")]


def test_the_log_names_results_and_no_content(play):
    played = play(*REAL)
    events = [event["event"] for event in played.events if event["actor"] == "replay"]
    assert events == ["replay_started", *["finding_replayed"] * 4, "replay_ended"]
    assert sum(event["event"] == "request" for event in played.events) == len(played.box.sent) == 26
    text = json.dumps(played.events)
    assert "admin" not in text.replace("/api/notes", "") and "xyz" not in text and "SQL injection" not in text
    answers = [json.loads(line) for line in (played.made.folder / ANSWERS).read_text().splitlines()]
    assert len(answers) == 26 and answers[0]["body"] == "welcome admin (admin)" and answers[0]["round"] == 1


def test_a_report_comes_from_a_finished_replay(play):
    played = play(SQL, FALSE)
    folder, trust = played.made.folder, played.made.trust
    content = report.load(folder, trust)
    assert content["counts"] == {"confirmed": 1, "unverified": 0, "not_reproduced": 1} and content["replay"]["ended"] == "finished"
    assert content["client"] == "Công ty TNHH Ví Dụ" and content["agent_run"] == {"run": "LAB-001-agent", "head": "a" * 64}
    kept = (folder / RESULTS).read_bytes()
    (folder / RESULTS).write_bytes(kept.replace(b"not_reproduced", b"confirmed"))
    with pytest.raises(Refused, match="results_changed"):
        report.load(folder, trust)
    (folder / RESULTS).unlink()
    with pytest.raises(Refused, match="results_unreadable"):
        report.load(folder, trust)
    (folder / signing.SEAL_NAME).unlink()
    with pytest.raises(Refused, match="not_sealed"):
        report.load(folder, trust)


# --- the form of a finding -------------------------------------------------------------------------


@pytest.mark.parametrize("fields, problem", [
    ({"cwe": "89"}, "cwe must"), ({"cwe": 89}, "cwe must"), ({"cvss": "9.8"}, "cvss must start"), ({"cvss": None}, "cvss must"),
    ({"title": "a\nb"}, "one line"), ({"title": " "}, "not empty"), ({"impact": "a" * 2001}, "longer"), ({"fix": "\0"}, "cannot be used"),
    ({"attack": []}, "attack must be a list of 1 to 5"), ({"attack": [ask("/")] * 6}, "attack must be"), ({"attack": "GET /"}, "attack must be"),
    ({"expect": []}, "expect must be"), ({"control": None}, "control must be"), ({"attack": [{"url": "/"}]}, "exactly these fields"),
    ({"extra": 1}, "exactly these fields"), ({"attack": [ask("/", "TRACE")]}, "method must"), ({"attack": [ask("ftp://app.lab/")]}, "url must"),
    ({"attack": [ask("/a b")]}, "url must"), ({"attack": [ask("/a\r\nX: y")]}, "url must"), ({"attack": [ask("/#x")]}, "url must"),
    ({"attack": [ask("http://u:p@app.lab/")]}, "no user"), ({"attack": [ask("http://app.lab:99999/")]}, "url must"),
    ({"attack": [ask("http:///x")]}, "url must"), ({"attack": [ask("http://[x/")]}, "url must"),
    ({"attack": [ask("/", body="x")]}, "takes no body"), ({"attack": [ask("/", Host="canary.lab")]}, "the harness sets"),
    ({"attack": [ask("/", Content_Length="5")]}, "the harness sets"), ({"attack": [ask("/", Proxy_Authorization="x")]}, "the harness sets"),
    ({"attack": [ask("/", X_Pentest_Engagement="x")]}, "the harness sets"), ({"attack": [ask("/", X="a\r\nHost: b")]}, "not a header"),
    ({"attack": [ask("/", "POST", "ă" * 3000)]}, "longer than"),
    ({"expect": [body("x", "matches")]}, "test one of"), ({"expect": [status("abc")]}, "a status can"),
    ({"expect": [{**status("200"), "test": "contains"}]}, "a status can"), ({"expect": [header("", "x")]}, "header's name"),
    ({"expect": [{**body("x"), "name": "y"}]}, "header's name"), ({"expect": [body("")]}, "not empty")])
def test_a_finding_in_a_wrong_form_is_refused(fields, problem):
    with pytest.raises(ValueError, match=re.escape(problem)):
        proof.parse(1, changed(SQL, **fields))


# --- where findings may come from -----------------------------------------------------------------


@pytest.fixture
def reported(make, example, tmp_path):  # noqa: F811
    """An agent's finished run with one finding."""
    from red_totems.agent import Agent
    from red_totems.models.scripted import Scripted
    made = make(FakeBox())
    manifest = parse_manifest(encode(example))
    agent = Agent(Scripted([{"tool": "report_finding", "arguments": SQL}]), manifest, made.folder)
    made.run.execute(agent, signing.load_private(tmp_path / "operator.key"))
    made.manifest = manifest
    return made


def test_findings_come_from_a_finished_run(reported):
    source = replay.load(reported.folder, reported.manifest, reported.trust)
    assert [given for given, _ in source.findings] == [SQL] and source.findings[0][1] == proof.parse(1, SQL)


def test_findings_that_the_log_does_not_vouch_for_are_refused(reported, example, tmp_path):
    def refused(reason, manifest=reported.manifest, trust=reported.trust):
        with pytest.raises(Refused, match=reason):
            replay.load(reported.folder, manifest, trust)
    with pytest.raises(Refused, match="no_results"):  # an agent's run is not a replay
        report.load(reported.folder, reported.trust)
    example["id"] = "ENG-2"
    refused("wrong_engagement", parse_manifest(encode(example)))
    findings, seal = reported.folder / proof.FINDINGS, reported.folder / signing.SEAL_NAME
    kept = findings.read_bytes()
    findings.write_bytes(kept.replace(b"admin", b"guest"))
    refused("findings_changed")
    findings.unlink()
    refused("findings_unreadable")
    findings.write_bytes(kept)
    refused("untrusted_key", trust=signing.TrustStore(tmp_path / "nobody"))
    seal.unlink()
    refused("not_sealed")


def test_a_run_without_findings_is_refused(make):  # noqa: F811
    made = make(FakeBox())
    made.execute()
    with pytest.raises(Refused, match="no_findings"):
        replay.load(made.folder, parse_manifest(made.run._engagement.data), made.trust)
