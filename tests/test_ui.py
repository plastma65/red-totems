# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The interface without Docker and without a browser: who may call it, and that it keeps every check of the commands."""

import hashlib
import http.client
import json
import os
import re
import threading
import time
from pathlib import Path

import pytest

from red_totems import desk as desks
from red_totems import audit, labnet, launch, models, signing, ui
from red_totems.controller import Outcome
from red_totems.errors import Refused

WEB = Path(ui.__file__).parent / "web"
WORD = "correct horse"


@pytest.fixture(autouse=True)
def no_docker(monkeypatch):
    monkeypatch.setattr(desks, "docker", lambda *arguments, **more: "")


@pytest.fixture
def desk(tmp_path):
    return desks.Desk(tmp_path / "desk", signing.TrustStore(tmp_path / "home" / "trust"), tmp_path / "home")


@pytest.fixture
def server(desk):
    made = ui.Server(desk)
    threading.Thread(target=made.serve_forever, args=[0.01], daemon=True).start()
    yield made
    made.shutdown()
    made.server_close()


def send(server, path="/api/state", body=b"{}", method="POST", leave_out=(), **changed):
    """A request as the page itself would send it, except for what is changed or left out."""
    body = body if method == "POST" else b""  # what the server leaves unread can cost the answer
    headers = {"Host": server.host, "Origin": f"http://{server.host}", "Content-Type": "application/json", "X-Red-Totems": server.secret,
               "Content-Length": str(len(body))} | {name.replace("_", "-"): value for name, value in changed.items()}
    link = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
    link.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    for name, value in headers.items():
        if name not in leave_out:
            link.putheader(name, value)
    link.endheaders(body)
    answer = link.getresponse()
    data = answer.read()
    link.close()
    return answer, data


def call(server, what, /, **given):
    answer, data = send(server, f"/api/{what}", json.dumps(given).encode())
    return answer.status, json.loads(data)


def signed(desk, **changed):
    """An agreement, made and signed as in the interface. Its file's name."""
    if not desk.state()["keys"]["own"]:
        desk.make_key("mine", WORD, WORD)
    given = {"id": "LAB-1", "person": "Example Operator", "key": "mine", "days": 7, "deny_paths": ["/payment/*"], "minutes": 30, "steps": 40, "usd": 2,
             "models": ["self-hosted"]} | changed
    shown = desk.draft(**given)
    return desk.sign(shown["sha256"], shown["id"], "mine", WORD)["file"]


# --- who may call it ---------------------------------------------------------------------------------


def test_only_this_machine_can_connect(server):
    assert server.server_address[0] == "127.0.0.1"


def test_the_page_itself_is_answered(server):
    answer, data = send(server)
    assert answer.status == 200 and json.loads(data)["runs"] == []


@pytest.mark.parametrize("changed", [
    {"Origin": "http://evil.example"}, {"Origin": "null"}, {"Origin": "http://localhost:80"}, {"Sec_Fetch_Site": "cross-site"},
    {"Sec_Fetch_Site": "same-site"}, {"Content_Type": "text/plain"}, {"Content_Type": "application/x-www-form-urlencoded"},
    {"X_Red_Totems": "guess"}, {"X_Red_Totems": ""}, {"X_Red_Totems": "é"}])
def test_another_page_cannot_make_a_call(server, desk, monkeypatch, changed):
    called = []
    server.calls["state"] = lambda: called.append(1) or {}
    answer, data = send(server, **changed)
    assert answer.status == 403 and json.loads(data)["reason"] == "not_from_here" and not called


@pytest.mark.parametrize("missing", ["Origin", "X-Red-Totems", "Content-Type"])
def test_a_call_needs_what_only_the_page_sends(server, missing):
    assert send(server, leave_out=[missing])[0].status == 403


@pytest.mark.parametrize("host", ["evil.example", "localhost", "127.0.0.1", "127.0.0.1:1", ""])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_name_that_was_made_to_lead_here_is_refused(server, host, method):
    """DNS rebinding: the other page's own name is in the request, whatever address it leads to."""
    path = "/" if method == "GET" else "/api/state"
    answer, data = send(server, path, method=method, Host=host, Origin=f"http://{host}")
    assert answer.status == 403 and data == b"wrong host"


def test_no_other_page_may_read_embed_or_call_with_permission(server):
    answer, _ = send(server, "/", method="GET")
    assert answer.status == 200
    policy = answer.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "script-src 'self';" in policy and "unsafe" not in policy and "frame-ancestors 'none'" in policy
    assert "require-trusted-types-for 'script'" in policy
    assert answer.headers["X-Frame-Options"] == "DENY" and answer.headers["Cache-Control"] == "no-store"
    assert not [name for name in answer.headers if name.lower().startswith("access-control") or name.lower() == "set-cookie"]
    assert send(server, method="OPTIONS")[0].status == 501


@pytest.mark.parametrize("method", ["PUT", "DELETE", "OPTIONS", "HEAD", "<b>x</b>"])
def test_other_methods_get_the_same_protection_and_nothing_of_themselves(server, method):
    answer, data = send(server, "/<script>", method=method)
    assert answer.status == 501 and answer.headers["Content-Type"] == "text/plain" and b"<" not in data
    assert "default-src 'none'" in answer.headers["Content-Security-Policy"]


def test_the_secret_is_new_each_time_and_not_in_a_page(server, desk):
    other = ui.Server(desk)
    assert len(server.secret) >= 32 and other.secret != server.secret
    other.server_close()
    for path in ui.PAGES:
        answer, data = send(server, path, method="GET")
        assert answer.status == 200 and server.secret.encode() not in data and server.secret not in str(answer.headers)
    assert server.link.partition("#")[2] == server.secret  # a browser never sends that part


@pytest.mark.parametrize("path", ["/../ui.py", "/web/app.js", "/app.js?x", "/keys/mine.key", "/%2e%2e/ui.py"])
def test_nothing_but_the_five_files_is_served(server, path):
    assert send(server, path, method="GET")[0].status == 404


@pytest.mark.parametrize("path, body", [
    ("/api/close", b"{}"), ("/api/__init__", b"{}"), ("/state", b"{}"), ("/api/state", b'{"more": 1}'), ("/api/state", b"[]"), ("/api/state", b"nonsense"),
    ("/api/state", b"[" * 60_000), ("/api/follow", b'{"run": "x"}'), ("/api/follow", b'{"run": "x", "at": "0"}'), ("/api/follow", b'{"run": 1, "at": 0}'),
    ("/api/follow", b'{"run": "x", "at": true}'), ("/api/lab", b'{"on": 1}')])
def test_only_calls_of_the_right_form_are_made(server, path, body):
    answer, data = send(server, path, body)
    assert answer.status == 400 and json.loads(data)["reason"] == "request_invalid"


def test_a_call_that_is_too_long_is_not_read(server):
    answer, data = send(server, body=b"", Content_Length=str(ui.MOST_BODY + 1))
    assert answer.status == 400 and json.loads(data)["reason"] == "request_invalid"
    assert send(server, Transfer_Encoding="chunked")[0].status == 400  # two lengths


def test_an_unexpected_error_does_not_tell_its_text(server, capsys):
    def broken():
        raise ValueError("the passphrase is x")
    server.calls["state"] = broken
    answer, data = send(server)
    assert answer.status == 500 and b"passphrase" not in data and "passphrase" not in capsys.readouterr().err


def test_what_does_not_print_is_spelled_out():
    assert ui.plain({"a\u202e": ["b\x1b", 1, None], "c": ("d\ne",)}) == {"a\\u202e": ["b\\u001b", 1, None], "c": ["d\ne"]}


# --- the page -----------------------------------------------------------------------------------------


def test_the_page_never_makes_markup_from_text():
    code = (WEB / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|eval\(|new Function|srcdoc", code)
    page = (WEB / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*src=\"/\w+\.js\")|\son\w+=|<style|style=|https?://", page)
    assert "localStorage" not in code and "console." not in code


def texts():
    return json.loads(re.search(r"const TEXTS = (.*);\s*$", (WEB / "texts.js").read_text(encoding="utf-8"), re.DOTALL)[1])


def test_both_languages_say_everything():
    english, vietnamese = texts()["en"], texts()["vi"]
    assert set(english) == set(vietnamese)
    for key, text in english.items():
        assert text.strip() and vietnamese[key].strip()
        assert set(re.findall(r"\{\w+\}", text)) == set(re.findall(r"\{\w+\}", vietnamese[key])), key


def test_every_text_that_the_page_asks_for_exists():
    code = (WEB / "app.js").read_text(encoding="utf-8")
    assert {key for key in re.findall(r"\bt\(\"(\w+)\"", code)} <= set(texts()["en"])
    assert {f"model_{kind}" for kind in models.MODELS} | {f"about_{kind}" for kind in models.MODELS} <= set(texts()["en"])


def test_the_page_names_the_highest_limits_that_an_agreement_can_have(desk):
    most = {"minutes": 1440, "steps": 1000, "usd": 10000}
    for language in texts().values():
        assert re.findall(r"\d+", language["limits_about"]) == [str(value) for value in most.values()]
    signed(desk, **most)
    for name, value in most.items():
        with pytest.raises(Refused):
            signed(desk, **most | {"id": "LAB-2", name: value + 1})


def test_english_and_light_come_first_and_a_choice_is_kept(desk):
    assert desk.state()["settings"] == {"language": "en", "theme": "light"}
    desk.keep_settings("vi", "dark")
    assert desk.state()["settings"] == {"language": "vi", "theme": "dark"}
    with pytest.raises(Refused):
        desk.keep_settings("en", "<script>")
    (desk._home / "ui.json").write_text('{"language": "xx", "theme": ["dark"]}', encoding="utf-8")
    assert desk.state()["settings"] == {"language": "en", "theme": "light"}
    (desk._home / "ui.json").write_text("[]", encoding="utf-8")
    assert desk.state()["settings"] == {"language": "en", "theme": "light"}


# --- keys and agreements ------------------------------------------------------------------------------------


def test_the_whole_way_to_a_signed_agreement(server, desk):
    status, made = call(server, "key", name="mine", passphrase=WORD, again=WORD)
    assert status == 200 and signing.is_encrypted(desk.folder / "keys" / "mine.key")
    status, shown = call(server, "draft", id="LAB-1", person="Trần Thị B", key="mine", days=7, deny_paths=["/payment/*"], minutes=30, steps=40, usd=2, models=["self-hosted"])
    assert status == 200 and shown["terms"]["targets"] == [
        {"host": "app.lab", "ports": [80, 443], "addresses": [f"{labnet.APP[0]}/32", f"{labnet.APP[1]}/128"]}] and shown["terms"]["key"] == made["id"]
    assert not list((desk.folder / "agreements").iterdir())  # nothing is there before it is signed
    assert call(server, "sign", sha256=shown["sha256"], typed="yes", key="mine", passphrase=WORD)[1]["reason"] == "not_confirmed"
    assert call(server, "sign", sha256=shown["sha256"], typed="LAB-1", key="mine", passphrase="wrong")[1]["reason"] == "key_unreadable"
    assert not list((desk.folder / "agreements").iterdir())
    assert call(server, "sign", sha256=shown["sha256"], typed="LAB-1", key="mine", passphrase=WORD) == (200, {"file": "LAB-1.json"})
    [one] = call(server, "state")[1]["agreements"]
    assert one["problem"] == "" and one["now"] and one["id"] == "LAB-1"
    launch.check(desk.folder / "agreements" / "LAB-1.json", signing.TrustStore(desk._home / "trust"))  # as the commands see it


def test_passphrases_and_api_keys_go_nowhere(server, desk, tmp_path, capfd):
    signed(desk)
    everything = json.dumps(call(server, "state")[1]) + capfd.readouterr().out + capfd.readouterr().err
    kept = b"".join(path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())
    assert WORD not in everything and WORD.encode() not in kept


@pytest.mark.parametrize("name, passphrase, again, reason", [
    ("../mine", WORD, WORD, "name_invalid"), ("a/b", WORD, WORD, "name_invalid"), ("", WORD, WORD, "name_invalid"), ("mine", WORD, "x", "passphrase_mismatch"),
    ("mine", "", "", "passphrase_missing")])
def test_a_key_needs_a_plain_name_and_a_passphrase(desk, tmp_path, name, passphrase, again, reason):
    with pytest.raises(Refused) as refused:
        desk.make_key(name, passphrase, again)
    assert refused.value.reason == reason and not list(tmp_path.rglob("*.key"))


@pytest.mark.parametrize("changed, reason", [
    ({"id": "../../x"}, "manifest_invalid"), ({"days": 0}, "manifest_invalid"), ({"days": 9999}, "manifest_invalid"), ({"usd": 0}, "manifest_invalid"),
    ({"minutes": 0}, "manifest_invalid"), ({"models": []}, "manifest_invalid"), ({"models": ["everyone"]}, "manifest_invalid"),
    ({"deny_paths": ["payment"]}, "manifest_invalid"), ({"key": "other"}, "no_such_key")])
def test_a_draft_obeys_the_rules_of_the_format(desk, changed, reason):
    with pytest.raises(Refused) as refused:
        signed(desk, **changed)
    assert refused.value.reason == reason and not list((desk.folder / "agreements").iterdir())


def test_only_what_was_shown_is_signed(desk):
    signed(desk)
    path = desk.folder / "agreements" / "LAB-1.json"
    with pytest.raises(Refused) as refused:
        desk.sign("0" * 64, "LAB-1", "mine", WORD)
    assert refused.value.reason == "not_shown"
    Path(f"{path}.sig").unlink()
    shown = desk.review("LAB-1.json")
    path.write_bytes(path.read_bytes().replace(b"/payment/*", b"/nothing/*"))
    with pytest.raises(Refused) as refused:
        desk.sign(shown["sha256"], "LAB-1", "mine", WORD)
    assert refused.value.reason == "manifest_changed" and not Path(f"{path}.sig").exists()


def test_an_agreement_is_not_overwritten(desk):
    signed(desk)
    with pytest.raises(Refused) as refused:
        signed(desk)
    assert refused.value.reason == "file_exists"


def test_an_agreement_about_another_system_is_not_even_shown(desk):
    signed(desk)
    path = desk.folder / "agreements" / "LAB-1.json"
    path.write_bytes(path.read_bytes().replace(b"198.18.77.10/32", b"203.0.113.10/32"))
    with pytest.raises(Refused) as refused:
        desk.review("LAB-1.json")
    assert refused.value.reason == "not_the_lab"


def test_a_foreign_key_needs_the_right_fingerprint(desk, tmp_path):
    fingerprint = signing.generate(tmp_path / "client", "")
    public = (tmp_path / "client.pub").read_text(encoding="ascii")
    with pytest.raises(Refused) as refused:
        desk.trust("Client", public, "sha256:" + "0" * 64)
    assert refused.value.reason == "fingerprint_mismatch" and not desk.state()["keys"]["trusted"]
    desk.trust("Client", public, fingerprint)
    assert desk.state()["keys"]["trusted"] == [{"name": "Client", "id": fingerprint}]


# --- runs ----------------------------------------------------------------------------------------------------


class FakeRun:
    def __init__(self, folder):
        self.folder, self.over, self.why = folder, threading.Event(), "finished"

    def stop(self, reason):
        self.why = reason
        self.over.set()

    def execute(self, task, key):
        self.over.wait(20)
        return Outcome(self.why, None, [])


@pytest.fixture
def runs(monkeypatch):
    """Runs without containers. Each waits until it is stopped."""
    made = []

    def prepare(engagement, folder, lab):
        folder.mkdir(parents=True)
        made.append(FakeRun(folder))
        return made[-1]
    monkeypatch.setattr(launch, "prepare", prepare)
    monkeypatch.setattr(desks, "Agent", lambda *arguments: None)
    monkeypatch.setattr(models, "choose", lambda manifest, wanted, url: models.check_recipient(manifest, wanted.partition(":")[0]))
    return made


TEST = {"file": "LAB-1.json", "model": "self-hosted", "name": "small", "url": "http://127.0.0.1:1/v1", "goal": "", "key": "mine", "passphrase": WORD}


def wait_for(ready):
    end = time.monotonic() + 10
    while not ready():
        assert time.monotonic() < end
        time.sleep(0.01)


def test_one_thing_at_a_time_and_stop_ends_it(desk, runs):
    signed(desk)
    job = desk.test(**TEST)["job"]
    assert job["run"].startswith("LAB-1-") and job["kind"] == "test"
    for more in (lambda: desk.test(**TEST), lambda: desk.switch_lab(False)):
        with pytest.raises(Refused) as refused:
            more()
        assert refused.value.reason == "busy"
    wait_for(lambda: runs)
    desk.stop()
    assert desk.wait(10) and desk.state()["job"]["reason"] == "stopped_by_operator" and len(runs) == 1


def test_stop_counts_while_the_run_is_still_being_prepared(desk, runs, monkeypatch):
    signed(desk)
    going, asked, prepare = threading.Event(), threading.Event(), launch.prepare

    def slow(*arguments):
        going.set()
        asked.wait(10)
        return prepare(*arguments)
    monkeypatch.setattr(launch, "prepare", slow)
    desk.test(**TEST)
    going.wait(10)
    desk.stop()
    asked.set()
    assert desk.wait(10) and desk.state()["job"]["reason"] == "stopped_by_operator"


def test_nothing_starts_once_the_program_is_ending(desk, runs):
    signed(desk)
    desk.close()
    with pytest.raises(Refused) as refused:
        desk.test(**TEST)
    assert refused.value.reason == "closing" and not runs


def test_a_start_that_is_under_way_when_the_program_ends_starts_nothing(desk, runs, monkeypatch):
    """Ctrl-C can come while the key is being opened. The program has to wait for that, or it would leave a run without its end."""
    signed(desk)
    opening, closed, open_key, refusals = threading.Event(), threading.Event(), desk._open, []

    def slow(*arguments):
        opening.set()
        closed.wait(10)
        return open_key(*arguments)

    def start():
        try:
            desk.test(**TEST)
        except Refused as refused:
            refusals.append(refused.reason)
    monkeypatch.setattr(desk, "_open", slow)
    starting = threading.Thread(target=start)
    starting.start()
    opening.wait(10)
    desk.close()
    threading.Timer(0.3, closed.set).start()
    assert desk.wait(10) and closed.is_set()
    starting.join(10)
    assert refusals == ["closing"] and not runs


def test_stop_counts_while_a_start_is_under_way(desk, runs, monkeypatch):
    signed(desk)
    open_key = desk._open
    monkeypatch.setattr(desk, "_open", lambda *arguments: (desk.stop(), open_key(*arguments))[1])
    desk.test(**TEST)
    assert desk.wait(10) and desk.state()["job"]["reason"] == "stopped_by_operator"
    monkeypatch.setattr(desk, "_open", open_key)
    desk.test(**(TEST | {"file": signed(desk, id="LAB-2")}))  # and not for the next one
    wait_for(lambda: len(runs) == 2)
    assert not runs[1].over.wait(0.2)
    desk.stop()
    assert desk.wait(10)


@pytest.mark.parametrize("changed, reason", [
    ({"passphrase": "wrong"}, "key_unreadable"), ({"key": "../mine"}, "no_such_key"), ({"file": "../LAB-1.json"}, "no_such_agreement"),
    ({"model": "claude-code"}, "model_not_allowed"), ({"model": "script"}, "unknown_model"), ({"model": ""}, "unknown_model")])
def test_a_test_that_is_not_allowed_does_not_start(desk, runs, changed, reason):
    signed(desk)
    with pytest.raises(Refused) as refused:
        desk.test(**(TEST | changed))
    assert refused.value.reason == reason and not runs and not list((desk.folder / "runs").iterdir())


def test_an_agreement_that_was_changed_starts_nothing(desk, runs):
    signed(desk)
    path = desk.folder / "agreements" / "LAB-1.json"
    path.write_bytes(path.read_bytes().replace(b"/payment/*", b"/nothing/*"))
    assert desk.state()["agreements"][0]["problem"] == "bad_signature"
    with pytest.raises(Refused) as refused:
        desk.test(**TEST)
    assert refused.value.reason == "bad_signature" and not runs


def test_an_api_key_is_in_the_environment_only_while_a_model_is_chosen(tmp_path, runs, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-not-real")
    desk = desks.Desk(tmp_path / "desk", signing.TrustStore(tmp_path / "home" / "trust"), tmp_path / "home")
    assert "OPENAI_API_KEY" not in os.environ
    state = desk.state()
    assert {model["kind"]: model["missing"] for model in state["models"]}["openai-api"] == "" and "sk-not-real" not in json.dumps(state)
    signed(desk, models=["openai-api"])
    seen = []

    def choose(*arguments):
        seen.append(os.environ.get("OPENAI_API_KEY"))
        raise Refused("model_not_found", "x")
    monkeypatch.setattr(models, "choose", choose)
    for _ in range(2):  # the second time as well
        with pytest.raises(Refused):
            desk.test(**(TEST | {"model": "openai-api"}))
        assert "OPENAI_API_KEY" not in os.environ
    assert seen == ["sk-not-real", "sk-not-real"]


def test_names_from_a_page_never_become_paths(desk, tmp_path):
    (tmp_path / "secret").mkdir()
    (tmp_path / "secret" / "audit.jsonl").write_text("{}\n", encoding="utf-8")
    for name in ("../../secret", str(tmp_path / "secret"), "", "."):
        for ask in (lambda: desk.follow(name, 0), lambda: desk.read_report(name), lambda: desk.write_report(name), lambda: desk.plan(name)):
            with pytest.raises(Refused) as refused:
                ask()
            assert refused.value.reason == "no_such_run"


def test_a_log_is_followed_without_its_unfinished_last_line(desk):
    folder = desk.folder / "runs" / "LAB-1-20270101T000000Z"
    folder.mkdir()
    line = json.dumps({"seq": 0, "ts": "t", "event": "ready", "data": {}, "actor": "proxy", "prev": "", "hash": ""}).encode()
    (folder / "audit.jsonl").write_bytes(line + b"\n" + line[:20])
    first = desk.follow(folder.name, 0)
    assert [entry["event"] for entry in first["entries"]] == ["ready"] and first["at"] == len(line) + 1
    assert first["summary"]["seal"] == "audit_broken"  # and says that nothing vouches for it
    (folder / "audit.jsonl").write_bytes(line + b"\n" + line + b"\n")
    assert len(desk.follow(folder.name, first["at"])["entries"]) == 1


def test_a_run_that_broke_off_says_how_much_it_had_reported(desk):
    folder = desk.folder / "runs" / "LAB-1-20270101T000000Z"
    folder.mkdir()
    log = audit.AuditLog(folder)
    log.append("controller", "run_started", engagement="LAB-1")
    log.append("agent", "agent_started", recipient="self-hosted", model="small")
    for number in (1, 2):
        log.append("agent", "finding_reported", number=number, step=number)
    log.close()
    [run] = desk.state()["runs"]
    assert run["findings"] == 2 and run["reason"] == "" and run["seal"] == "not_sealed"


def test_a_damaged_folder_does_not_take_the_page_down(desk):
    signed(desk)
    (desk.folder / "agreements" / "odd.json").write_text("[1", encoding="utf-8")
    (desk.folder / "keys" / "alone.key").write_text("x", encoding="utf-8")
    state = desk.state()
    assert {one["file"]: one["problem"] for one in state["agreements"]} == {"LAB-1.json": "", "odd.json": "manifest_invalid"}
    assert [key["name"] for key in state["keys"]["own"]] == ["mine"]


@pytest.mark.parametrize("events", [
    [("agent_started", {})], [("replay_started", {"run": "x"}), ("replay_ended", {})], [("run_started", [])], [("replay_started", {})]])
def test_a_whole_log_with_other_contents_does_not_take_the_page_down(desk, events):
    """Such as one that another version wrote. Its chain is right, but it does not say what this version looks for."""
    folder = desk.folder / "runs" / "LAB-1-20270101T000000Z"
    folder.mkdir()
    lines, head = [], audit.START
    for number, (event, data) in enumerate(events):
        entry = {"seq": number, "ts": "2027-01-01T00:00:00+00:00", "actor": "controller", "event": event, "data": data, "prev": head}
        head = hashlib.sha256(audit._canonical(entry)).hexdigest()
        lines.append(audit._canonical({**entry, "hash": head}) + b"\n")
    (folder / "audit.jsonl").write_bytes(b"".join(lines))
    audit.read(folder)  # the chain itself is right
    assert [run["seal"] for run in desk.state()["runs"]] == ["audit_unknown"]


def test_a_line_that_is_too_long_does_not_keep_the_page_busy(desk):
    folder = desk.folder / "runs" / "LAB-1-20270101T000000Z"
    folder.mkdir()
    (folder / "audit.jsonl").write_bytes(b"x" * (desks.MOST_READ + 10))
    assert desk.follow(folder.name, 0)["more"] is False
