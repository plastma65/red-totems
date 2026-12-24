# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Every backend against a stand-in on this machine: no model, no cost, nothing beyond loopback."""

import json
import os
import re
import socket
import sys
import textwrap
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import encode

from red_totems import models
from red_totems.agent import TOOLS
from red_totems.errors import Refused
from red_totems.manifest import parse
from red_totems.models import Action, Brief, ModelError, Reply, Tool, Turn, claude_code, self_hosted
from red_totems.models.claude_api import ClaudeApi
from red_totems.models.claude_code import ANSWER_TOOL, ClaudeCode
from red_totems.models.self_hosted import ROOM, SelfHosted

KEY = "sk-ant-test-0123456789"
BRIEF = Brief("the rules", "the task", (Tool("shell", "Runs it.", {"command": "what to run"}), Tool("note", "Keeps it.", {"text": "what"})))


@pytest.fixture
def server():
    """Answers each request with the next of `answers`: (status, JSON), or a function that gets the handler."""
    seen, answers = [], []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.path, dict(self.headers), json.loads(body) if body else None))
            answer = answers.pop(0) if answers else (404, {})
            if callable(answer):
                return answer(self)
            status, content = answer
            data = json.dumps(content).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST

        def log_message(self, *arguments):
            pass

    listening = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    listening.daemon_threads = True
    listening.seen, listening.answers = seen, answers
    listening.url = f"http://127.0.0.1:{listening.server_port}"
    threading.Thread(target=listening.serve_forever, daemon=True).start()
    yield listening
    listening.shutdown()
    listening.server_close()


def failure(model, turns=(), seconds=10, usd=5.0):
    with pytest.raises(ModelError) as error:
        model.ask(BRIEF, turns, seconds, usd)
    return error.value


# --- which models may see the client's data -------------------------------------------------------

REFUSES = {"self-hosted": ("claude-api", "claude-code"), "claude-api": ("self-hosted:x", "claude-code", "script:x"),
           "claude-code": ("self-hosted:x", "claude-api", "script:x")}


@pytest.mark.parametrize("allowed, wanted", [(allowed, wanted) for allowed, others in REFUSES.items() for wanted in others])
def test_a_model_the_manifest_does_not_name_is_refused_before_anything_else(example, monkeypatch, allowed, wanted):
    example["data"]["models"] = [allowed]

    def touched(*arguments, **more):
        raise AssertionError("it went on")
    monkeypatch.setattr(socket, "getaddrinfo", touched)
    monkeypatch.setattr("shutil.which", touched)
    monkeypatch.setitem(sys.modules, "anthropic", None)
    with pytest.raises(Refused) as refused:
        models.choose(parse(encode(example)), wanted, self_hosted.DEFAULT_URL)
    assert refused.value.reason == "model_not_allowed" and allowed in refused.value.detail


@pytest.mark.parametrize("wanted", ["", "claude", "openai:gpt", "Claude-API"])
def test_an_unknown_kind_is_refused(example, wanted):
    with pytest.raises(Refused, match="unknown_model"):
        models.choose(parse(encode(example)), wanted, "")


def test_an_allowed_model_is_made_and_its_key_leaves_the_environment(example, monkeypatch):
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "http://elsewhere.invalid")
    example["data"]["models"] = ["claude-api"]
    model = models.choose(parse(encode(example)), "claude-api", "")
    assert (model.name, model.recipient) == ("claude-opus-5-6", "claude-api")
    assert str(model._client.base_url).startswith("https://api.anthropic.com")
    assert "ANTHROPIC_API_KEY" not in os.environ


# --- self-hosted ----------------------------------------------------------------------------------


def chat(message, finish="tool_calls"):
    return 200, {"model": "small", "choices": [{"message": message, "finish_reason": finish}],
                 "usage": {"prompt_tokens": 7, "completion_tokens": 3}}


def call(name="shell", arguments='{"command": "id"}'):
    return {"content": "", "tool_calls": [{"function": {"name": name, "arguments": arguments}}]}


@pytest.fixture
def small(server):
    server.answers += [(200, {"version": "1"}), (200, {"capabilities": ["tools"]})]
    model = SelfHosted("small", f"{server.url}/v1")
    server.seen.clear()
    return model


def test_self_hosted_asks_and_understands(server, small):
    server.answers.append(chat(call()))
    turns = [Turn(Reply(Action("shell", {"command": "ls"}), "looking"), "a result")]
    reply = small.ask(BRIEF, turns, 10, 1)
    assert reply == Reply(Action("shell", {"command": "id"}), "", 0.0, 7, 3, "small")
    [(path, _, body)] = server.seen
    assert path == "/v1/chat/completions" and body["model"] == "small" and body["max_tokens"]
    assert [message["role"] for message in body["messages"]] == ["system", "user", "assistant", "tool"]
    assert body["messages"][3]["content"] == "a result"
    assert body["tools"][0]["function"]["parameters"]["required"] == ["command"]


def test_self_hosted_without_a_call_is_the_end(server, small):
    server.answers.append(chat({"content": "all done"}, "stop"))
    assert small.ask(BRIEF, (), 10, 1).action is None


@pytest.mark.parametrize("arguments", ["{not json", "[1]", None, "5"])
def test_self_hosted_arguments_that_make_no_sense_become_empty(server, small, arguments):
    server.answers.append(chat(call(arguments=arguments)))
    assert small.ask(BRIEF, (), 10, 1).action == Action("shell", {})


@pytest.mark.parametrize("answer, again", [
    ((500, {}), True), ((429, {}), True), ((400, {}), False), ((200, []), True), ((200, {}), True), ((200, {"choices": []}), True),
    ((200, {"choices": [5]}), True), (chat(call(), "length"), True), (chat({"tool_calls": [{}]}), True), ((302, {}), False)])
def test_self_hosted_failures(server, small, answer, again):
    server.answers.append(answer)
    error = failure(small)
    assert (error.reason, error.again) == ("model_failed", again)


def test_self_hosted_old_results_make_room_and_notes_stay(server, small):
    server.answers.append(chat(call()))
    turns = [Turn(Reply(Action("note", {"text": f"note {number}"})), str(number) * ROOM) for number in range(3)]
    small.ask(BRIEF, turns, 10, 1)
    messages = json.dumps(server.seen[0][2]["messages"])
    assert "2" * ROOM in messages and "1" * ROOM not in messages and all(f"note {number}" in messages for number in range(3))


def test_self_hosted_gets_as_much_room_as_the_operator_says(server, small, example):
    turns = [Turn(Reply(Action("shell", {"command": f"c{number}"})), str(number) * 8000) for number in range(9)]
    for room, whole in ((ROOM, 2), (50_000, 6), (self_hosted.MOST_ROOM, 9)):
        server.answers += [(404, {}), chat(call())]
        model = SelfHosted("small", f"{server.url}/v1", room)
        model.ask(BRIEF, turns, 10, 1)
        results = [message["content"] for message in server.seen[-1][2]["messages"] if message["role"] == "tool"]
        assert [len(text) == 8000 for text in results] == [False] * (9 - whole) + [True] * whole
    server.answers += [(404, {})] * 2
    assert small.room == ROOM == 24_000  # what every run had before there was a choice
    wanted = "self-hosted:small", f"{server.url}/v1"
    assert models.choose(parse(encode(example)), *wanted).room == ROOM and models.choose(parse(encode(example)), *wanted, 90_000).room == 90_000


@pytest.mark.parametrize("room", [-1, 0, self_hosted.LEAST_ROOM - 1, self_hosted.MOST_ROOM + 1])
def test_a_room_without_measure_is_refused(server, room):
    with pytest.raises(Refused, match="room_invalid"):
        SelfHosted("small", f"{server.url}/v1", room)
    assert server.seen == []


@pytest.mark.parametrize("wanted", ["claude-api", "claude-code", "script:x"])
def test_a_room_that_would_do_nothing_is_refused(example, wanted):
    example["data"]["models"] = ["claude-api", "claude-code", "self-hosted"]
    with pytest.raises(Refused, match="room_not_used"):
        models.choose(parse(encode(example)), wanted, "", 50_000)


def test_self_hosted_a_slow_answer_is_given_up(server, small):
    server.answers.append(lambda handler: time.sleep(3))
    started = time.monotonic()
    assert failure(small, seconds=0.3).again and time.monotonic() - started < 2


def test_self_hosted_a_cancelled_call_tells_the_server(server, small):
    waited, noticed = [], threading.Event()

    def answer(handler):
        threading.Timer(0.3, small.cancel).start()
        handler.connection.settimeout(5)
        started = time.monotonic()
        waited.append((handler.connection.recv(1), time.monotonic() - started))
        noticed.set()
    server.answers.append(answer)
    failure(small, seconds=30)
    assert noticed.wait(10)  # the call may return before the server's thread has got this far
    assert waited[0][0] == b"" and waited[0][1] < 3


@pytest.mark.parametrize("address, fine", [
    ("127.0.0.1", True), ("::1", True), ("192.168.1.5", True), ("10.0.0.1", True), ("fd00::1", True),
    ("203.0.113.5", False), ("2001:db8::1", False), ("169.254.169.254", False), ("0.0.0.0", False), ("100.64.0.1", False)])
def test_only_an_own_address_counts_as_self_hosted(monkeypatch, address, fine):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (address, 80))])

    def connect(*arguments, **more):
        assert fine, "it connected"
        raise OSError
    monkeypatch.setattr(socket, "create_connection", connect)
    with pytest.raises(Refused) as refused:
        SelfHosted("x", "http://models.example/v1")
    assert refused.value.reason == ("model_unreachable" if fine else "model_not_self_hosted")


def test_one_public_address_among_several_is_enough_to_refuse(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(0, 0, 0, "", (ip, 80)) for ip in ("127.0.0.1", "203.0.113.5")])
    with pytest.raises(Refused, match="model_not_self_hosted"):
        SelfHosted("x", "http://models.example/v1")


@pytest.mark.parametrize("name, shown", [("big", {"remote_host": "https://ollama.com"}), ("big", {"remote_model": "big"}),
                                         ("big:cloud", {}), ("big:120b-cloud", {})])
def test_an_ollama_model_that_runs_in_the_cloud_is_refused(server, name, shown):
    server.answers += [(200, {"version": "1"}), (200, shown)]
    with pytest.raises(Refused, match="model_not_self_hosted"):
        SelfHosted(name, f"{server.url}/v1")


def test_a_server_that_is_not_ollama_works_too(server):
    server.answers += [(404, {}), chat(call())]
    assert SelfHosted("m", f"{server.url}/v1").ask(BRIEF, (), 10, 1).action


@pytest.mark.parametrize("url", ["ftp://127.0.0.1/", "http://", "127.0.0.1:1", "http://u:p@127.0.0.1/", "http://127.0.0.1:x/", "http://127.0.0.1/?a"])
def test_a_bad_address_is_refused(url):
    with pytest.raises(Refused, match="model_url_invalid"):
        SelfHosted("m", url)


# --- the Claude API -------------------------------------------------------------------------------


def message(stop="tool_use", content=None, **more):
    return 200, {"id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "stop_reason": stop,
                 "content": content if content is not None else [THINKING, USE], "stop_sequence": None,
                 "usage": {"input_tokens": 1000, "cache_creation_input_tokens": 2000, "cache_read_input_tokens": 3000,
                           "output_tokens": 500}, **more}


THINKING = {"type": "thinking", "thinking": "", "signature": "c2ln"}
USE = {"type": "tool_use", "id": "toolu_1", "name": "shell", "input": {"command": "id"}}
COST = (1000 * 4 + 2000 * 5 + 3000 * 0.2 + 500 * 20) / 1e6


@pytest.fixture
def claude(server, monkeypatch):
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", KEY)
    return ClaudeApi(url=server.url)


def test_claude_asks_understands_and_counts(server, claude):
    server.answers += [message(), message("end_turn", [{"type": "text", "text": "done"}])]
    first = claude.ask(BRIEF, (), 10, 5)
    assert first.action == Action("shell", {"command": "id"}) and first.usd == pytest.approx(COST) and first.tokens_in == 6000
    last = claude.ask(BRIEF, [Turn(first, "a result")], 10, 5)
    assert last.action is None and last.text == "done"
    path, headers, body = server.seen[1]
    assert path == "/v1/messages" and KEY in str(headers)
    assert body["model"] == "claude-opus-5-6" and body["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}
    assert not {"temperature", "top_p", "top_k", "thinking", "fallbacks"} & set(body)
    assert all(tool["strict"] and tool["input_schema"]["additionalProperties"] is False for tool in body["tools"])
    assert body["messages"][1]["content"][0]["signature"] == "c2ln"  # its reasoning goes back as it came
    assert body["messages"][2]["content"] == [{"type": "tool_result", "tool_use_id": "toolu_1", "content": "a result"}]
    assert body["messages"][:1] == server.seen[0][2]["messages"]  # history only grows


@pytest.mark.parametrize("answer, reason, again, usd", [
    (message("refusal", [], stop_details={"type": "refusal", "category": "cyber", "explanation": None}), "model_refused", False, COST),
    (message("max_tokens"), "model_failed", True, COST), (message("schema_enforcement_failed"), "model_failed", True, COST),
    (message(content=[USE, {**USE, "id": "toolu_2"}]), "model_failed", True, COST),
    (message("end_turn"), "model_failed", True, COST),
    ((401, {"type": "error", "error": {"type": "authentication_error", "message": f"bad key {KEY}"}}), "model_failed", False, 0),
    ((429, {"type": "error", "error": {"type": "rate_limit_error", "message": "slow down"}}), "model_failed", True, 0),
    ((529, {"type": "error", "error": {"type": "overloaded_error", "message": "busy"}}), "model_failed", True, 0)])
def test_claude_failures(server, claude, answer, reason, again, usd):
    server.answers.append(answer)
    error = failure(claude)
    assert (error.reason, error.again, error.usd) == (reason, again, pytest.approx(usd))
    assert KEY not in str(error) and len(server.seen) == 1  # the SDK did not try again by itself


def test_claude_a_lost_answer_counts_as_paid(server, claude):
    server.answers.append(lambda handler: time.sleep(3))
    error = failure(claude, seconds=0.3)
    assert error.again and error.usd == claude.most(BRIEF, ()) > 0.32


def test_claude_the_most_a_call_can_cost_is_never_too_low(server, claude):
    text = "đ<>\n" * 5000
    turns = [Turn(Reply(Action("shell", {}), raw=[THINKING, USE]), text)]
    assert claude.most(BRIEF, turns) > (len(text) * 5 + 16_000 * 20) / 1e6


def test_claude_needs_a_known_price_and_a_key(monkeypatch):
    pytest.importorskip("anthropic")
    with pytest.raises(Refused, match="unknown_model"):
        ClaudeApi("claude-unheard-of")
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANTHROPIC_CONFIG_DIR", "/nowhere")
    with pytest.raises(Refused, match="no_credentials"):
        ClaudeApi()


# --- Claude Code ----------------------------------------------------------------------------------

FAKE = """
import json, os, sys, time
folder = os.path.dirname(os.path.abspath(__file__))
seen = {"arguments": sys.argv[1:], "environment": dict(os.environ), "folder": os.getcwd(), "input": sys.stdin.buffer.read().decode()}
json.dump(seen, open(os.path.join(folder, "seen.json"), "w"))
for line in json.load(open(os.path.join(folder, "says.json"))):
    if isinstance(line, (int, float)):
        time.sleep(line)
    else:
        print(line if isinstance(line, str) else json.dumps(line), flush=True)
open(os.path.join(folder, "finished"), "w").close()
sys.exit(int(open(os.path.join(folder, "code")).read()))
"""
INIT = {"type": "system", "subtype": "init", "tools": [ANSWER_TOOL], "mcp_servers": [], "model": "claude-opus-5-6"}


def result(answer=None, **more):
    return {"type": "result", "subtype": "success", "is_error": False, "total_cost_usd": 0.03, "structured_output": answer,
            "usage": {"input_tokens": 5, "cache_read_input_tokens": 10, "output_tokens": 2}, **more}


def answered():
    return result({"tool": "shell", "arguments": {"command": "id"}})


@pytest.fixture
def program(tmp_path):
    """A stand-in for `claude` that notes how it was started and then says what it was given."""
    class Program:
        folder = tmp_path
        model = ClaudeCode("opus", (sys.executable, str(tmp_path / "fake.py")))

        def says(self, *lines, code=0):
            (tmp_path / "says.json").write_text(json.dumps(lines))
            (tmp_path / "code").write_text(str(code))
            return self.model

        def seen(self):
            return json.loads((tmp_path / "seen.json").read_text())
    (tmp_path / "fake.py").write_text(textwrap.dedent(FAKE))
    return Program()


def test_claude_code_asks_and_understands(program):
    model = program.says({"type": "system", "subtype": "hook_started"}, INIT, result({"tool": "shell", "arguments": {"command": "id"}}))
    assert model.most(BRIEF, ()) == 0
    reply = model.ask(BRIEF, [Turn(Reply(Action("note", {"text": "đã xem"})), "Noted.")], 20, 1.5)
    assert reply == Reply(Action("shell", {"command": "id"}), "", 0.03, 15, 2, "claude-opus-5-6")
    assert model.most(BRIEF, ()) == 0.03
    seen = program.seen()
    assert "the task" in seen["input"] and "đã xem" in seen["input"] and "Noted." in seen["input"]
    arguments = seen["arguments"]
    assert {"-p", "--safe-mode", "--strict-mcp-config", "--no-session-persistence"} <= set(arguments) and "--bare" not in arguments
    options = {name: arguments[arguments.index(name) + 1] for name in ("--tools", "--max-budget-usd", "--model", "--system-prompt")}
    assert options["--tools"] == "" and options["--max-budget-usd"] == "1.50" and options["--model"] == "opus"
    assert "the rules" in options["--system-prompt"] and "Runs it." in options["--system-prompt"]


def test_claude_code_gets_neither_keys_nor_the_settings_of_another_session(program, monkeypatch):
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AWS_SECRET_ACCESS_KEY", "SOMETHING"):
        monkeypatch.setenv(name, KEY)
    program.says(INIT, result({"tool": "finish", "arguments": {}})).ask(BRIEF, (), 20, 1)
    seen = program.seen()
    assert KEY not in json.dumps(seen["environment"])
    assert os.path.dirname(seen["folder"]) == seen["folder"]  # the root, which names nobody


LONG = Brief("the rules", "the task", TOOLS)


def long_run(steps, result="r" * 8000, command="c" * 200):
    """Mostly commands with the longest results that there are. Every tenth step is a note, and every tenth a finding."""
    def turn(number):
        if number % 10 == 0:
            return Turn(Reply(Action("note", {"text": f"note {number} " + "n" * 2000})), "Noted.")
        if number % 10 == 5:
            return Turn(Reply(Action("report_finding", {"title": f"finding {number}", "impact": "i" * 2000})), f"Recorded as finding {number}, unverified.")
        return Turn(Reply(Action("shell", {"command": f"run {number} {command}"})), f"result {number} {result}")
    return [turn(number) for number in range(1, steps + 1)]


@pytest.mark.parametrize("steps, result, command", [
    (100, "r" * 8000, "c" * 200), (200, "r" * 8000, "c" * 200), (200, "\u1ebf" * 8000, "c" * 200), (200, "r" * 8000, "c" * 9000), (1000, "r" * 8000, "c" * 9000)])
def test_claude_code_gets_a_long_run_within_its_room_and_nothing_that_was_to_be_kept_is_missing(program, steps, result, command):
    turns = long_run(steps, result, command)
    program.says(INIT, answered()).ask(LONG, turns, 60, 1)
    text = program.seen()["input"]
    kept = sum(len(json.dumps(turn.reply.action.arguments)) for turn in turns if turn.reply.action.tool != "shell")
    assert len(text.encode()) < claude_code.ROOM + 20_000 + kept + 900 * steps < 10_000_000  # the most that Claude Code reads
    for number in range(5, steps + 1, 5):
        assert f'"finding {number}"' in text and f"Recorded as finding {number}," in text if number % 10 else f"note {number} {'n' * 2000}" in text
    last = [number for number in range(1, steps + 1) if number % 5][-1]
    assert f"result {last} {result}" in text and f"result 1 {result[:50]}" not in text
    assert all(f"run {number} " in text for number in range(1, steps + 1) if number % 5)  # each command can still be recognized
    # It is told how far that goes, and at each place.
    [up_to] = re.findall(r"your actions up to number (\d+) are left out", text)
    assert text.count("(left out to save room: ") == len([number for number in range(1, int(up_to) + 1) if number % 5])
    assert f"Your action {int(up_to)}:" in text and f"result {int(up_to)} " not in text


def test_claude_code_gets_all_of_a_short_run(program):
    turns = long_run(40)
    program.says(INIT, answered()).ask(LONG, turns, 60, 1)
    text = program.seen()["input"]
    assert "left out" not in text and all(turn.result in text for turn in turns)


def test_claude_code_gets_the_newest_result_however_long(program, monkeypatch):
    monkeypatch.setattr(claude_code, "ROOM", 100)
    turns = long_run(3)
    program.says(INIT, answered()).ask(LONG, turns, 60, 1)
    text = program.seen()["input"]
    assert turns[2].result in text and turns[1].result not in text and "up to number 2 are" in text


def test_claude_code_can_finish(program):
    assert program.says(INIT, result({"tool": "finish", "arguments": {}})).ask(BRIEF, (), 20, 1).action is None


def test_claude_code_is_told_that_the_names_of_actions_are_not_tools(program):
    program.says(INIT, GOOD).ask(BRIEF, [Turn(Reply(Action("note", {"text": "x"})), "Noted.")], 20, 1)
    seen = program.seen()
    rules = seen["arguments"][seen["arguments"].index("--system-prompt") + 1]
    before, names = rules.split("The names:")
    assert f"by calling {ANSWER_TOOL} exactly once. It is the only tool you can call." in before
    assert "not tools: calling one of them directly ends the whole run" in before
    assert all(f"\n- {name}: " in names for name in (*(tool.name for tool in BRIEF.tools), "finish"))
    assert seen["input"].endswith(f"call {ANSWER_TOOL} once, with the action's name in the field `tool`.")


def test_claude_code_that_calls_an_action_as_a_tool_still_ends_the_run(program):
    called = {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "note", "input": {"text": "x"}}]}}
    error = failure(program.says(INIT, called, 3, GOOD), seconds=20)
    assert (error.reason, error.again) == ("claude_code_not_confined", False) and "it used the tool note" in error.detail
    time.sleep(0.2)
    assert not (program.folder / "finished").exists()


USED = {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Bash", "input": {}}]}}
GOOD = result({"tool": "shell", "arguments": {"command": "id"}})


@pytest.mark.parametrize("lines", [
    ({**INIT, "tools": [ANSWER_TOOL, "Bash"]}, 3, GOOD), ({**INIT, "tools": ["Read"]}, 3, GOOD), ({**INIT, "tools": None}, 3, GOOD),
    ({**INIT, "mcp_servers": [{"name": "files", "status": "connected"}]}, 3, GOOD), ({**INIT, "mcp_servers": None}, 3, GOOD),
    ({"type": "system", "subtype": "init"}, 3, GOOD), (INIT, USED, 3, GOOD), (GOOD, 3), (USED, 3, GOOD)])
def test_claude_code_with_any_other_tool_is_stopped_at_once(program, lines):
    error = failure(program.says(*lines), seconds=20)
    assert (error.reason, error.again) == ("claude_code_not_confined", False)
    time.sleep(0.2)
    assert not (program.folder / "finished").exists()


@pytest.mark.parametrize("lines, code, again, said", [
    ((INIT, result(is_error=True, result="Not logged in", api_error_status=401)), 1, False, "Not logged in"),
    ((INIT, result(is_error=True, result="busy", api_error_status=529)), 1, True, "busy"),
    ((INIT, result()), 0, True, "no action"), ((INIT,), 1, True, "without an answer"), ((), 0, True, "without an answer"),
    ((INIT, "not json"), 0, True, "unexpected"), ((INIT, "[]"), 0, True, "unexpected"),
    ((INIT, result({"arguments": {}})), 0, True, "unexpected")])
def test_claude_code_failures(program, lines, code, again, said):
    error = failure(program.says(*lines, code=code))
    assert (error.reason, error.again) == ("model_failed", again) and said in error.detail


def test_claude_code_a_call_that_cannot_say_its_price_counts_as_much_as_the_dearest_one(program):
    program.says(INIT, answered()).ask(BRIEF, (), 10, 1)
    for lines in ((INIT,), (INIT, "not json")):
        assert failure(program.says(*lines)).usd == 0.03
    used = {"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "note"}]}}
    assert failure(program.says(INIT, used)).usd == 0.03


def test_claude_code_a_refusal_is_final(program):
    error = failure(program.says(INIT, result(is_error=True, stop_reason="refusal", result="safeguards", terminal_reason="api_error"), code=1))
    assert (error.reason, error.again, error.usd) == ("model_refused", False, 0.03)


def test_claude_code_that_hangs_is_ended(program):
    started = time.monotonic()
    assert failure(program.says(INIT, 30), seconds=1).again and time.monotonic() - started < 10


def test_claude_code_can_be_cancelled(program):
    model = program.says(INIT, 30)

    def cancel():
        while not (program.folder / "seen.json").exists() and time.monotonic() - started < 5:
            time.sleep(0.05)  # before it runs there is nothing to cancel
        model.cancel()
    started = time.monotonic()
    threading.Thread(target=cancel, daemon=True).start()
    failure(model, seconds=60)
    assert time.monotonic() - started < 10


def test_claude_code_missing_or_unusable_is_refused(monkeypatch):
    for found in (None, r"C:\npm\claude.CMD"):
        monkeypatch.setattr("shutil.which", lambda name: found)
        with pytest.raises(Refused, match="claude_code_missing"):
            ClaudeCode()
    with pytest.raises(Refused, match="unknown_model"):
        ClaudeCode("--mcp-config=x")


# --- the agent's real tools -----------------------------------------------------------------------


def objects(schema):
    if isinstance(schema, dict):
        if schema.get("type") == "object":
            yield schema
        for part in schema.values():
            yield from objects(part)


def test_the_agents_tools_fit_every_kind_of_model(program):
    """The Claude API checks arguments strictly only if each object is closed and needs all its fields."""
    found = [each for tool in TOOLS for each in objects(tool.schema())]
    assert len(found) > 5 and all(each["additionalProperties"] is False and set(each["required"]) == set(each["properties"]) for each in found)
    command = program.says(INIT)._command(Brief("rules", "task", TOOLS), 1.0)
    arguments = json.loads(command[command.index("--json-schema") + 1])["properties"]["arguments"]["properties"]
    assert arguments["attack"]["items"]["properties"]["method"]["enum"] and arguments["command"]["type"] == "string"
    assert "`control`, The same for a harmless comparison" in command[command.index("--system-prompt") + 1]
    assert len(" ".join(command)) < 20_000  # Windows allows about 32,000 characters
