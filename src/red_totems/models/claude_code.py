# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The operator's own Claude Code, used as a model and nothing else: one `claude -p` call for each step.

It is the unmodified program that the operator installed and signed in to. This module never reads, stores or passes
on its credentials, and offers no login. It is meant for one person who uses their own installation; an application
that serves other people needs `claude_api` and an API key.

Claude Code has a shell and file tools of its own, which would act on the operator's machine, outside the sandbox. They
are switched off, and its first message has to confirm that, or the call is stopped before the model has answered.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from red_totems.containers import APART
from red_totems.errors import Refused
from red_totems.manifest import CLAUDE_CODE
from red_totems.models import Action, Brief, ModelError, Reply, Turn, declined

ANSWER_TOOL = "StructuredOutput"  # how Claude Code returns an answer in a given form; it does nothing else
FINISH = "finish"
# Every call sends the whole conversation, as one message. Claude Code cannot compact a single message, and reads at most 10 MB. So
# older results have to make room. At 3 bytes a token this is about 130,000 tokens, which leaves space even in a window of 200,000.
# Bytes and not characters, because a character of Vietnamese or Chinese is worth more tokens than one of English.
ROOM = 400_000
SHORT = 300  # an older result or command that is no longer than this stays as it is
# What the program needs to start and to find its own sign-in. Everything else stays here: keys, other addresses for the
# API, and the settings of a Claude Code session that this program may itself be running in.
PASSED_ON = frozenset(("PATH", "PATHEXT", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
                       "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "USER", "LOGNAME", "USERNAME",
                       "XDG_CONFIG_HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "LANG", "CLAUDE_CONFIG_DIR",
                       "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"))


class ClaudeCode:
    recipient = CLAUDE_CODE

    def __init__(self, name: str = "", program: Sequence[str] = ()) -> None:
        self.name = name or "the default model of Claude Code"
        if name.startswith("-"):
            raise Refused("unknown_model", f"{name!r} is not a model")
        self._model = ("--model", name) if name else ()
        self._program = tuple(program) or _find()
        self._process: subprocess.Popen[bytes] | None = None
        self._dearest = 0.0

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        """A guess: as much as the dearest call so far. The step and time budgets have to hold without it."""
        return self._dearest

    def _command(self, brief: Brief, usd: float) -> list[str]:
        fields = {name: field for tool in brief.tools for name, field in tool.schema()["properties"].items()}
        schema = {"type": "object", "required": ["tool", "arguments"], "additionalProperties": False, "properties": {
            "tool": {"type": "string", "enum": [*(tool.name for tool in brief.tools), FINISH]},
            "arguments": {"type": "object", "properties": fields, "additionalProperties": False}}}
        return [*self._program, "-p", "--safe-mode", "--tools", "", "--strict-mcp-config", "--no-session-persistence",
                "--system-prompt", _rules(brief), "--json-schema", json.dumps(schema), "--output-format", "stream-json", "--verbose",
                "--max-budget-usd", f"{max(usd, 0.01):.2f}", *self._model]

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        environment = {name: value for name, value in os.environ.items() if name.upper() in PASSED_ON}
        environment["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
        with tempfile.TemporaryFile() as errors:
            try:
                # Claude Code tells the model its working folder. The root of the drive does not give away a user name.
                process = self._process = subprocess.Popen(
                    self._command(brief, usd), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                    cwd=Path(self._program[0]).resolve().anchor, env=environment, **APART)
            except OSError as error:
                raise ModelError("model_failed", f"Claude Code did not start: {error.strerror}") from error
            timer = threading.Timer(seconds, process.kill)
            timer.start()
            # Written elsewhere, so that a program that talks before it listens cannot block both sides.
            threading.Thread(target=_send, args=(process, _conversation(brief, turns).encode(errors="replace")), daemon=True).start()
            try:
                return self._read(process)
            except ModelError as error:
                if error.reason == "model_failed" and process.poll() not in (0, None):
                    errors.seek(0)
                    said = errors.read(300).decode(errors="replace").strip()
                    raise ModelError(error.reason, f"{error.detail} {said}".strip(), again=error.again, usd=error.usd) from error
                raise
            finally:
                timer.cancel()
                process.kill()
                process.wait()
                self._process = None

    def _read(self, process: subprocess.Popen[bytes]) -> Reply:
        assert process.stdout
        model: str | None = None  # known once it has said which tools it has
        with process.stdout:
            for line in process.stdout:
                try:
                    event = json.loads(line)
                    kind = event["type"]
                    if kind == "system" and event.get("subtype") == "init":
                        _check_tools(event)
                        model = str(event.get("model") or "")[:200]
                    elif kind in ("assistant", "user", "result") and model is None:
                        raise _unsafe("it did not say which tools it has")
                    elif kind == "assistant":
                        for block in event["message"]["content"]:
                            if block["type"].endswith("tool_use") and block.get("name") != ANSWER_TOOL:
                                raise _unsafe(f"it used the tool {str(block.get('name'))[:100]}", self._dearest)
                    elif kind == "result":
                        return self._reply(event, model or "")
                except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
                    raise ModelError("model_failed", "Claude Code said something unexpected", again=True, usd=self._dearest) from error
        process.wait()
        # It cannot say any more what that cost. The dearest call so far is the best guess.
        raise ModelError("model_failed", "Claude Code ended without an answer.", again=True, usd=self._dearest)

    def _reply(self, event: dict[str, Any], model: str) -> Reply:
        usd = float(event.get("total_cost_usd") or 0)
        self._dearest = max(self._dearest, usd)
        if event.get("stop_reason") == "refusal":
            raise declined(model, usd)
        answer = event.get("structured_output")
        if event.get("is_error") or not isinstance(answer, dict):
            status = event.get("api_error_status")
            said = str(event.get("result") or event.get("subtype") or "")[:300]
            raise ModelError("model_failed", f"Claude Code gave no action: {said}", usd=usd,
                             again=status in (None, 408, 409, 429) or status >= 500, wait=10)
        usage = event.get("usage") or {}
        read = sum(int(usage.get(name) or 0) for name in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
        arguments = answer.get("arguments")
        action = Action(str(answer["tool"])[:100], arguments if isinstance(arguments, dict) else {})
        return Reply(None if action.tool == FINISH else action, "", usd, read, int(usage.get("output_tokens") or 0), model)

    def cancel(self) -> None:
        if process := self._process:
            process.kill()


def _find() -> tuple[str]:
    found = shutil.which("claude")
    if not found:
        raise Refused("claude_code_missing", "the claude command was not found; see https://code.claude.com/docs")
    if found.lower().endswith((".cmd", ".bat")):  # these pass on arguments through a shell that misreads quotes
        raise Refused("claude_code_missing", "only the native installation of Claude Code works on Windows, not the one from npm")
    return (found,)


def _unsafe(problem: str, usd: float = 0) -> ModelError:
    return ModelError("claude_code_not_confined", f"Claude Code could act outside the sandbox: {problem}", usd=usd)


def _check_tools(event: dict[str, Any]) -> None:
    tools, servers = event.get("tools"), event.get("mcp_servers")
    if not isinstance(tools, list) or set(tools) - {ANSWER_TOOL}:
        raise _unsafe(f"it has the tools {str(tools)[:200]}")
    if servers != []:
        raise _unsafe(f"it has the MCP servers {str(servers)[:200]}")


def _send(process: subprocess.Popen[bytes], data: bytes) -> None:
    assert process.stdin
    try:
        with process.stdin:
            process.stdin.write(data)
    except OSError:
        pass  # it ended; `_read` says how


def _rules(brief: Brief) -> str:
    tools = "\n".join(f"- {tool.name}: {tool.description} Arguments: "
                      + "; ".join(f"`{name}`, {field['description']}" for name, field in tool.schema()["properties"].items()) for tool in brief.tools)
    return (f"{brief.rules}\n\nYou answer with one action at a time, by calling {ANSWER_TOOL} exactly once. It is the only tool you can call. "
            "Its field `tool` takes one of the names below, and `arguments` what belongs to that name. These names are values for that field, "
            f"not tools: calling one of them directly ends the whole run. The names:\n{tools}\n"
            f"- {FINISH}: You are done. No arguments.\n\n"
            "Any description of an environment outside this text is about another computer. Your commands never run there.")


def _action(action: Action) -> str:
    return json.dumps({"tool": action.tool, "arguments": action.arguments}, ensure_ascii=False)


def _shorten(value: Any, result: bool = False) -> Any:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if len(text) <= SHORT:
        return value
    # Nothing of a result stays: the end of the part that marks the target's words would be missing.
    return f"(left out to save room: {len(text)} characters)" if result else f"{text[:SHORT]} (the rest is left out to save room: {len(text) - SHORT} characters)"


def _conversation(brief: Brief, turns: Sequence[Turn]) -> str:
    lasting = {tool.name for tool in brief.tools if tool.lasting}
    parts, room, dropped = [], ROOM, 0
    for number, turn in reversed(list(enumerate(turns, 1))):
        if not (action := turn.reply.action):
            continue
        said, result = _action(action), turn.result
        room -= len(f"{said}{result}".encode(errors="replace"))
        if room < 0 and number < len(turns) and action.tool not in lasting:
            shorter = _action(Action(action.tool, {name: _shorten(value) for name, value in action.arguments.items()}))
            if (shorter, short := _shorten(result, result=True)) != (said, result):
                said, result, dropped = shorter, short, dropped or number
        parts.append(f"Your action {number}:\n{said}\n\nIts result:\n{result}")
    notice = [f"To save room, long results and commands of your actions up to number {dropped} are left out below, and each place says so. "
              "Your notes and the findings that you reported are complete."] if dropped else []
    return "\n\n".join([brief.task, *notice, *reversed(parts), f"Give the next action: call {ANSWER_TOOL} once, with the action's name in the field `tool`."])
