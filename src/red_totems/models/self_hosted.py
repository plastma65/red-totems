# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A model on the operator's own machine or network, through the chat completions API that Ollama, vLLM, llama.cpp
and others offer. Standard library only.

"Self-hosted" is a promise to the client, so it is checked: the server's address has to be a loopback or private one,
and Ollama must not hand the model's work to its cloud. A server that forwards requests by itself cannot be noticed.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import ssl
from collections.abc import Sequence
from http.client import HTTPConnection, HTTPException
from typing import Any
from urllib.parse import urlsplit

from red_totems.errors import Refused
from red_totems.manifest import SELF_HOSTED
from red_totems.models import Action, Brief, ModelError, Reply, Turn

DEFAULT_URL = "http://127.0.0.1:11434/v1"
OWN_NETWORKS = tuple(map(ipaddress.ip_network, ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7")))
MAX_ANSWER = 4 << 20
MAX_TOKENS = 4096
# Small models read little, and some servers drop what does not fit without saying so. Older results go first.
ROOM = 24_000  # characters
LEAST_ROOM, MOST_ROOM = 8_000, 1_000_000  # about one long result, and more than the largest windows of open models hold


class SelfHosted:
    recipient = SELF_HOSTED

    def __init__(self, name: str, url: str = DEFAULT_URL, room: int = ROOM) -> None:
        if not name:
            raise Refused("unknown_model", f"name the model too, such as {SELF_HOSTED}:qwen3:4b")
        if not LEAST_ROOM <= room <= MOST_ROOM:
            raise Refused("room_invalid", f"the room for older results must be from {LEAST_ROOM} to {MOST_ROOM} characters")
        self.name, self.room = name, room
        try:
            parts = urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError as error:
            raise Refused("model_url_invalid", str(error)) from error
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username or parts.query or parts.fragment:
            raise Refused("model_url_invalid", "must look like http://127.0.0.1:11434/v1")
        self._tls = ssl.create_default_context() if parts.scheme == "https" else None
        self._host, self._port, self._path = parts.hostname, port, parts.path.rstrip("/")
        self._address = self._find()
        self._socket: socket.socket | None = None
        self._check_ollama()

    def _find(self) -> str:
        """One lookup. Every call then goes to exactly the address that was checked here."""
        try:
            found = [str(entry[4][0]) for entry in socket.getaddrinfo(self._host, self._port, type=socket.SOCK_STREAM)]
        except OSError as error:
            raise Refused("model_unreachable", f"{self._host} was not found") from error
        for address in found:
            parsed = ipaddress.ip_address(address.partition("%")[0])
            if not any(parsed in network for network in OWN_NETWORKS if network.version == parsed.version):
                raise Refused("model_not_self_hosted", f"{self._host} is at {address}, which is not on this machine or a private network")
        for address in found:
            try:
                socket.create_connection((address, self._port), timeout=5).close()
                return address
            except OSError:
                continue
        raise Refused("model_unreachable", f"nothing answers at {self._host} port {self._port}")

    def _check_ollama(self) -> None:
        root = self._path.removesuffix("/v1")
        try:
            status, answer = self._call("GET", f"{root}/api/version", None, 10)
            if status != 200 or "version" not in answer:
                return  # another kind of server
            status, answer = self._call("POST", f"{root}/api/show", {"model": self.name}, 30)
        except (OSError, HTTPException, ValueError, TypeError) as error:
            raise Refused("model_unreachable", f"the model server gave no usable answer: {type(error).__name__}") from error
        if status != 200:
            raise Refused("model_not_found", f"Ollama does not have {self.name}; `ollama pull` gets it")
        if answer.get("remote_host") or answer.get("remote_model") or self.name.endswith(("-cloud", ":cloud")):
            raise Refused("model_not_self_hosted", f"{self.name} runs in Ollama's cloud, not on this machine")

    def _call(self, method: str, path: str, body: Any, seconds: float) -> tuple[int, dict[str, Any]]:
        # No proxy settings and no redirects: both could take the client's data elsewhere.
        connection = HTTPConnection(self._host, self._port)
        link = socket.create_connection((self._address, self._port), timeout=min(seconds, 10))
        try:
            if self._tls:
                link = self._tls.wrap_socket(link, server_hostname=self._host)
            link.settimeout(seconds)
            connection.sock = self._socket = link
            connection.request(method, path, None if body is None else json.dumps(body).encode(), {"Content-Type": "application/json"})
            response = connection.getresponse()
            data = response.read(MAX_ANSWER + 1)
            if len(data) > MAX_ANSWER:
                raise ValueError("the answer is too long")
            if response.status != 200:
                return response.status, {}
            answer = json.loads(data)
            if not isinstance(answer, dict):
                raise ValueError("the answer is not an object")
            return 200, answer
        finally:
            self._socket = None
            link.close()

    def most(self, brief: Brief, turns: Sequence[Turn]) -> float:
        return 0.0

    def ask(self, brief: Brief, turns: Sequence[Turn], seconds: float, usd: float) -> Reply:
        body = {
            "model": self.name, "messages": _messages(brief, turns, self.room), "max_tokens": MAX_TOKENS, "stream": False,
            "tools": [{"type": "function", "function": {
                "name": tool.name, "description": tool.description, "parameters": tool.schema()}} for tool in brief.tools],
        }
        try:
            status, answer = self._call("POST", f"{self._path}/chat/completions", body, seconds)
        except (OSError, HTTPException, ValueError, RecursionError) as error:
            raise ModelError("model_failed", f"no usable answer: {type(error).__name__}", again=True) from error
        if status != 200:
            raise ModelError("model_failed", f"the model server answered with status {status}", again=status >= 500 or status == 429)
        try:
            [choice, *_] = answer["choices"]
            message = choice["message"]
            calls = message.get("tool_calls") or []
            usage = answer.get("usage") or {}
            if choice.get("finish_reason") == "length":
                raise ModelError("model_failed", "the answer was cut off at its longest allowed length", again=True)
            return Reply(
                _action(calls[0]["function"]) if calls else None, str(message.get("content") or ""),
                tokens_in=int(usage.get("prompt_tokens") or 0), tokens_out=int(usage.get("completion_tokens") or 0),
                model=str(answer.get("model") or self.name)[:200])
        except (KeyError, IndexError, TypeError, ValueError, AttributeError) as error:
            raise ModelError("model_failed", "the answer has an unexpected form", again=True) from error

    def cancel(self) -> None:
        if link := self._socket:
            try:
                link.shutdown(socket.SHUT_RDWR)  # tells the server to stop working on it
            except OSError:
                pass


def _action(function: dict[str, Any]) -> Action:
    arguments = function.get("arguments")
    if isinstance(arguments, str):
        try:
            arguments = json.loads(arguments)
        except (ValueError, RecursionError):
            arguments = None
    # Whatever is wrong with the arguments, the loop tells the model about it.
    return Action(str(function["name"])[:100], arguments if isinstance(arguments, dict) else {})


def _messages(brief: Brief, turns: Sequence[Turn], room: int) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    for number, turn in reversed(list(enumerate(turns))):
        if not turn.reply.action:
            continue
        arguments = json.dumps(turn.reply.action.arguments)
        room -= len(turn.result) + len(arguments)
        newest = number == len(turns) - 1
        messages.append({"role": "tool", "tool_call_id": f"call_{number}",
                         "content": turn.result if room >= 0 or newest else "(left out to save room)"})
        messages.append({"role": "assistant", "content": turn.reply.text, "tool_calls": [{
            "id": f"call_{number}", "type": "function",
            "function": {"name": turn.reply.action.tool, "arguments": arguments}}]})
    return [{"role": "system", "content": brief.rules}, {"role": "user", "content": brief.task}, *reversed(messages)]
