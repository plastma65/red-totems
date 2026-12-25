# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The interface in a browser: a small server for this machine only, and the pages that it serves.

Any website that is open in the same browser can send requests to this server, and so can other users of the machine. So
each call needs a secret that only the page from here has, and nothing is accepted that names another host or comes from
another page. The secret is no cookie: a browser would add that by itself, also to requests for other ports of this machine.

What a model or a target wrote gets to the page as data, and the page shows it as text. If it became markup after all, the
policy sent with the page lets no script run that is not one of the files served here.
"""

from __future__ import annotations

import hmac
import inspect
import json
import re
import secrets
import signal
import socket
import sys
import tempfile
import threading
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer
from typing import Any

from red_totems.desk import Desk
from red_totems.errors import Refused

ADDRESS = "127.0.0.1"
MOST_BODY = 64 * 1024
SECONDS = 30  # for a browser to send its request
PAGES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"), "/texts.js": ("texts.js", "text/javascript"),
         "/app.css": ("app.css", "text/css"), "/logo.svg": ("logo.svg", "image/svg+xml")}
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
    "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin"}
ENDING = 120  # seconds that a run gets to end and seal its log when the program is stopped


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False  # on Windows it would let another program listen on the same port

    def __init__(self, desk: Desk) -> None:
        self.secret = secrets.token_urlsafe(32)
        self.calls: dict[str, Callable[..., dict[str, Any]]] = {
            "state": desk.state, "follow": desk.follow, "settings": desk.keep_settings, "key": desk.make_key, "trust": desk.trust,
            "draft": desk.draft, "review": desk.review, "sign": desk.sign, "lab": desk.switch_lab, "test": desk.test, "plan": desk.plan,
            "check": desk.check, "stop": desk.stop, "write_report": desk.write_report, "report": desk.read_report}
        super().__init__((ADDRESS, 0), Handler)

    def server_bind(self) -> None:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        TCPServer.server_bind(self)  # without the look-up of this machine's name, which can take seconds
        self.server_name, self.server_port = ADDRESS, self.server_address[1]

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exception(), OSError):  # a browser that closes a page drops its connections
            print(f"problem: {type(sys.exception()).__name__} while answering", file=sys.stderr)

    @property
    def host(self) -> str:
        return f"{ADDRESS}:{self.server_port}"

    @property
    def link(self) -> str:
        return f"http://{self.host}/#{self.secret}"  # what follows the # is never sent anywhere


class Handler(BaseHTTPRequestHandler):
    server: Server
    timeout = SECONDS
    server_version, sys_version = "red-totems", ""

    def do_GET(self) -> None:
        if not self._from_here():
            return self._answer(403, "text/plain", b"wrong host")
        if self.path not in PAGES:
            return self._answer(404, "text/plain", b"not found")
        name, kind = PAGES[self.path]
        self._answer(200, f"{kind}; charset=utf-8", (Path(__file__).parent / "web" / name).read_bytes())

    def do_POST(self) -> None:
        body = self._body()  # first: an answer to a request that was not read can get lost on the way
        if not self._from_here():
            return self._answer(403, "text/plain", b"wrong host")
        if refusal := self._stranger():
            return self._say(403, {"reason": "not_from_here", "detail": refusal})
        try:
            call, arguments = self._call(body)
            self._say(200, call(**arguments))
        except Refused as refused:
            self._say(400, {"reason": refused.reason, "detail": refused.detail})
        except Exception as error:  # its text could hold anything
            print(f"problem: {type(error).__name__} in {self.path!a}", file=sys.stderr)
            self._say(500, {"reason": "controller_error", "detail": type(error).__name__})

    def _body(self) -> bytes | None:
        """Nothing if its length is unclear or too much."""
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch("[0-9]{1,9}", length) or int(length) > MOST_BODY:
            return None
        body = self.rfile.read(int(length))
        return None if "Transfer-Encoding" in self.headers else body

    def _from_here(self) -> bool:
        """A page from elsewhere can make its own name lead to this machine. Its requests still carry that name."""
        return self.headers.get_all("Host") == [self.server.host]

    def _stranger(self) -> str:
        if self.headers.get_all("Origin") != [f"http://{self.server.host}"]:
            return "the request comes from another page"
        if self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin":
            return "the request comes from another site"
        if self.headers.get("Content-Type") != "application/json":
            return "the request is not JSON"
        if not hmac.compare_digest(self.headers.get("X-Red-Totems", "").encode(), self.server.secret.encode()):
            return "open the interface with the link that the program printed when it started"
        return ""

    def _call(self, body: bytes | None) -> tuple[Callable[..., dict[str, Any]], dict[str, Any]]:
        call = self.server.calls.get(self.path.removeprefix("/api/")) if self.path.startswith("/api/") else None
        if not call or body is None:
            raise Refused("request_invalid", "there is no such call, or it is too long")
        try:
            given = json.loads(body)
        except (ValueError, RecursionError) as error:
            raise Refused("request_invalid", "the request is not JSON") from error
        wanted = inspect.signature(call, eval_str=True).parameters
        if not isinstance(given, dict) or set(given) != set(wanted) or not all(_fits(given[name], wanted[name].annotation) for name in wanted):
            raise Refused("request_invalid", f"this call takes {', '.join(wanted) or 'nothing'}")
        return call, given

    def _say(self, status: int, content: dict[str, Any]) -> None:
        self._answer(status, "application/json", json.dumps(plain(content)).encode())

    def _answer(self, status: int, kind: str, data: bytes) -> None:
        self.send_response(status)
        for name, value in {**HEADERS, "Content-Type": kind, "Content-Length": str(len(data))}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """For what the base class refuses itself. Its own page repeats the request and has no policy."""
        self._answer(code, "text/plain", b"refused")

    def log_message(self, format: str, *arguments: Any) -> None:
        pass  # requests hold passphrases


def _fits(value: Any, kind: Any) -> bool:
    if kind in (int, float):
        return type(value) in ((int,) if kind is int else (int, float))
    if kind == list[str]:
        return isinstance(value, list) and all(isinstance(item, str) for item in value)
    return type(value) is kind


def plain(value: Any) -> Any:
    """The same with characters spelled out that do not print, such as those that turn the direction of a text around."""
    if isinstance(value, str):
        return "".join(letter if letter.isprintable() or letter == "\n" else f"\\u{ord(letter):04x}" for letter in value)
    if isinstance(value, dict):
        return {plain(name): plain(item) for name, item in value.items()}
    return [plain(item) for item in value] if isinstance(value, (list, tuple)) else value


def serve(desk: Desk, browser: bool) -> None:
    """Until Ctrl-C. A run that is going on then ends in order, with its log sealed."""
    server, over = Server(desk), threading.Event()
    for name in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: (desk.close(), over.set()))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix="red-totems-") as folder:  # for this user only
        print(f"The interface runs until you press Ctrl-C here. A run goes on when you close the page.\nfolder  {desk.folder}\n"
              f"link    {server.link}\nGive this link to nobody: whoever has it can use the interface from this machine.", flush=True)
        if browser:
            # Not the link itself: other users of this machine can see what a program is started with.
            page = Path(folder) / "open.html"
            page.write_text(f'<!doctype html><meta charset="utf-8"><title>red-totems</title><meta http-equiv="refresh" content="0;url={server.link}">',
                            encoding="utf-8")
            webbrowser.open(page.as_uri())
        while not over.wait(1):  # in steps, because on Windows Ctrl-C does not end a wait without a limit
            pass
        if not desk.wait(0):
            print("ending what is going on, and sealing its log", flush=True)
            desk.wait(ENDING)
    server.shutdown()
    server.server_close()
