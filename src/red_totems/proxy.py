# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The enforcement point. Runs in its own container and is the only way out of the sandbox.

mitmproxy logs an exception in a hook and then carries on, so every hook refuses first and allows last.
The first line on standard input is the configuration. After that, each event goes to the controller as a line of
JSON, and a request leaves only after the controller answered that the event is in the audit log.

Every connection from the sandbox leaves one entry, at the pace of the engagement: its request if there is one to
judge, otherwise what is known about the attempt. Each connection carries one request, so nothing is counted twice.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from mitmproxy import ctx, http
from mitmproxy.net.http import url
from mitmproxy.options import Options
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.tools.dump import DumpMaster

from red_totems import limited
from red_totems.intake import ANSWER, REQUEST, Intake, check_buffers
from red_totems.labnet import in_lab
from red_totems.lease import POLL_SECONDS, Watch
from red_totems.manifest import Manifest, parse
from red_totems.policy import MAX_PATH, Reason, Request, check_target, check_time, decide

LEASE_PATH = Path("/lease/lease")
ENGAGEMENT_HEADER = "X-Pentest-Engagement"
STARTUP_SECONDS = 60
ACK_SECONDS = 5
LOOKUP_SECONDS = 5
LONGEST_QUEUE_SECONDS = 30
OPEN_SECONDS = 10  # for the sandbox to finish its request, counted from the start of the connection

# What keeps every byte behind `Gate.request`. None of these is a setting of the harness.
OPTIONS: dict[str, Any] = {
    "connection_strategy": "lazy",  # connect only after the request was seen and checked
    "ssl_insecure": False,
    "upstream_cert": False,
    "http2": False,
    "http3": False,
    "websocket": False,
    "rawtcp": False,
    "onboarding": False,  # otherwise mitmproxy answers for the host "mitm.it" itself
    "body_size_limit": "10m",  # bodies are held in memory
}

# Some servers obey these headers instead of the request line. Compared with "_" read as "-", as WSGI and CGI do.
METHOD_HEADERS = {"x-http-method-override", "x-http-method", "x-method-override"}
PATH_HEADERS = {"x-original-url", "x-rewrite-url"}
# These say where a request ends. A server that reads one differently finds a second request inside the first.
LENGTH_HEADERS = {"content-length", "transfer-encoding"}
WITHOUT_BODY = {"GET", "HEAD", "OPTIONS"}  # many servers do not read a body here, and take it for the next request

# mitmproxy passes other characters on. A server that ends a line at a bare CR, as Python's own does, then finds more headers or
# even a second request in what was judged as one value.
CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")

Record = Callable[..., Awaitable[None]]


class Channel:
    """Sends events to the controller. Answers come back in the order the events were sent."""

    def __init__(self, out: BinaryIO) -> None:
        self._out = out
        self._waiting: deque[asyncio.Future[None]] = deque()

    async def record(self, event: str, **data: Any) -> None:
        """Returns once the event is in the audit log; raises when that takes too long."""
        answered: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._waiting.append(answered)
        self.announce(event, **data)
        await asyncio.wait_for(answered, ACK_SECONDS)

    def announce(self, event: str, **data: Any) -> None:
        self._out.write(json.dumps({"event": event, "data": data}).encode("ascii") + b"\n")

    def answer(self) -> None:
        answered = self._waiting.popleft()
        if not answered.done():
            answered.set_result(None)


class Pace:
    """Spaces requests evenly. Refused ones count too, so the sandbox cannot flood the audit log."""

    def __init__(self, per_second: float) -> None:
        self._gap, self._next = 1 / per_second, 0.0

    async def slot(self) -> bool:
        now = asyncio.get_running_loop().time()
        start = max(now, self._next)
        if start - now > LONGEST_QUEUE_SECONDS:
            return False
        self._next = start + self._gap
        await asyncio.sleep(start - now)
        return True


@dataclass
class Attempt:
    """A connection that has no entry in the log yet, and the entry it gets if it ends like this."""

    event: str = "connection"
    reason: str = "no_request"
    data: dict[str, Any] = field(default_factory=lambda: {"host": "", "port": 0})


class Gate:
    """`request` looks a name up once and judges the result; `server_connect` connects to exactly that address.

    Whoever takes a connection out of `open` writes its entry. A request whose connection is not there is refused.
    """

    def __init__(self, manifest: Manifest, live: Callable[[], bool], record: Record, own: frozenset[str]) -> None:
        self.manifest, self.live, self.record, self.own = manifest, live, record, own
        self.pace = Pace(manifest.limits.requests_per_second)
        self.pins: dict[tuple[str, str, int], str] = {}
        self.open: dict[str, Attempt] = {}
        self.timers: dict[str, asyncio.Task[None]] = {}
        self.unlogged = 0  # connections without an entry so far
        self.dropped = 0  # those among them that will not get one, because too many were waiting
        self.intake = Intake()
        self.closing: set[asyncio.Task[None]] = set()
        self.sent: set[str] = set()  # connections whose request was let through

    def load(self, _: Any) -> None:
        limited.install(self.intake)

    # --- one entry for each connection

    def client_connected(self, client: Any) -> None:
        self.open[client.id] = Attempt()
        self.unlogged += 1
        self.timers[client.id] = asyncio.create_task(self._give_up(client.id))
        if reason := self.intake.enter(client.id):
            self.open[client.id].reason = client.error = reason  # with an error, mitmproxy closes it without reading

    async def _give_up(self, client: str) -> None:
        """Closes a connection that got nowhere. mitmproxy itself would wait for ten minutes."""
        await asyncio.sleep(OPEN_SECONDS)
        if client in self.open:
            await ctx.master.addons.get("proxyserver").connections[client].on_timeout()

    async def client_disconnected(self, client: Any) -> None:
        self.pins = {key: address for key, address in self.pins.items() if key[0] != client.id}
        self.sent.discard(client.id)
        self.timers.pop(client.id).cancel()
        if attempt := self.open.pop(client.id, None):
            attempt.reason = self.intake.refused(client.id, REQUEST) or attempt.reason
            # Its turn may come much later. Until this returns, everything that the connection has sent would be kept.
            task = asyncio.create_task(self._write_late(attempt))
            self.closing.add(task)
            task.add_done_callback(self.closing.discard)

    async def _write_late(self, attempt: Attempt) -> None:
        if await self._turn():
            await self._write(attempt.event, allowed=False, reason=attempt.reason, **attempt.data)

    async def _turn(self) -> bool:
        """Waits until one more entry may be written. If too many are waiting, only their number is kept."""
        if await self.pace.slot():
            return True
        self.dropped += 1
        return False

    async def _write(self, event: str, **data: Any) -> None:
        counted, self.dropped = self.dropped, 0
        await self.record(event, **data, **({"not_logged": counted} if counted else {}))
        self.unlogged -= 1 + counted

    def _refuse_target(self, host: str, port: int) -> str:
        """Why nothing at all may be sent there, or an empty string."""
        try:
            if not self.live():
                return "lease_expired"
            refusal = (check_time(self.manifest.policy, datetime.now(timezone.utc))
                       or check_target(self.manifest.policy, host, port))
            return refusal.reason if refusal else ""
        except Exception as error:  # a check that cannot run is a refusal
            return f"{Reason.CHECK_FAILED}:{type(error).__name__}"

    async def _refuse_early(self, flow: http.HTTPFlow, attempt: Attempt) -> None:
        """Answers and logs an attempt that is out of scope, before it is complete."""
        reason = self._refuse_target(flow.request.host, flow.request.port) or self._refuse_size(flow)
        if not reason:
            flow.response = None
            return
        del self.open[flow.client_conn.id]
        if not await self._turn():
            flow.response = _refusal("too_many_waiting", 429)
            return
        await self._write(attempt.event, allowed=False, reason=reason, **attempt.data)
        flow.response = _refusal(reason, 503 if reason == "memory_full" else 403)

    def _measured(self, connection: str) -> bool:
        """Whether the limits are in force there. They depend on names inside mitmproxy, see `limited`."""
        return connection in self.intake.counted and connection in self.intake.limited

    def _refuse_size(self, flow: http.HTTPFlow) -> str:
        """Why there is no room for this request, or an empty string."""
        if not self._measured(flow.client_conn.id):
            return "not_counted"
        length = flow.request.headers.get("Content-Length", "")
        return self.intake.expect(flow.client_conn.id, int(length)) if length.isascii() and length.isdigit() else ""

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        """A tunnel by itself sends nothing. The request inside is judged like any other, and is then its entry."""
        flow.response = _refusal("not_checked")
        if attempt := self.open.get(flow.client_conn.id):
            attempt.event, attempt.data = "tunnel", {"host": flow.request.host[:253], "port": flow.request.port}
            await self._refuse_early(flow, attempt)

    async def requestheaders(self, flow: http.HTTPFlow) -> None:
        flow.response = _refusal("not_checked")
        if attempt := self.open.get(flow.client_conn.id):
            attempt.reason = "not_valid" if flow.error else "not_finished"
            attempt.event = "tunnel" if flow.request.method == "CONNECT" else "request"
            attempt.data = _describe(flow.request)
            await self._refuse_early(flow, attempt)

    async def error(self, flow: http.HTTPFlow) -> None:
        too_large = "body_too_large" if flow.error and "body_size_limit" in flow.error.msg else ""
        if attempt := self.open.get(flow.client_conn.id):
            attempt.reason = too_large or attempt.reason
        else:
            await self._cut(flow, too_large)

    async def _cut(self, flow: http.HTTPFlow, too_large: str = "") -> str:
        """Logs that a request which was let through ended because of a limit. Returns the reason, if that was so."""
        client = flow.client_conn.id
        part = REQUEST if self.intake.refused(client, REQUEST) else ANSWER
        reason = self.intake.refused(client, part) or too_large
        if reason and client in self.sent:
            self.sent.remove(client)
            await self.record("cut", part=part, reason=reason, host=flow.request.host[:253], port=flow.request.port)
        return reason

    async def response(self, flow: http.HTTPFlow) -> None:
        """An answer that ends with its connection would otherwise look complete."""
        if flow.client_conn.id in self.sent and self.intake.refused(flow.client_conn.id, ANSWER):
            flow.response = _refusal("not_checked", 502)
            flow.response = _refusal(await self._cut(flow), 502)

    # --- the request itself

    async def request(self, flow: http.HTTPFlow) -> None:
        if self.open.pop(flow.client_conn.id, None) is None:  # refused and logged already
            flow.response = flow.response or _refusal("connection_used")
            return
        flow.response = _refusal("not_checked")
        if not await self._turn():
            flow.response = _refusal("too_many_waiting", 429)
            return
        request, address = flow.request, ""
        try:
            reason = self.intake.refused(flow.client_conn.id, REQUEST)
            if not reason:
                reason, address = await self._judge(request)
        except Exception as error:  # a check that cannot run is a refusal
            reason = f"{Reason.CHECK_FAILED}:{type(error).__name__}"
        allowed = reason == Reason.ALLOWED
        await self._write("request", allowed=allowed, reason=reason, **_describe(request, address))
        flow.response = _refusal(reason)
        if not allowed or not self.live():
            return
        for name in [name for name in request.headers if _plain(name) == _plain(ENGAGEMENT_HEADER)]:
            request.headers.pop(name, None)
        request.headers[ENGAGEMENT_HEADER] = self.manifest.id
        # The whole body is here, so its length is known. One request per connection: whatever a server leaves unread
        # is then dropped and not taken for another request, which nobody would have checked.
        if request.headers.pop("Transfer-Encoding", None):
            request.headers["Content-Length"] = str(len(request.raw_content or b""))
        request.headers["Connection"] = "close"
        request.authority = ""  # inside a tunnel the request line could still name another host
        self.pins[(flow.client_conn.id, request.host, request.port)] = address
        self.sent.add(flow.client_conn.id)
        flow.response = None

    async def _judge(self, request: http.Request) -> tuple[str, str]:
        if not self.live():
            return "lease_expired", ""
        if any(CONTROL.search(part) for field in request.headers.fields for part in field):
            return "header_unclear", ""
        if CONTROL.search(request.data.path):  # `decide` does not look at the query
            return Reason.PATH_UNCLEAR, ""
        headers = [(_plain(name), value) for name, value in request.headers.items(multi=True)]
        if any(name == "upgrade" for name, _ in headers):
            return "upgrade_not_supported", ""  # WebSocket frames would pass unseen
        if any(_plain(name) in LENGTH_HEADERS and "_" in name for name in request.headers):
            return "length_unclear", ""
        if request.method.upper() in WITHOUT_BODY and request.raw_content:
            return "body_not_expected", ""
        host = _host(request.host)
        named = [url.parse_authority(value, check=True) for name, value in headers if name == "host"]
        # Inside a tunnel `request.host` is the CONNECT target, while the Host header is what the client wrote.
        if [(_host(name), port or url.default_port(request.scheme)) for name, port in named] != [(host, request.port)]:
            return "host_header_mismatch", ""
        if refusal := check_target(self.manifest.policy, host, request.port):
            return refusal.reason, ""  # before the lookup: a name can carry data to whoever answers for it
        methods = tuple(part.strip().upper() for name, value in headers if name in METHOD_HEADERS
                        for part in value.split(","))
        paths = [request.path, *(value for name, value in headers if name in PATH_HEADERS)]
        refused: tuple[str, str] = "name_not_found", ""
        for number, address in enumerate(await _addresses(host)):
            reason = self._judge_address(request, host, address, methods, paths)
            if reason == Reason.ALLOWED:
                return reason, address
            if number == 0:
                refused = reason, address
        return refused

    def _judge_address(self, request: http.Request, host: str, address: str, methods: tuple[str, ...],
                       paths: list[str]) -> str:
        for path in paths:
            decision = decide(self.manifest.policy, Request(host, address, request.port, request.method, path, methods),
                              datetime.now(timezone.utc))
            if not decision.allowed:
                return decision.reason
        if not in_lab(ipaddress.ip_address(address)):
            return "not_the_lab"
        if address in self.own:
            return "proxy_itself"
        return Reason.ALLOWED

    def server_connect(self, data: ServerConnectionHookData) -> None:
        if data.server.error:  # mitmproxy refused already
            return
        data.server.error = "this destination was not checked"
        host, port = data.server.address
        address = self.pins.pop((data.client.id, host, port), None)
        if address is None or not self.live():
            return
        data.server.address = (address, port)
        data.server.sni = _host(host)  # unless set here, mitmproxy copies the name from the client's own handshake
        data.server.error = None

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        if flow.client_conn.id in self.sent and not self._measured(flow.server_conn.id):
            flow.kill()
        elif flow.response and flow.response.status_code == 101:  # nobody asked to change protocols
            flow.kill()
        elif flow.response:
            flow.response.headers["Connection"] = "close"  # mitmproxy closes this side too, so tell the client


def _refusal(reason: str, status: int = 403) -> http.Response:
    """Also the last answer on its connection, so that no second attempt can follow without an entry."""
    text = limited.text(reason)
    response = http.Response.make(status, text + "\n", {"Content-Type": "text/plain", "Connection": "close"})
    response.reason = text  # clients that ask for a tunnel show the status line at most, not the body
    return response


def _describe(request: http.Request, address: str = "") -> dict[str, Any]:
    """For the log. The query is left out because it may hold a password or a token. A path is cut only if it is refused for its length."""
    path = request.path.split("?", 1)[0]
    return {"method": request.method[:32], "scheme": request.scheme, "host": request.host[:253], "port": request.port,
            "path": path[:MAX_PATH], "address": address, **({"path_length": len(path)} if len(path) > MAX_PATH else {})}


def _plain(name: str) -> str:
    return name.lower().replace("_", "-")


def _host(name: str) -> str:
    return name.lower().removesuffix(".")


async def _addresses(host: str) -> list[str]:
    """Every address of this name, IPv4 first."""
    found = await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(None, look_up, host), LOOKUP_SECONDS)
    return sorted(dict.fromkeys(found), key=lambda address: ipaddress.ip_address(address).version)


def look_up(host: str) -> list[str]:
    try:
        return [str(entry[4][0]) for entry in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
    except socket.gaierror:
        return []


# --- running it ---------------------------------------------------------------------------------


def guard(watch: Watch, leave: Callable[[int], Any] = os._exit) -> None:
    """Ends the process when the lease runs out, which also cuts connections that are already open.

    Runs in its own thread, so nothing that blocks the proxy's event loop can delay it.
    """
    started, was_live = time.monotonic(), False
    while True:
        watch.poll()
        if watch.live():
            was_live = True
        elif was_live or time.monotonic() - started > STARTUP_SECONDS:
            leave(3)
            return
        time.sleep(POLL_SECONDS)


async def serve(config: dict[str, Any], out: BinaryIO, watch: Watch) -> None:
    check_buffers()
    loop, channel = asyncio.get_running_loop(), Channel(out)
    folder = Path("/tmp/ca")  # in memory; the key goes away with the container
    folder.mkdir(mode=0o700)
    upstream = folder / "upstream.pem"
    upstream.write_text(config["upstream_ca"], encoding="ascii")

    manifest = parse(base64.b64decode(config["manifest"]))
    gate = Gate(manifest, watch.live, channel.record, frozenset(config["own"]))

    def last_words() -> None:
        """The run is over, or the controller is gone. Nobody answers any more, so nothing else can be sent."""
        try:
            if gate.unlogged:
                channel.announce("proxy_ended", not_logged=gate.unlogged)
        finally:
            os._exit(4)

    def answers() -> None:
        for _ in sys.stdin.buffer:
            loop.call_soon_threadsafe(channel.answer)
        loop.call_soon_threadsafe(last_words)
        time.sleep(0.5)
        os._exit(4)  # the event loop is stuck

    class Ready:
        async def running(self) -> None:
            self.task = asyncio.create_task(self._announce())

        async def _announce(self) -> None:
            while not watch.live():
                await asyncio.sleep(0.05)
            await channel.record("ready", ca=(folder / "mitmproxy-ca-cert.pem").read_text(encoding="ascii"))

    threading.Thread(target=answers, daemon=True).start()
    master = DumpMaster(Options(listen_host=config["listen"], listen_port=config["port"], confdir=str(folder),
                                ssl_verify_upstream_trusted_ca=str(upstream)),
                        with_termlog=False, with_dumper=False)
    master.options.update(**OPTIONS)
    master.addons.add(gate, Ready())
    await master.run()


def main() -> None:
    out = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)  # a stray print must not end up between the events
    watch = Watch(LEASE_PATH)
    threading.Thread(target=guard, args=(watch,), daemon=True).start()
    asyncio.run(serve(json.loads(sys.stdin.buffer.readline()), out, watch))


if __name__ == "__main__":
    main()
