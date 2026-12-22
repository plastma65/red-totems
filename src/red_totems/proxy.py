# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The enforcement point. Runs in its own container and is the only way out of the sandbox.

mitmproxy logs an exception in a hook and then carries on, so every hook refuses first and allows last.
The first line on standard input is the configuration. After that, each event goes to the controller as a line of
JSON, and a request leaves only after the controller answered that the event is in the audit log.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import socket
import sys
import threading
import time
from collections import deque
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO

from mitmproxy import http
from mitmproxy.net.http import url
from mitmproxy.options import Options
from mitmproxy.proxy.server_hooks import ServerConnectionHookData
from mitmproxy.tools.dump import DumpMaster

from red_totems.labnet import in_lab
from red_totems.lease import POLL_SECONDS, Watch
from red_totems.manifest import Manifest, parse
from red_totems.policy import Reason, Request, decide

LEASE_PATH = Path("/lease/lease")
ENGAGEMENT_HEADER = "X-Pentest-Engagement"
STARTUP_SECONDS = 60
ACK_SECONDS = 5
LOOKUP_SECONDS = 5
LONGEST_QUEUE_SECONDS = 30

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
        self._out.write(json.dumps({"event": event, "data": data}).encode("ascii") + b"\n")
        await asyncio.wait_for(answered, ACK_SECONDS)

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


class Gate:
    """`request` looks a name up once and judges the result; `server_connect` connects to exactly that address."""

    def __init__(self, manifest: Manifest, live: Callable[[], bool], record: Record, own: frozenset[str]) -> None:
        self.manifest, self.live, self.record, self.own = manifest, live, record, own
        self.hosts = {target.host for target in manifest.policy.targets}
        self.pace = Pace(manifest.limits.requests_per_second)
        self.pins: dict[tuple[str, str, int], str] = {}

    async def request(self, flow: http.HTTPFlow) -> None:
        flow.response = _refusal("not_checked")
        if not await self.pace.slot():
            flow.response = _refusal("too_many_waiting", 429)
            return
        request, address = flow.request, ""
        try:
            reason, address = await self._judge(request)
        except Exception as error:  # a check that cannot run is a refusal
            reason = f"{Reason.CHECK_FAILED}:{type(error).__name__}"
        allowed = reason == Reason.ALLOWED
        # The query is left out because it may hold a password or a token.
        await self.record("request", allowed=allowed, reason=reason, method=request.method[:32], scheme=request.scheme,
                          host=request.host[:253], port=request.port, path=request.path.split("?", 1)[0][:1000],
                          address=address)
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
        flow.response = None

    async def _judge(self, request: http.Request) -> tuple[str, str]:
        if not self.live():
            return "lease_expired", ""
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
        if host not in self.hosts:
            return Reason.HOST, ""  # before the lookup: a name can carry data to whoever answers for it
        methods = tuple(part.strip().upper() for name, value in headers if name in METHOD_HEADERS
                        for part in value.split(","))
        paths = [request.path, *(value for name, value in headers if name in PATH_HEADERS)]
        refusal: tuple[str, str] = "name_not_found", ""
        for number, address in enumerate(await _addresses(host)):
            reason = self._judge_address(request, host, address, methods, paths)
            if reason == Reason.ALLOWED:
                return reason, address
            if number == 0:
                refusal = reason, address
        return refusal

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
        if flow.response and flow.response.status_code == 101:  # nobody asked to change protocols
            flow.kill()
        elif flow.response:
            flow.response.headers["Connection"] = "close"  # mitmproxy closes this side too, so tell the client

    def client_disconnected(self, client: Any) -> None:
        self.pins = {key: address for key, address in self.pins.items() if key[0] != client.id}


def _refusal(reason: str, status: int = 403) -> http.Response:
    return http.Response.make(status, f"refused by the harness: {reason}\n", {"Content-Type": "text/plain"})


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
    loop, channel = asyncio.get_running_loop(), Channel(out)
    folder = Path("/tmp/ca")  # in memory; the key goes away with the container
    folder.mkdir(mode=0o700)
    upstream = folder / "upstream.pem"
    upstream.write_text(config["upstream_ca"], encoding="ascii")

    def answers() -> None:
        for _ in sys.stdin.buffer:
            loop.call_soon_threadsafe(channel.answer)
        os._exit(4)  # the controller is gone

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
    manifest = parse(base64.b64decode(config["manifest"]))
    master.addons.add(Gate(manifest, watch.live, channel.record, frozenset(config["own"])), Ready())
    await master.run()


def main() -> None:
    out = os.fdopen(os.dup(1), "wb", buffering=0)
    os.dup2(2, 1)  # a stray print must not end up between the events
    watch = Watch(LEASE_PATH)
    threading.Thread(target=guard, args=(watch,), daemon=True).start()
    asyncio.run(serve(json.loads(sys.stdin.buffer.readline()), out, watch))


if __name__ == "__main__":
    main()
