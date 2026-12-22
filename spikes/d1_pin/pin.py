# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
"""The D1 experiment: a mitmproxy addon that connects to the address it checked and to nothing else.

This is a spike, not the proxy of M2. It has no lease, audit log or rate limit.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import datetime

from mitmproxy import http
from mitmproxy.net.http import url
from mitmproxy.proxy.server_hooks import ServerConnectionHookData

from harness.policy import Policy, Request, decide

# The settings the result depends on; see RESULT.md.
OPTIONS = {
    "connection_strategy": "lazy",  # connect only after the request was seen and checked
    "upstream_cert": False,
    "http2": False,
    "http3": False,
    "onboarding": False,  # otherwise mitmproxy answers for the host "mitm.it" itself
}


class Pin:
    """`request` looks the name up once and checks the result; `server_connect` uses that result.

    mitmproxy logs an exception in an addon and then carries on, so both hooks refuse first and allow last.
    """

    def __init__(self, policy: Policy, resolve: Callable[[str], str], clock: Callable[[], datetime]) -> None:
        self.policy, self.resolve, self.clock = policy, resolve, clock
        self.pins: dict[tuple[str, str, int], str] = {}
        self.reasons: list[str] = []
        self.peers: list[tuple[str, int]] = []

    async def request(self, flow: http.HTTPFlow) -> None:
        flow.response = http.Response.make(403, b"not checked")
        host, port = flow.request.host, flow.request.port
        key = (flow.client_conn.id, host, port)
        self.pins.pop(key, None)
        # Inside a tunnel `host` is the CONNECT target, while the Host header is whatever the client wrote.
        named, named_port = url.parse_authority(flow.request.host_header or "", check=True)
        if (named, named_port or url.default_port(flow.request.scheme)) != (host, port):
            self.reasons.append("host_header_mismatch")
            return
        address = await asyncio.get_running_loop().run_in_executor(None, self.resolve, host)
        decision = decide(self.policy, Request(host, address, port, flow.request.method, flow.request.path), self.clock())
        self.reasons.append(decision.reason.value)
        if decision.allowed:
            self.pins[key] = address
            flow.response = None

    def server_connect(self, data: ServerConnectionHookData) -> None:
        if data.server.error:  # another addon refused already
            return
        data.server.error = "this destination was not checked"
        host, port = data.server.address
        address = self.pins.pop((data.client.id, host, port), None)
        if address is None:
            return
        data.server.address = (address, port)
        data.server.sni = host  # unless set here, mitmproxy copies the name the client put in its own handshake
        data.server.error = None

    def server_connected(self, data: ServerConnectionHookData) -> None:
        self.peers.append(data.server.peername[:2])
