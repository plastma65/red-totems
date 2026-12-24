# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Where mitmproxy reads, made to ask `Intake` first. mitmproxy has a limit for bodies, but none for heads or for all together.

This replaces three names inside mitmproxy, whose version is fixed. If another version does not use them, `Gate` finds
connections that are not counted and refuses them.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from h11._receivebuffer import ReceiveBuffer
from mitmproxy.connection import Connection
from mitmproxy.proxy import commands, events, mode_servers
from mitmproxy.proxy.layers import http
from mitmproxy.proxy.layers.http import _http1
from mitmproxy.proxy.layers.http._events import ErrorCode, ResponseProtocolError

from red_totems.intake import ANSWER, HEAD, LINES, REQUEST, Intake

LINGER_SECONDS = 10  # for the rest of an answer, once the connection is over

# As mitmproxy defines them, whatever `install` has put there since.
_Handler, _Server, _Client = mode_servers.ProxyConnectionHandler, _http1.Http1Server, _http1.Http1Client


def text(reason: str) -> str:
    return f"refused by the harness: {reason}"


class _Reader:
    """Says that the other side has closed when there is no room for more, which mitmproxy knows how to deal with."""

    def __init__(self, reader: Any, intake: Intake, client: str, part: str) -> None:
        self._reader, self._intake, self._client, self._part = reader, intake, client, part
        self._reading: asyncio.Task[bytes] | None = None

    async def read(self, most: int) -> bytes:
        if self._intake.refused(self._client, self._part):
            return b""
        self._reading = asyncio.create_task(self._reader.read(most))
        try:
            await asyncio.wait((self._reading,))
        finally:
            self._reading.cancel()  # does nothing to one that is done
        if self._reading.cancelled():  # by `stop`
            return b""
        data = self._reading.result()
        return b"" if data and self._intake.take(self._client, self._part, len(data)) else data

    def stop(self) -> None:
        """mitmproxy may look at what has arrived only while it already waits for more."""
        if self._reading:
            self._reading.cancel()


class _Unparsed(ReceiveBuffer):
    """What has arrived of a head, or of a line between two chunks, until it is complete."""

    def __init__(self, refuse: Callable[[], None]) -> None:
        super().__init__()
        self._refuse, self._refused = refuse, False

    def _over(self) -> None:
        self._data.clear()
        self._refused = True
        self._refuse()

    def __iadd__(self, data: bytes | bytearray) -> _Unparsed:
        return self if self._refused else super().__iadd__(data)  # type: ignore[return-value]

    def maybe_extract_lines(self) -> list[bytearray] | None:
        waiting = len(self)
        lines = super().maybe_extract_lines()
        if waiting - (0 if lines is None else len(self)) > HEAD or lines and len(lines) > LINES:
            return self._over()
        return lines

    def maybe_extract_next_line(self) -> bytearray | None:
        line = super().maybe_extract_next_line()
        if len(self if line is None else line) > HEAD:
            return self._over()
        return line


async def _empty(writers: list[Any]) -> None:
    """What was sent and not yet read by the other side stays in memory, also after the connection was closed."""
    for writer in writers:
        writer.close()  # mitmproxy leaves out some, when two reasons to close them come together
    closing = [asyncio.create_task(writer.wait_closed()) for writer in writers]
    _, late = await asyncio.wait(closing, timeout=LINGER_SECONDS)
    for writer in writers:
        writer.transport.abort()  # nothing happens to one that is closed already
    for task in late:
        task.cancel()
    await asyncio.gather(*closing, return_exceptions=True)


def install(intake: Intake) -> None:
    def leave_soon(client: str) -> None:
        """A moment later, when whoever calls this is gone too."""
        asyncio.get_running_loop().call_soon(intake.leave, client)

    readers: dict[tuple[str, str], _Reader] = {}

    class Handler(_Handler):
        async def handle_client(self) -> None:
            self.writers: list[Any] = [transport.writer for transport in self.transports.values()]
            try:
                await super().handle_client()
                await _empty(self.writers)
            finally:
                leave_soon(self.client.id)

        async def hook_task(self, hook: commands.StartHook) -> None:
            """A hook can go on after its connection has ended, for example while a request waits for its turn."""
            intake.join(self.client.id)
            try:
                await super().hook_task(hook)
            finally:
                leave_soon(self.client.id)

        async def handle_connection(self, connection: Connection) -> None:
            transport = self.transports[connection]
            if connection is not self.client:
                self.writers.append(transport.writer)
            part = REQUEST if connection is self.client else ANSWER
            transport.reader = readers[self.client.id, part] = _Reader(  # type: ignore[assignment]
                transport.reader, intake, self.client.id, part)
            intake.counted.add(connection.id)
            try:
                await super().handle_connection(connection)
            finally:
                readers.pop((self.client.id, part), None)
                intake.counted.discard(connection.id)
                intake.limited.discard(connection.id)

    def limit(parser: _http1.Http1Connection, part: str) -> None:
        def refuse() -> None:
            intake.refuse(parser.context.client.id, part, "head_too_large")
            if reader := readers.get((parser.context.client.id, part)):
                reader.stop()
        parser.buf = _Unparsed(refuse)
        intake.limited.add(parser.conn.id)

    class Server(_Server):
        def __init__(self, context: Any) -> None:
            super().__init__(context)
            limit(self, REQUEST)

        def _handle_event(self, event: events.Event) -> Any:
            if isinstance(event, events.ConnectionClosed) and not self.response and (
                    reason := intake.refused(self.conn.id, REQUEST)):
                yield commands.SendData(self.conn, _http1.make_error_response(431 if reason == "head_too_large" else 503, text(reason)))
            yield from super()._handle_event(event)

        def send(self, event: Any) -> Any:
            if isinstance(event, ResponseProtocolError) and (reason := intake.refused(self.conn.id, ANSWER)):
                event = ResponseProtocolError(event.stream_id, text(reason), ErrorCode.RESPONSE_TOO_LARGE)
            yield from super().send(event)

    class Client(_Client):
        def __init__(self, context: Any) -> None:
            super().__init__(context)
            limit(self, ANSWER)

    mode_servers.ProxyConnectionHandler = Handler  # type: ignore[misc]
    http.Http1Server, http.Http1Client = Server, Client  # type: ignore[misc]
