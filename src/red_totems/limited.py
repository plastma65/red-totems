# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Where mitmproxy reads, made to ask `Intake` first. mitmproxy has a limit for bodies, but none for heads or for all together.
And where it listens, made to do so on one side only.

This replaces four names inside mitmproxy, whose version is fixed. If another version does not use the three for reading, `Gate`
finds connections that are not counted and refuses them.
"""

from __future__ import annotations

import asyncio
import fcntl
import socket
import struct
import time
from collections.abc import Callable
from typing import Any

from h11._receivebuffer import ReceiveBuffer
from mitmproxy.connection import Connection
from mitmproxy.proxy import commands, events, mode_servers
from mitmproxy.proxy.layers import http
from mitmproxy.proxy.layers.http import _http1
from mitmproxy.proxy.layers.http._events import ErrorCode, ResponseProtocolError

from red_totems.intake import ANSWER, HEAD, LINES, REQUEST, Intake

SIOCGIFADDR = 0x8915  # Linux: the IPv4 address of a network device
LINGER_SECONDS = 10  # for the rest of an answer, once the connection is over
ALL_SENT = (5, 6, 7)  # Linux's FIN_WAIT2, TIME_WAIT and CLOSE: the other side has confirmed everything, or is gone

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


async def _finish(writer: Any, sock: socket.socket) -> None:
    """Closes a connection, and returns once nothing of it is left in memory, neither here nor in the kernel.

    The kernel keeps what the other side does not read long after a program has closed the connection. `sock` is a second
    handle on it, so it is not closed before the kernel has got rid of everything or was told to drop it.
    """
    deadline = time.monotonic() + LINGER_SECONDS
    writer.close()  # mitmproxy leaves out some, when two reasons to close them come together
    try:
        await asyncio.wait_for(writer.wait_closed(), LINGER_SECONDS)
    except (OSError, TimeoutError):
        writer.transport.abort()  # nothing happens to one that is closed already
    with sock:
        try:
            sock.shutdown(socket.SHUT_RDWR)
            while sock.recv(65536):
                pass  # had arrived, and nobody wants it any more
        except OSError:  # the other side has gone
            pass
        pause = 0.001
        while sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] not in ALL_SENT:
            if time.monotonic() > deadline:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # drops it, and says so
                break
            await asyncio.sleep(pause)
            pause = min(2 * pause, 0.05)


def device(address: str) -> str:
    """The network device that has this IPv4 address."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for _, name in socket.if_nameindex():
            try:
                found = fcntl.ioctl(sock, SIOCGIFADDR, struct.pack("256s", name.encode()))[20:24]
            except OSError:  # has none
                continue
            if socket.inet_ntoa(found) == address:
                return name
    raise OSError(f"no network device has the address {address}")


async def _listen(server: Any, host: str, port: int) -> list[asyncio.Server]:
    """Opens the port only for what comes in through the device that has this address, which is the sandbox's side.

    Linux takes a packet for any of its addresses from any device. So the address alone does not keep out somebody on the lab's
    network who may change routes. Where the kernel does not allow this (before Linux 5.7), the proxy does not start.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, device(host).encode())
        sock.bind((host, port))
        return [await asyncio.start_server(server.handle_stream, sock=sock)]
    except BaseException:
        sock.close()
        raise


def install(intake: Intake) -> None:
    def leave_soon(client: str) -> None:
        """A moment later, when whoever calls this is gone too."""
        asyncio.get_running_loop().call_soon(intake.leave, client)

    readers: dict[tuple[str, str], _Reader] = {}

    class Handler(_Handler):
        async def handle_client(self) -> None:
            self.ending: set[asyncio.Task[None]] = set()
            self.second: dict[Connection, socket.socket] = {}
            self.over: set[Connection] = set()
            self.begin(self.client)
            try:
                await super().handle_client()
                for connection in list(self.transports):  # opened, but over before anything was read from it
                    if self.transports[connection].writer and connection not in self.over:
                        self.begin(connection)
                        self.end(connection, self.transports[connection].writer)
                if self.ending:
                    await asyncio.wait(self.ending)
            finally:
                for sock in self.second.values():
                    sock.close()
                leave_soon(self.client.id)

        def begin(self, connection: Connection) -> None:
            if connection not in self.second:
                self.second[connection] = self.transports[connection].writer.get_extra_info("socket").dup()  # type: ignore[union-attr]

        def end(self, connection: Connection, writer: Any) -> None:
            self.over.add(connection)
            task = asyncio.create_task(_finish(writer, self.second.pop(connection)))
            self.ending.add(task)
            task.add_done_callback(self.ending.discard)

        async def hook_task(self, hook: commands.StartHook) -> None:
            """A hook can go on after its connection has ended, for example while a request waits for its turn."""
            intake.join(self.client.id)
            try:
                await super().hook_task(hook)
            finally:
                leave_soon(self.client.id)

        async def handle_connection(self, connection: Connection) -> None:
            transport = self.transports[connection]
            writer = transport.writer
            self.begin(connection)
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
                self.end(connection, writer)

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
    mode_servers.RegularInstance.listen = _listen  # type: ignore[method-assign, assignment]
