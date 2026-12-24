# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""What the proxy keeps in memory has a limit, with the real mitmproxy. If another version of it gets around `limited`, these fail.

What is sent here are numbers of its own, for the reason given in `test_intake.py`.
"""

import asyncio
import gzip
import socket
import threading
import time
from http import client
from pathlib import Path

import pytest
from check_proxy import GOOD, NAME, Client, answers, connect_to, setup, untouched  # noqa: F401
from mitmproxy.net import encoding
from mitmproxy.proxy import mode_servers
from mitmproxy.proxy.layers import http
from mitmproxy.proxy.layers.http import _http1
from servers import _Handler

from red_totems import intake, limited, proxy

KB, MB = 1024, 1024 * 1024
pytestmark = pytest.mark.parametrize("setup", [{"tls": False}], indirect=True)


@pytest.fixture
def says(monkeypatch):
    """Makes the server send exactly this, and close. It then takes more headers than usual, too."""
    monkeypatch.setattr(client, "_MAXHEADERS", 10_000)
    def set_answer(*parts, wait=0.0):
        def do(self):
            with self.server.lock:
                self.server.requests.append((self.command, self.path, []))
            for part in parts:
                try:
                    self.connection.sendall(part)
                except OSError:
                    break
                time.sleep(wait)
            self.close_connection = True
        for method in ("do_GET", "do_POST", "do_PUT"):
            monkeypatch.setattr(_Handler, method, do)
    return set_answer


def start(setup, more="", method="GET", path="/x"):  # noqa: F811
    return f"{method} http://{setup.authority}{path} HTTP/1.1\r\nHost: {setup.authority}\r\n{more}".encode()


def ask(port, *parts, patience=8.0):
    """Everything that comes back until the proxy closes, or an empty answer if it does so without a word."""
    with socket.create_connection(("127.0.0.1", port), timeout=patience) as sock:
        return talk(sock, *parts)


def talk(sock, *parts):
    data = b""
    try:
        for part in parts:
            sock.sendall(part)
    except OSError:  # refused in the middle
        pass
    try:
        while part := sock.recv(1 << 20):
            data += part
    except OSError:
        pass
    return data


def everything_was_given_back(gate):
    deadline = time.monotonic() + 5
    while (gate.intake._shares or gate.intake._large) and time.monotonic() < deadline:
        time.sleep(0.05)
    return not gate.intake._shares and not gate.intake._large and not gate.intake.counted and not gate.intake.limited


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"


# --- heads --------------------------------------------------------------------------------------


@pytest.mark.parametrize("head, fine", [
    ("X: " + "y" * (64 * KB - 200) + "\r\n\r\n", True), ("X: " + "y" * 64 * KB + "\r\n\r\n", False), ("X: " + "y" * 192 * KB, False),
    ("X: y\r\n" * 495 + "\r\n", True), ("X: y\r\n" * 501 + "\r\n", False)],
    ids=["just fits", "too long", "without end", "many lines", "too many lines"])
def test_the_head_of_a_request_has_a_limit(setup, answers, says, head, fine):  # noqa: F811
    gate = setup.gate()
    says(OK + b"\r\nok")
    began = time.monotonic()
    with setup.proxy(gate) as port:
        got = ask(port, start(setup), head.encode())
        assert got.startswith(b"HTTP/1.1 200" if fine else b"HTTP/1.1 431") and (fine or b"refused by the harness: head_too_large" in got)
        assert time.monotonic() - began < 5  # and not only when the connection has been idle for too long
        assert setup.entries() == ([("request", NAME, setup.port, True, "allowed")] if fine else [("connection", "", 0, False, "head_too_large")])
        assert everything_was_given_back(gate)
    assert fine or untouched(setup.good)


@pytest.mark.parametrize("parts, fine", [
    ([OK + b"X: " + b"y" * (64 * KB - 200) + b"\r\n\r\nok"], True), ([OK + b"X: " + b"y" * 64 * KB + b"\r\n\r\nok"], False),
    ([OK + b"X: ", *[b"y" * 64 * KB] * 50], False), ([OK + b"X: y\r\n" * 501 + b"\r\nok"], False),
    ([b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;" + b"y" * 1000 + b"\r\nok\r\n0\r\n\r\n"], True),
    ([b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;" + b"y" * 128 * KB + b"\r\nok\r\n0\r\n\r\n"], False),
    ([b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX: ", b"y" * 128 * KB], False)],
    ids=["just fits", "too long", "without end", "too many lines", "a word at a chunk", "a long word at a chunk", "a trailer"])
def test_the_head_of_an_answer_has_a_limit(setup, answers, says, parts, fine):  # noqa: F811
    gate = setup.gate()
    says(*parts)
    with setup.proxy(gate) as port:
        got = ask(port, start(setup, "\r\n"))
        assert got.startswith(b"HTTP/1.1 200" if fine else b"HTTP/1.1 502") and len(got) < 128 * KB
        assert fine or b"refused by the harness: head_too_large" in got
        assert setup.events == ["request"] + ["cut"] * (not fine)
        assert fine or setup.log[1] == {"part": "answer", "reason": "head_too_large", "host": NAME, "port": setup.port}
        assert everything_was_given_back(gate)


def test_interim_answers_do_not_pile_up(setup, answers, says):  # noqa: F811
    gate = setup.gate()
    says(b"HTTP/1.1 100 Continue\r\n\r\n" * 100_000)
    with setup.proxy(gate) as port:
        assert len(ask(port, start(setup, "\r\n"))) < 1000 and everything_was_given_back(gate)


# --- all together --------------------------------------------------------------------------------


def hold(port, *parts):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    for part in parts:
        sock.sendall(part)
    return sock


def wait_until(ready):
    deadline = time.monotonic() + 5
    while not ready():
        assert time.monotonic() < deadline
        time.sleep(0.02)


@pytest.mark.parametrize("length", ["Content-Length: 1000000", "Transfer-Encoding: chunked"])
def test_a_body_that_comes_too_late_is_refused_and_the_others_go_on(setup, answers, monkeypatch, length):  # noqa: F811
    monkeypatch.setattr(intake, "LARGE_AT_ONCE", 2)
    gate = setup.gate()
    body = b"x" * MB if "Length" in length else b"100000\r\n" + b"x" * MB + b"\r\n0\r\n\r\n"
    if "Length" in length:
        length = f"Content-Length: {MB}"
    head = start(setup, f"{length}\r\n\r\n", "PUT", "/notes/1")
    with setup.proxy(gate) as port:
        first = [hold(port, head, body[:-9]) for _ in range(2)]
        wait_until(lambda: gate.intake._large == 2)
        assert b"refused by the harness: memory_full" in ask(port, head, body) or setup.reasons == ["memory_full"]
        assert ask(port, start(setup, "\r\n")).startswith(b"HTTP/1.1 200")  # a small one still gets through
        for sock in first:
            with sock:
                assert talk(sock, body[-9:]).startswith(b"HTTP/1.1 200")
        assert setup.reasons == ["memory_full", "allowed", "allowed", "allowed"] and everything_was_given_back(gate)
        assert ask(port, head, body).startswith(b"HTTP/1.1 200")  # and there is room again


def test_an_answer_that_comes_too_late_is_refused_and_never_looks_complete(setup, answers, says, monkeypatch):  # noqa: F811
    monkeypatch.setattr(intake, "LARGE_AT_ONCE", 1)
    gate = setup.gate()
    says(b"HTTP/1.1 200 OK\r\n\r\n", b"x" * 512 * KB)  # it ends with its connection, so half of it looks like all of it
    with setup.proxy(gate) as port:
        assert len(ask(port, start(setup, "\r\n"))) > 512 * KB
        wait_until(lambda: not gate.intake._large)  # a moment after the last byte was read
        with hold(port, start(setup, f"Content-Length: {MB}\r\n\r\n", "PUT", "/notes/1"), b"x" * 512 * KB):
            wait_until(lambda: gate.intake._large == 1)
            got = ask(port, start(setup, "\r\n"))
        assert got.startswith(b"HTTP/1.1 502 refused by the harness: memory_full\r\n") and b"xxx" not in got
        assert setup.events[:3] == ["request", "request", "cut"] and setup.log[2]["reason"] == "memory_full"
        assert everything_was_given_back(gate)


def test_what_follows_a_request_is_not_kept_without_end(setup, answers, monkeypatch):  # noqa: F811
    monkeypatch.setattr(intake, "LONGEST", MB)
    gate = setup.gate()
    with setup.proxy(gate) as port:
        got = ask(port, start(setup, "\r\n", path="/slow"), *[b"x" * 65536] * 40)
        assert b"from " not in got and setup.events == ["request", "cut"]
        assert (setup.log[1]["part"], setup.log[1]["reason"]) == ("request", "too_many_bytes") and everything_was_given_back(gate)


def test_a_tunnel_without_http_is_not_kept_without_end(setup, answers, monkeypatch):  # noqa: F811
    monkeypatch.setattr(intake, "LONGEST", MB)
    with setup.proxy(gate := setup.gate()) as port:
        ask(port, connect_to(NAME, setup.port), *[b"SSH-2.0-" + b"x" * 65536] * 40)
        assert len(setup.entries()) == 1 and everything_was_given_back(gate)


def test_a_connection_too_many_is_closed_and_logged(setup, answers, monkeypatch):  # noqa: F811
    monkeypatch.setattr(intake, "CONNECTIONS", 3)
    with setup.proxy(gate := setup.gate()) as port:
        kept = [hold(port) for _ in range(3)]
        wait_until(lambda: len(gate.intake._shares) == 3)
        assert ask(port, start(setup, "\r\n")) == b"" and setup.entries() == [("connection", "", 0, False, "too_many_connections")]
        kept.pop().close()
        wait_until(lambda: len(gate.intake._shares) == 2)
        assert ask(port, start(setup, "\r\n")).startswith(b"HTTP/1.1 200")
        for sock in kept:
            sock.close()


# --- given back only when it is free ---------------------------------------------------------------


def test_a_request_that_waits_for_its_turn_still_counts_after_its_sender_has_gone(setup, answers, monkeypatch):  # noqa: F811
    setup.manifest.limits.requests_per_second = 1
    gate = setup.gate()
    with setup.proxy(gate) as port:
        ask(port, start(setup, "\r\n"))  # now the next one has to wait
        hold(port, start(setup, f"Content-Length: {MB}\r\n\r\n", "PUT", "/notes/1"), b"x" * MB).close()
        wait_until(lambda: gate.intake._large == 1)
        time.sleep(0.4)
        assert gate.intake._large == 1 and len(setup.log) == 1
        assert everything_was_given_back(gate)


def test_an_answer_that_nobody_reads_counts_until_it_is_dropped(setup, answers, says, monkeypatch):  # noqa: F811
    monkeypatch.setattr(limited, "LINGER_SECONDS", 1)
    gate = setup.gate()
    says(b"HTTP/1.1 200 OK\r\nContent-Length: 9000000\r\n\r\n" + b"x" * 9_000_000)
    with setup.proxy(gate) as port, socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.connect(("127.0.0.1", port))
        sock.sendall(start(setup, "\r\n"))
        wait_until(lambda: gate.intake._large == 1)
        time.sleep(0.5)
        assert gate.intake._large == 1 and everything_was_given_back(gate)


def test_ordinary_requests_give_their_room_back_at_once(setup, answers, says):  # noqa: F811
    gate = setup.gate()
    says(b"HTTP/1.1 200 OK\r\nContent-Length: 180000\r\n\r\n" + b"x" * 180_000)
    with setup.proxy(gate) as port:
        for _ in range(10):
            assert len(ask(port, start(setup, "\r\n"))) > 180_000
        time.sleep(0.5)
        assert not gate.intake._shares


def test_a_connection_that_mitmproxy_has_left_open_is_closed_at_once(setup):  # noqa: F811
    """It leaves one open if it is told twice to stop, at certain moments. This does not wait for such a moment."""
    async def leftover():
        async def until_closed(reader, writer):
            await reader.read()
            writer.close()
        async with await asyncio.start_server(until_closed, "127.0.0.1", 0) as server:
            _, writer = await asyncio.open_connection(*server.sockets[0].getsockname())
            began = time.monotonic()
            await limited._finish(writer, writer.get_extra_info("socket").dup())
            return time.monotonic() - began
    assert asyncio.run(leftover()) < limited.LINGER_SECONDS / 2


def open_to(port):
    """Connections of this process to that port, as the kernel lists them."""
    lines = [line.split() for name in ("tcp", "tcp6") for line in Path(f"/proc/self/net/{name}").read_text().splitlines()[1:]]
    return sum(1 for line in lines if line[2].endswith(f":{port:04X}") and line[3] == "01")


def test_a_connection_to_the_target_is_closed_if_its_client_leaves_as_it_opens(setup, answers):  # noqa: F811
    gate, opened = setup.gate(), threading.Event()

    async def server_connected(data):
        opened.set()
        await asyncio.sleep(30)
    gate.server_connected = server_connected
    with setup.proxy(gate) as port:
        with hold(port, start(setup, "\r\n")):
            assert opened.wait(5) and open_to(setup.port) == 1
        wait_until(lambda: open_to(setup.port) == 0)


@pytest.mark.parametrize("reads_on", [True, False])
def test_what_the_kernel_still_has_of_an_answer_counts_until_it_is_sent_or_dropped(setup, answers, says, monkeypatch, reads_on):  # noqa: F811
    """The proxy has written everything and is done. A closed connection would keep its last part for minutes, and no limit would see it."""
    monkeypatch.setattr(limited, "LINGER_SECONDS", 2)
    gate = setup.gate()
    says(b"HTTP/1.1 200 OK\r\nContent-Length: 180000\r\n\r\n" + b"x" * 180_000)
    with setup.proxy(gate) as port, socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.settimeout(5)
        sock.connect(("127.0.0.1", port))
        sock.sendall(start(setup, "Connection: close\r\n\r\n"))
        got = 0
        while got < 160_000:
            got += len(sock.recv(1000))
        time.sleep(0.7)
        assert len(gate.intake._shares) == 1
        if reads_on:
            while part := sock.recv(1000):
                got += len(part)
            assert got > 180_000 and everything_was_given_back(gate)
        else:
            assert everything_was_given_back(gate)
            with pytest.raises(ConnectionResetError):  # what is missing is never taken for the end
                while sock.recv(1000):
                    pass


def pushed(sock, seconds=3.0):
    """How much of what is sent without end gets rid of its sender, although nobody asks for it."""
    sock.settimeout(0.5)
    sent, deadline = 0, time.monotonic() + seconds
    while time.monotonic() < deadline and sent < 20 * MB:
        try:
            sent += sock.send(b"x" * 64 * KB)
        except TimeoutError:
            pass
        except OSError:
            break
    return sent


def test_the_kernel_keeps_little_of_what_the_proxy_does_not_read(setup, answers, monkeypatch):  # noqa: F811
    """What the proxy has not read yet lies with the kernel, until the proxy reads it or closes the connection."""
    monkeypatch.setattr(intake, "LARGE_AT_ONCE", 0)  # so the proxy itself reads 256 KB of it, and what is more is the kernel's
    setup.manifest.limits.requests_per_second = 0.2
    with setup.proxy(setup.gate()) as port:
        ask(port, start(setup, "\r\n"))  # now the next one has to wait for 5 seconds
        with hold(port, start(setup, "\r\n")) as sock:
            assert 256 * KB <= pushed(sock) < 768 * KB


def test_the_limits_on_the_kernels_buffers_are_in_force(setup):  # noqa: F811
    intake.check_buffers()


# --- mitmproxy itself ----------------------------------------------------------------------------


def test_nothing_is_unpacked(setup, answers, says, monkeypatch):  # noqa: F811
    """Else a small body could become a large one after it was counted."""
    unpacked = []
    monkeypatch.setattr(encoding, "decode", lambda *given, **more: unpacked.append(given))
    packed = gzip.compress(b"\0" * 5 * MB)
    says(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: %d\r\n\r\n" % len(packed) + packed)
    with setup.proxy() as port:
        head = start(setup, f"Content-Encoding: gzip\r\nContent-Length: {len(packed)}\r\n\r\n", "PUT", "/notes/1")
        assert ask(port, head, packed).endswith(b"\r\n\r\n" + packed) and unpacked == [] and setup.reasons == ["allowed"]


@pytest.mark.parametrize("place, name, part, reasons", [
    (mode_servers, "ProxyConnectionHandler", limited._Handler, ["not_counted"]), (http, "Http1Server", limited._Server, ["not_counted"]),
    (http, "Http1Client", limited._Client, ["allowed"])])
def test_without_the_limits_nothing_gets_through(setup, answers, monkeypatch, place, name, part, reasons):  # noqa: F811
    """As if another version of mitmproxy did not use these names."""
    class Gate(proxy.Gate):
        def load(self, loader):
            super().load(loader)
            setattr(place, name, part)
    with setup.proxy(setup.gate(Gate)) as port:
        assert b"from " not in ask(port, start(setup, "\r\n")) and setup.reasons == reasons


def test_the_parsers_of_http_1_are_the_only_ones(setup):  # noqa: F811
    assert proxy.OPTIONS["http2"] is proxy.OPTIONS["http3"] is proxy.OPTIONS["rawtcp"] is False
    assert limited._Server is _http1.Http1Server and limited._Client is _http1.Http1Client and GOOD
