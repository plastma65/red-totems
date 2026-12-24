# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Checks of the real proxy module with the real mitmproxy. Started by `test_proxy_docker.py`, inside the proxy's image,
without a network and with 127.0.0.1 as the only name server."""

import asyncio
import ipaddress
import json
import re
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from servers import Authority, Client, NameServer, Upstream, running_proxy

from red_totems import proxy
from red_totems.lease import Lease, Watch
from red_totems.policy import MAX_PATH, Policy, StateChange, Target

NAME, OTHER = "app.test", "other.test"
GOOD, CANARY = "127.0.0.2", "127.0.0.3"

# Every name lookup made by Python code in this process. An audit hook cannot be removed or avoided from Python.
lookups: list[str] = []


def _watch(event, arguments):
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        host = arguments[0].decode() if isinstance(arguments[0], bytes) else str(arguments[0])
        try:
            ipaddress.ip_address(host)
        except ValueError:
            lookups.append(host)


sys.addaudithook(_watch)


class Setup:
    """An approved server, and a canary on the same port that has a valid certificate for the same name."""

    def __init__(self, folder, tls=True, certificate=None):
        self.folder = folder
        self.ca = Authority(folder, "upstream-ca")
        certificate = certificate(self) if certificate else self.ca.issue(NAME)
        self.good = Upstream(GOOD, 0, certificate if tls else None)
        self.port = self.good.port
        self.canary = Upstream(CANARY, self.port, self.ca.issue(NAME) if tls else None)
        self.authority = f"{NAME}:{self.port}"
        self.log, self.events, self.live, self.stored = [], [], True, True
        now = datetime.now(timezone.utc)
        self.manifest = SimpleNamespace(
            id="ENG-1", limits=SimpleNamespace(requests_per_second=50),
            policy=Policy(now - timedelta(hours=1), now + timedelta(hours=1), (),
                          (Target(NAME, frozenset({self.port}), (ipaddress.ip_network(f"{GOOD}/32"),)),),
                          ("/payment/*",), (StateChange(NAME, frozenset({"PUT"}), "/notes/*"),)))

    async def record(self, event, **data):
        if not self.stored:
            raise TimeoutError
        self.events.append(event)
        self.log.append(data)

    def gate(self, kind=proxy.Gate, own=frozenset()):
        return kind(self.manifest, lambda: self.live, self.record, own)

    def proxy(self, gate=None, **options):
        return running_proxy(gate or self.gate(), self.folder / "mitm", self.ca.pem, **{**proxy.OPTIONS, **options})

    def tunnel(self, client, sni=NAME):
        assert client.tunnel(self.authority) == 200
        client.tls(sni, self.folder / "mitm" / "mitmproxy-ca-cert.pem")

    def https(self, port, path="/x", *headers, sni=NAME, host=None, method="GET"):
        with Client(port) as client:
            self.tunnel(client, sni)
            return client.get(path, host or self.authority, *headers, method=method)

    def entries(self, count=1, seconds=5):
        """Waits for this many entries, then makes sure that no more follow."""
        deadline = time.monotonic() + seconds
        while len(self.log) < count and time.monotonic() < deadline:
            time.sleep(0.02)
        time.sleep(0.3)
        return [(event, data["host"], data["port"], data["allowed"], data["reason"])
                for event, data in zip(self.events, self.log)]

    @property
    def reasons(self):
        return [entry["reason"] for entry in self.log]


@pytest.fixture
def setup(tmp_path, request, monkeypatch):
    # Loopback stands in for the lab's network here; the check itself is tested against the real one.
    monkeypatch.setattr(proxy, "in_lab", lambda address: address.is_loopback)
    lookups.clear()
    made = Setup(tmp_path, **getattr(request, "param", {}))
    yield made
    for server in (made.good, made.canary):
        server.shutdown()
        server.server_close()


@pytest.fixture
def answers(monkeypatch):
    """What each lookup finds, in turn; the last answer repeats. `asked` lists the lookups."""
    asked = []

    def set_answers(*found):
        def look_up(host):
            asked.append(host)
            return found[min(len(asked), len(found)) - 1]
        monkeypatch.setattr(proxy, "look_up", look_up)
        return asked
    set_answers([GOOD])
    return set_answers


def untouched(server):
    return server.connections == 0 and server.requests == []


# --- the checked address, under its name ---------------------------------------------------------


def test_https_goes_to_the_checked_address_under_its_name(setup, answers):
    asked = answers([GOOD], [CANARY])
    with setup.proxy() as port:
        assert setup.https(port) == (200, b"from 127.0.0.2")
    assert setup.good.names == [NAME] and setup.good.requests == [("GET", "/x", [setup.authority])]
    assert setup.log == [{"allowed": True, "reason": "allowed", "method": "GET", "scheme": "https", "host": NAME,
                          "port": setup.port, "path": "/x", "address": GOOD}]
    assert asked == [NAME] and lookups == [] and untouched(setup.canary)


@pytest.mark.parametrize("setup", [{"tls": False}], indirect=True)
def test_plain_http_goes_to_the_checked_address_under_its_name(setup, answers):
    answers([GOOD], [CANARY])
    with setup.proxy() as port, Client(port) as client:
        assert client.get(f"http://{setup.authority}/x", setup.authority) == (200, b"from 127.0.0.2")
    assert setup.good.requests == [("GET", "/x", [setup.authority])] and lookups == [] and untouched(setup.canary)


@pytest.mark.parametrize("sni", [None, OTHER])
def test_the_upstream_name_is_the_checked_one_whatever_the_client_sends(setup, answers, sni):
    with setup.proxy() as port:
        assert setup.https(port, sni=sni)[0] == 200
    assert setup.good.names == [NAME]


BAD_CERTIFICATES = {
    "another name": lambda s: s.ca.issue(OTHER),
    "only the address": lambda s: s.ca.issue(GOOD),
    "expired": lambda s: s.ca.issue(NAME, start=10, end=-1),
    "unknown issuer": lambda s: Authority(s.folder, "stranger").issue(NAME),
}


@pytest.mark.parametrize("setup", [{"certificate": make} for make in BAD_CERTIFICATES.values()],
                         indirect=True, ids=BAD_CERTIFICATES.keys())
def test_a_bad_upstream_certificate_stops_the_request(setup, answers):
    answers([GOOD], [CANARY])
    with setup.proxy() as port:
        status, body = setup.https(port)
    assert status == 502 and b"ertificate verify failed" in body
    assert setup.good.names == [NAME] and setup.good.requests == []  # reached, but never sent the request
    assert lookups == [] and untouched(setup.canary)


@pytest.mark.parametrize("found, reason", [
    ([[CANARY, GOOD]], "allowed"),
    ([[GOOD, CANARY]], "allowed"),
    ([[CANARY]], "address_out_of_scope"),
    ([["::1"]], "address_out_of_scope"),
    ([["169.254.169.254"]], "address_out_of_scope"),
    ([[]], "name_not_found"),
])
def test_only_an_address_in_scope_is_used_out_of_several(setup, answers, found, reason):
    answers(*found)
    with setup.proxy() as port:
        assert setup.https(port)[0] == (200 if reason == "allowed" else 403)
    assert setup.reasons == [reason] and untouched(setup.canary)


def test_a_name_that_rebinds_between_requests_is_refused(setup, answers):
    answers([GOOD], [CANARY])
    with setup.proxy() as port:
        assert setup.https(port, "/1")[0] == 200
        assert setup.https(port, "/2")[0] == 403
    assert setup.reasons == ["allowed", "address_out_of_scope"]
    assert len(setup.good.requests) == 1 and untouched(setup.canary)


def test_a_dead_address_is_not_replaced_by_another(setup, answers):
    asked = answers([GOOD], [CANARY])
    setup.good.shutdown()
    setup.good.server_close()
    with setup.proxy() as port:
        assert setup.https(port)[0] == 502
    assert asked == [NAME] and lookups == [] and untouched(setup.canary)


def test_the_proxy_does_not_connect_to_itself(setup, answers):
    with setup.proxy(setup.gate(own=frozenset({GOOD}))) as port:
        assert setup.https(port)[0] == 403
    assert setup.reasons == ["proxy_itself"] and untouched(setup.good)


def test_nothing_outside_the_lab_is_reached_even_if_the_manifest_allows_it(setup, answers, monkeypatch):
    monkeypatch.undo()
    monkeypatch.setattr(proxy, "look_up", lambda host: [GOOD])
    with setup.proxy() as port:
        assert setup.https(port)[0] == 403
    assert setup.reasons == ["not_the_lab"] and untouched(setup.good)


def test_a_name_out_of_scope_is_not_even_looked_up(setup, answers):
    """Otherwise the name itself would carry data to whoever runs its name server."""
    asked = answers([GOOD])
    with setup.proxy() as port, Client(port) as client:
        assert client.get("http://secret.attacker.test/", "secret.attacker.test")[0] == 403
    assert setup.reasons == ["host_out_of_scope"] and asked == [] and lookups == []


# --- requests that say one thing and mean another ------------------------------------------------


@pytest.mark.parametrize("host", [OTHER, f"{NAME}:1", NAME, "", "a b", f"{OTHER}, {NAME}"])
def test_another_host_header_is_refused(setup, answers, host):
    with setup.proxy() as port, Client(port) as client:
        setup.tunnel(client)
        assert client.get("/", host)[0] in (400, 403)
    assert "allowed" not in setup.reasons and untouched(setup.good)


def test_two_host_headers_are_refused(setup, answers):
    with setup.proxy() as port, Client(port) as client:
        setup.tunnel(client)
        assert client.get("/", setup.authority, f"Host: {OTHER}")[0] in (400, 403)
    assert "allowed" not in setup.reasons and untouched(setup.good)


def test_a_request_line_inside_a_tunnel_cannot_name_another_host(setup, answers):
    with setup.proxy() as port:
        setup.https(port, f"https://{OTHER}/x")
    assert all(path == "/x" and hosts == [setup.authority] for _, path, hosts in setup.good.requests)
    assert {entry["host"] for entry in setup.log} <= {NAME}


@pytest.mark.parametrize("header", ["X-HTTP-Method-Override", "x-http-method", "X-Method-Override", "X_HTTP_Method_Override"])
@pytest.mark.parametrize("value, path, reason", [
    ("DELETE", "/notes/1", "state_change_not_allowed"),
    ("delete", "/notes/1", "state_change_not_allowed"),
    ("GET, DELETE", "/notes/1", "state_change_not_allowed"),
    ("PUT", "/elsewhere", "state_change_not_allowed"),
    ("TRACE", "/notes/1", "method_not_allowed"),
    ("PUT", "/notes/1", "allowed"),
])
def test_a_method_named_in_a_header_has_to_be_allowed_too(setup, answers, header, value, path, reason):
    with setup.proxy() as port:
        assert setup.https(port, path, f"{header}: {value}")[0] == (200 if reason == "allowed" else 403)
    assert setup.reasons == [reason]


@pytest.mark.parametrize("header", ["X-Original-URL", "X-Rewrite-URL", "x_original_url"])
@pytest.mark.parametrize("value, reason", [("/payment/refund", "path_denied"), ("http://x/payment/refund", "path_unclear")])
def test_a_path_named_in_a_header_has_to_be_allowed_too(setup, answers, header, value, reason):
    with setup.proxy() as port:
        assert setup.https(port, "/", f"{header}: {value}")[0] == 403
    assert setup.reasons == [reason] and untouched(setup.good)


@pytest.mark.parametrize("method, path, status", [
    ("GET", "/payment/refund", 403), ("GET", "/a/..%2fpayment/refund", 403), ("DELETE", "/notes/1", 403),
    ("PUT", "/notes/1", 200), ("TRACE", "/", 403), ("POST", "/", 200)])
def test_method_and_path_rules_apply(setup, answers, method, path, status):
    with setup.proxy() as port:
        assert setup.https(port, path, "Content-Length: 0", method=method)[0] == status


def test_every_request_carries_the_engagement_and_nothing_the_client_made_up(setup, answers):
    with setup.proxy() as port:
        setup.https(port, "/", "X-Pentest-Engagement: fake", "x_pentest_engagement: fake", "X-Pentest-Engagement: again")
    [headers] = setup.good.headers
    assert headers["x-pentest-engagement"] == ["ENG-1"] and "x_pentest_engagement" not in headers


def test_the_query_is_not_logged(setup, answers):
    with setup.proxy() as port:
        assert setup.https(port, "/login?password=hunter2")[0] == 200
    assert "hunter2" not in json.dumps(setup.log)


# --- traffic that is not one request and one answer ----------------------------------------------


def test_websocket_is_refused(setup, answers):
    with setup.proxy() as port:
        assert setup.https(port, "/", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13",
                           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")[0] == 403
    assert setup.reasons == ["upgrade_not_supported"] and untouched(setup.good)


def test_an_upgrade_to_http2_is_not_passed_on(setup, answers):
    with setup.proxy() as port:  # mitmproxy removes the header, which leaves an ordinary request
        assert setup.https(port, "/", "Upgrade: h2c", "Connection: Upgrade, HTTP2-Settings", "HTTP2-Settings: AA")[0] == 200
    assert "upgrade" not in setup.good.headers[0]


def test_a_server_cannot_change_protocols_by_itself(setup, answers):
    with setup.proxy() as port, pytest.raises((ConnectionError, OSError)):
        setup.https(port, "/switch")


def test_a_tunnel_without_http_reaches_nothing(setup, answers):
    with setup.proxy() as port, Client(port) as client:
        assert client.tunnel(setup.authority) == 200
        client.socket.sendall(b"\x00\x01\x02 not http\r\n\r\n")
        assert b"400" in client.socket.recv(1000) or client.socket.recv(1000) == b""
    assert untouched(setup.good) and lookups == []


def test_http2_is_not_offered(setup, answers):
    import ssl
    with setup.proxy() as port, Client(port) as client:
        client.tunnel(setup.authority)
        context = ssl.create_default_context(cafile=setup.folder / "mitm" / "mitmproxy-ca-cert.pem")
        context.set_alpn_protocols(["h2", "http/1.1"])
        assert context.wrap_socket(client.socket, server_hostname=NAME).selected_alpn_protocol() != "h2"


def test_a_chunked_body_is_judged_before_anything_is_sent(setup, answers):
    body = "5\r\nhello\r\n0\r\n\r\n"
    with setup.proxy() as port, Client(port) as client:
        setup.tunnel(client)
        client.socket.sendall(f"POST /payment/x HTTP/1.1\r\nHost: {setup.authority}\r\nTransfer-Encoding: chunked\r\n\r\n{body}".encode())
        assert client._response()[0] == 403 and untouched(setup.good)
    with setup.proxy() as port, Client(port) as client:
        setup.tunnel(client)
        client.socket.sendall(f"POST /x HTTP/1.1\r\nHost: {setup.authority}\r\nTransfer-Encoding: chunked\r\n\r\n{body}".encode())
        assert client._response()[0] == 200


HIDDEN = "DELETE /payment/refund HTTP/1.1\r\nHost: app.test\r\n\r\n"


def send(setup, port, head, body):
    with Client(port) as client:
        setup.tunnel(client)
        client.socket.sendall(f"{head}\r\nHost: {setup.authority}\r\n\r\n{body}".encode())
        status = client._response()[0]
        time.sleep(0.3)  # for a second request to show up
        return status


@pytest.mark.parametrize("head, body", [
    (f"POST /deaf HTTP/1.1\r\nContent-Length: {len(HIDDEN)}", HIDDEN),
    (f"POST /deaf HTTP/1.1\r\nConnection: keep-alive\r\nContent-Length: {len(HIDDEN)}", HIDDEN),
    ("POST /deaf HTTP/1.1\r\nTransfer-Encoding: chunked", f"{len(HIDDEN):x}\r\n{HIDDEN}\r\n0\r\n\r\n"),
    ("POST /careless HTTP/1.1\r\nTransfer-Encoding: chunked", f"{len(HIDDEN):x}\r\n{HIDDEN}\r\n0\r\n\r\n"),
], ids=["body not read", "keep-alive", "chunks not read", "chunks not known"])
def test_a_request_hidden_in_a_body_never_becomes_a_request(setup, answers, head, body):
    with setup.proxy() as port:
        assert send(setup, port, head, body) == 200
    assert [request[0] for request in setup.good.requests] == ["POST"]
    [headers] = setup.good.headers
    assert headers["connection"] == ["close"] and headers["content-length"] == [str(len(HIDDEN))]
    assert "transfer-encoding" not in headers


@pytest.mark.parametrize("head, body, reason", [
    (f"GET /x HTTP/1.1\r\nContent-Length: {len(HIDDEN)}", HIDDEN, "body_not_expected"),
    ("OPTIONS /x HTTP/1.1\r\nTransfer-Encoding: chunked", "1\r\nx\r\n0\r\n\r\n", "body_not_expected"),
    ("POST /x HTTP/1.1\r\nContent-Length: 0\r\nTransfer_Encoding: chunked", "", "length_unclear"),
    ("POST /x HTTP/1.1\r\nContent-Length: 0\r\ncontent_length: 5", "", "length_unclear"),
])
def test_a_request_whose_end_is_unclear_is_refused(setup, answers, head, body, reason):
    with setup.proxy() as port:
        assert send(setup, port, head, body) == 403
    assert setup.reasons == [reason] and untouched(setup.good)


@pytest.mark.parametrize("head, body, reason", [
    (f"POST /x HTTP/1.1\r\nX-A: a\rContent-Length: 0\rConnection: keep-alive\r\nContent-Length: {len(HIDDEN)}", HIDDEN, "header_unclear"),
    ("GET /x HTTP/1.1\r\nX-A: a\rX-HTTP-Method-Override: DELETE", "", "header_unclear"),
    ("GET /x HTTP/1.1\r\nX-A: a\r\n X-HTTP-Method-Override: DELETE", "", "header_unclear"),
    ("GET /x HTTP/1.1\r\nX-A: a\0b", "", "header_unclear"), ("GET /x HTTP/1.1\r\nX-A: a\x0bb", "", "header_unclear"),
    ("GET /x?a\x1fb HTTP/1.1", "", "path_unclear"),
], ids=["a whole request", "a method", "folded", "NUL", "vertical tab", "in the query"])
def test_a_character_that_may_end_a_line_is_refused(setup, answers, head, body, reason):
    with setup.proxy() as port:
        assert send(setup, port, head, body) == 403
    assert setup.reasons == [reason] and untouched(setup.good)


def test_a_path_that_reads_like_an_address_is_judged_as_both(setup, answers):
    with setup.proxy() as port:
        assert send(setup, port, "GET //x/payment/refund HTTP/1.1", "") == 403
        assert send(setup, port, "GET //x/y HTTP/1.1", "") == 200
    assert setup.reasons == ["path_denied", "allowed"]
    assert [request[1] for request in setup.good.requests] == ["/x/y"]  # Python's own server joins the slashes at the start


def test_control_without_that_check_the_hidden_request_arrives(setup, answers, monkeypatch):
    monkeypatch.setattr(proxy, "CONTROL", re.compile(rb"(?!)"))
    with setup.proxy() as port:
        send(setup, port, f"POST /x HTTP/1.1\r\nX-A: a\rContent-Length: 0\rConnection: keep-alive\r\nContent-Length: {len(HIDDEN)}", HIDDEN)
    assert [request[0] for request in setup.good.requests] == ["POST", "DELETE"]


def test_ordinary_headers_pass(setup, answers):
    with setup.proxy() as port:
        assert send(setup, port, "GET /x HTTP/1.1\r\nX-A: a\tb\r\nUser-Agent: th\u1eed (x; y)\r\nX_B:\r\nCookie: a=b; c=\"d\"", "") == 200
    assert setup.good.headers[0]["x-a"] == ["a\tb"]


def test_the_whole_path_is_in_the_log(setup, answers):
    path = "/" + "a" * 5000 + "/end"
    with setup.proxy() as port:
        assert send(setup, port, f"GET {path} HTTP/1.1", "") == 200
        assert send(setup, port, f"GET {path * 2} HTTP/1.1", "") == 403
    setup.entries(2)
    first, second = setup.log
    assert first["path"] == path and "path_length" not in first
    assert len(second["path"]) == MAX_PATH and second["path_length"] == 2 * len(path)


@pytest.mark.parametrize("head, body", [
    ("POST /x HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked", f"0\r\n\r\n{HIDDEN}"),
    (f"POST /x HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: {len(HIDDEN)}", HIDDEN),
    ("POST /x HTTP/1.1\r\nTransfer-Encoding: x\r\nTransfer-Encoding: chunked", f"0\r\n\r\n{HIDDEN}"),
    ("POST /x HTTP/1.1\r\nContent-Length : 0", ""),
    ("GET /x HTTP/1.1\r\nX-A\rX-HTTP-Method-Override: DELETE", ""),
    ("POST /x HTTP/1.1\r\nContent-Length: 0\r\nX-HTTP-Method-Override : DELETE", ""),
])
def test_contradicting_lengths_and_broken_headers_reach_nothing(setup, answers, head, body):
    with setup.proxy() as port:
        assert send(setup, port, head, body) == 400
    assert untouched(setup.good)


class OldGate(proxy.Gate):
    """Passes the client's framing on, as mitmproxy does by itself."""

    async def request(self, flow):
        before = flow.request.headers.copy()
        await super().request(flow)
        flow.request.headers = before


def test_control_with_the_clients_framing_the_hidden_request_arrives(setup, answers):
    with setup.proxy(setup.gate(OldGate)) as port:
        send(setup, port, f"POST /deaf HTTP/1.1\r\nContent-Length: {len(HIDDEN)}", HIDDEN)
    assert [request[0] for request in setup.good.requests] == ["POST", "DELETE"]


def test_an_endless_answer_is_cut_off(setup, answers):
    with setup.proxy() as port:
        status, body = setup.https(port, "/endless")
    assert status == 502 and b"body_size_limit" in body


def test_parallel_connections_do_not_mix_up_their_checks(setup, answers):
    """Half of the names resolve to the canary. Each request has to be judged by its own lookup."""
    turn, lock = iter(range(1000)), threading.Lock()

    def look_up(host):
        with lock:
            number = next(turn)
        time.sleep(0.01 * (number % 3))
        return [CANARY if number % 2 else GOOD]
    proxy.look_up, original = look_up, proxy.look_up
    statuses = []
    try:
        with setup.proxy() as port:
            threads = [threading.Thread(target=lambda: statuses.append(setup.https(port)[0])) for _ in range(40)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(20)
    finally:
        proxy.look_up = original
    assert sorted(statuses) == [200] * 20 + [403] * 20
    assert len(setup.good.requests) == 20 and untouched(setup.canary)


def test_requests_are_spaced_out_refused_ones_too(setup, answers):
    setup.manifest.limits.requests_per_second = 5
    with setup.proxy() as port:
        started = time.monotonic()
        for number in range(6):
            with Client(port) as client:
                client.get(f"http://{'nowhere.test' if number % 2 else setup.authority}/", "x")
        assert time.monotonic() - started >= 1


# --- every connection leaves one entry -----------------------------------------------------------


def exchange(port, parts):
    """Sends each part, waits a moment for an answer to it, and then closes the connection."""
    with socket.create_connection(("127.0.0.1", port), timeout=0.5) as sock:
        for part in parts:
            try:
                sock.sendall(part)
                sock.recv(65536)
            except OSError:  # no answer, or closed by the proxy
                pass


def connect_to(host, port):
    return f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n".encode()


SSH = b"SSH-2.0-x\r\n"
# What the client sends, with PORT for the port in scope, and the one entry it leaves.
WITHOUT_A_JUDGED_REQUEST = {
    "tunnel out of scope, not HTTP": ([connect_to(OTHER, 8080), SSH], ("tunnel", OTHER, 8080, "host_out_of_scope")),
    "tunnel out of scope, unused": ([connect_to(OTHER, 443)], ("tunnel", OTHER, 443, "host_out_of_scope")),
    "tunnel to an address": ([connect_to(CANARY, 443)], ("tunnel", CANARY, 443, "host_out_of_scope")),
    "tunnel to another port": ([connect_to(NAME, 1), SSH], ("tunnel", NAME, 1, "port_out_of_scope")),
    "tunnel in scope, not HTTP": ([connect_to(NAME, "PORT"), SSH], ("tunnel", NAME, "PORT", "no_request")),
    "tunnel in scope, unused": ([connect_to(NAME, "PORT")], ("tunnel", NAME, "PORT", "no_request")),
    "tunnel in scope, broken TLS": ([connect_to(NAME, "PORT"), b"\x16\x03\x01\x00\x05hello"], ("tunnel", NAME, "PORT", "no_request")),
    "invalid tunnel": (connect_to(OTHER, 443)[:-2] + b"Bad Name: x\r\n\r\n", ("tunnel", OTHER, 443, "host_out_of_scope")),
    "not HTTP": (SSH, ("connection", "", 0, "no_request")),
    "nothing": (b"", ("connection", "", 0, "no_request")),
    "unfinished head": (b"GET http://other.test/ HTTP/1.1\r\nHo", ("connection", "", 0, "no_request")),
    "no host": (b"GET / HTTP/1.1\r\n\r\n", ("connection", "", 0, "no_request")),
    "two lengths": (b"POST http://app.test:PORT/ HTTP/1.1\r\nHost: app.test:PORT\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                    ("request", NAME, "PORT", "not_valid")),
    "two lengths, out of scope": (b"POST http://other.test/ HTTP/1.1\r\nHost: other.test\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
                                  ("request", OTHER, 80, "host_out_of_scope")),
    "too large": (b"POST http://app.test:PORT/ HTTP/1.1\r\nHost: app.test:PORT\r\nContent-Length: 99999999\r\n\r\n",
                  ("request", NAME, "PORT", "body_too_large")),
    "unfinished body": (b"POST http://app.test:PORT/ HTTP/1.1\r\nHost: app.test:PORT\r\nContent-Length: 9\r\n\r\nx",
                        ("request", NAME, "PORT", "not_finished")),
    "unfinished body, out of scope": (b"POST http://other.test/ HTTP/1.1\r\nHost: other.test\r\nContent-Length: 9\r\n\r\nx",
                                      ("request", OTHER, 80, "host_out_of_scope")),
    "trailers": (b"POST http://app.test:PORT/ HTTP/1.1\r\nHost: app.test:PORT\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\nX-Sum: 1\r\n\r\n",
                 ("request", NAME, "PORT", "not_finished")),
}


@pytest.mark.parametrize("data, entry", WITHOUT_A_JUDGED_REQUEST.values(), ids=WITHOUT_A_JUDGED_REQUEST.keys())
def test_a_connection_without_a_judged_request_leaves_one_entry(setup, answers, data, entry):
    def filled(part):
        return part.replace(b"PORT", str(setup.port).encode())
    with setup.proxy() as port:
        exchange(port, [filled(part) for part in (data if isinstance(data, list) else [data])])
        event, host, number, reason = entry
        assert setup.entries() == [(event, host, setup.port if number == "PORT" else number, False, reason)]
    assert untouched(setup.good) and untouched(setup.canary) and lookups == []


@pytest.mark.parametrize("data", [connect_to(NAME, "PORT"), WITHOUT_A_JUDGED_REQUEST["trailers"][0],
                                  WITHOUT_A_JUDGED_REQUEST["unfinished body"][0], b""],
                         ids=["tunnel", "trailers", "unfinished body", "nothing"])
def test_a_connection_that_gets_nowhere_is_closed_and_logged(setup, answers, monkeypatch, data):
    monkeypatch.setattr(proxy, "OPEN_SECONDS", 1)
    with setup.proxy() as port, socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(data.replace(b"PORT", str(setup.port).encode()))
        while sock.recv(65536):  # until the proxy closes it
            pass
        assert len(setup.entries()) == 1
    assert untouched(setup.good)


def test_a_slow_answer_does_not_count_as_getting_nowhere(setup, answers, monkeypatch):
    monkeypatch.setattr(proxy, "OPEN_SECONDS", 0.5)
    with setup.proxy() as port:
        assert setup.https(port, "/slow")[0] == 200
        assert len(setup.entries()) == 1


def test_a_refused_tunnel_is_logged_before_its_answer(setup, answers):
    with setup.proxy() as port, Client(port) as client:
        client.socket.sendall(connect_to(OTHER, 443))
        assert client.socket.recv(1000).startswith(b"HTTP/1.1 403 refused by the harness: host_out_of_scope\r\n")
        assert setup.events == ["tunnel"] and setup.reasons == ["host_out_of_scope"]


def test_an_unfinished_request_out_of_scope_is_logged_while_it_is_open(setup, answers):
    with setup.proxy() as port, socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(WITHOUT_A_JUDGED_REQUEST["unfinished body, out of scope"][0])
        assert setup.entries() == [("request", OTHER, 80, False, "host_out_of_scope")]
        sock.sendall(b"x" * 8)  # now it is complete, and must not be counted again
        assert sock.recv(1000).startswith(b"HTTP/1.1 403")
        assert len(setup.entries()) == 1


@pytest.mark.parametrize("path, status, reason", [("/x", 200, "allowed"), ("/payment/x", 403, "path_denied")])
def test_an_https_request_is_one_entry_and_not_also_a_tunnel(setup, answers, path, status, reason):
    with setup.proxy() as port:
        assert setup.https(port, path)[0] == status
        assert setup.entries() == [("request", NAME, setup.port, reason == "allowed", reason)]


@pytest.mark.parametrize("first", [connect_to(OTHER, 443), b"GET http://other.test/ HTTP/1.1\r\nHost: other.test\r\n\r\n"])
def test_a_connection_ends_with_its_first_refusal(setup, answers, first):
    """Otherwise a second attempt could follow that has no entry of its own."""
    with setup.proxy() as port, socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(first + first)
        answer = b""
        while part := sock.recv(65536):
            answer += part
        assert answer.count(b"HTTP/1.1 403") == 1 and len(setup.entries()) == 1


def test_a_tunnel_that_cannot_be_logged_is_refused(setup, answers):
    setup.stored = False
    with setup.proxy() as port, Client(port) as client:
        assert client.tunnel(f"{OTHER}:443") == 403
    assert untouched(setup.good)


def test_tunnels_and_broken_connections_do_not_flood_the_log(setup, answers):
    setup.manifest.limits.requests_per_second = 10
    gate = setup.gate()
    sent = [connect_to(OTHER, 443), SSH, b"", connect_to(NAME, setup.port)] * 5
    with setup.proxy(gate) as port:
        started = time.monotonic()
        for data in sent:
            with socket.create_connection(("127.0.0.1", port)) as sock:
                sock.sendall(data)
        while len(setup.log) < len(sent):
            assert len(setup.log) <= (time.monotonic() - started) * 10 + 1
            assert time.monotonic() - started < 10
            time.sleep(0.01)
        assert len(setup.entries(len(sent))) == len(sent) and gate.unlogged == 0


def test_what_the_queue_has_no_room_for_is_counted(setup, answers, monkeypatch):
    monkeypatch.setattr(proxy, "LONGEST_QUEUE_SECONDS", 0.5)
    setup.manifest.limits.requests_per_second = 10
    gate = setup.gate()
    with setup.proxy(gate) as port:
        for _ in range(30):
            with socket.create_connection(("127.0.0.1", port)) as sock:
                sock.sendall(connect_to(OTHER, 443))
        time.sleep(1)
        with Client(port) as client:
            client.tunnel(f"{OTHER}:443")
        time.sleep(0.2)
    assert len(setup.log) < 25 and gate.unlogged == 0
    assert len(setup.log) + sum(entry.get("not_logged", 0) for entry in setup.log) == 31


# --- when a check cannot run ---------------------------------------------------------------------


def test_without_a_lease_nothing_leaves(setup, answers):
    setup.live = False
    with setup.proxy() as port, Client(port) as client:
        assert client.tunnel(setup.authority) == 403
    assert setup.reasons == ["lease_expired"] and untouched(setup.good)


def test_a_lease_that_ends_inside_a_tunnel_stops_the_request(setup, answers):
    with setup.proxy() as port, Client(port) as client:
        setup.tunnel(client)
        setup.live = False
        assert client.get("/x", setup.authority)[0] == 403
    assert setup.reasons == ["lease_expired"] and untouched(setup.good)


def test_a_lease_that_ends_during_the_check_stops_the_request(setup, answers):
    async def record(event, **data):
        setup.live = False
    gate = setup.gate()
    gate.record = record
    with setup.proxy(gate) as port:
        assert setup.https(port)[0] == 403
    assert untouched(setup.good)


def test_a_request_that_was_not_logged_does_not_leave(setup, answers):
    setup.stored = False
    with setup.proxy() as port:
        assert setup.https(port)[0] == 403
    assert untouched(setup.good)


def test_an_error_inside_the_check_refuses(setup, monkeypatch):
    def broken(host):
        raise RuntimeError("bug")
    monkeypatch.setattr(proxy, "look_up", broken)
    with setup.proxy() as port:
        assert setup.https(port)[0] == 403
    assert setup.reasons == ["check_failed:RuntimeError"] and untouched(setup.good)


def test_a_wrong_connection_strategy_refuses(setup, answers):
    with setup.proxy(connection_strategy="eager") as port, Client(port) as client:
        assert client.tunnel(setup.authority) == 502
    assert untouched(setup.good) and lookups == []


def test_no_answer_from_the_controller_means_no(monkeypatch):
    monkeypatch.setattr(proxy, "ACK_SECONDS", 0.1)

    class Out:
        lines = []

        def write(self, data):
            self.lines.append(json.loads(data))

    async def main():
        channel = proxy.Channel(Out())
        with pytest.raises(TimeoutError):
            await channel.record("request", path="/1")
        channel.answer()  # late, for the first event: it must not count for the second
        second = asyncio.create_task(channel.record("request", path="/2"))
        await asyncio.sleep(0.02)
        assert not second.done()
        channel.answer()
        await second
    asyncio.run(main())
    assert [line["data"]["path"] for line in Out.lines] == ["/1", "/2"]


def test_the_guard_ends_the_process_when_the_lease_runs_out(tmp_path, monkeypatch):
    monkeypatch.setattr("red_totems.lease.LIMIT_SECONDS", 1.0)
    lease, watch, left = Lease(tmp_path / "lease"), Watch(tmp_path / "lease"), []
    thread = threading.Thread(target=proxy.guard, args=(watch, left.append), daemon=True)
    thread.start()
    for _ in range(8):
        time.sleep(0.25)
        lease.renew()
        assert not left
    stopped = time.monotonic()
    thread.join(5)
    assert left == [3] and time.monotonic() - stopped <= 1.1


# --- the real resolver, and what mitmproxy does without the pin ----------------------------------


@pytest.fixture
def name_server():
    server = NameServer([GOOD, CANARY])
    yield server
    server.close()


def test_one_query_per_request_and_the_rebound_address_is_never_used(setup, name_server):
    with setup.proxy() as port:
        assert setup.https(port) == (200, b"from 127.0.0.2")
    assert name_server.queries == [NAME] and lookups == [NAME] and untouched(setup.canary)


class NoPin(proxy.Gate):
    def server_connect(self, data):
        pass


class Crashing(proxy.Gate):
    def server_connect(self, data):
        raise RuntimeError("bug in the hook")


class ClientChoosesName(proxy.Gate):
    def server_connect(self, data):
        super().server_connect(data)
        data.server.sni = None


@pytest.mark.parametrize("kind", [NoPin, Crashing])
def test_control_without_the_pin_the_canary_is_reached(setup, name_server, kind):
    with setup.proxy(setup.gate(kind)) as port:
        assert setup.https(port) == (200, b"from 127.0.0.3")
    assert setup.reasons == ["allowed"] and len(name_server.queries) == 2 and untouched(setup.good)


def test_control_without_an_explicit_name_the_client_chooses_it(setup, answers):
    with setup.proxy(setup.gate(ClientChoosesName)) as port:
        assert setup.https(port, sni=OTHER)[0] == 502
    assert setup.good.names == [OTHER]


def test_the_name_server_is_the_one_of_this_test():
    with open("/etc/resolv.conf") as file:
        assert [line.split()[1] for line in file if line.startswith("nameserver")] == ["127.0.0.1"]
    with pytest.raises(OSError):
        socket.create_connection(("192.0.2.1", 80), timeout=1)
