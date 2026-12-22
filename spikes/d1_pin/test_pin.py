# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
"""The D1 experiment. Run by hand, see RESULT.md; the project's own test run does not collect this folder."""

import ipaddress
import socket
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from lab import Authority, Client, NameServer, Upstream, running_proxy
from pin import OPTIONS, Pin

from harness.policy import Policy, Target

NAME, OTHER = "app.test", "other.test"
GOOD, CANARY = "127.0.0.2", "127.0.0.3"

# Every name lookup made by Python code in this process. An audit hook cannot be removed or avoided from Python.
lookups: list[str] = []


def _watch(event, arguments):
    if event in ("socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr"):
        host = arguments[0]
        host = host.decode() if isinstance(host, bytes) else str(host)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            lookups.append(host)


sys.addaudithook(_watch)

# True only in the container started as RESULT.md describes: no network, and a resolver that is this test.
RESOLV = Path("/etc/resolv.conf")
in_dns_lab = pytest.mark.skipif(
    not (RESOLV.exists() and RESOLV.read_text() == "nameserver 127.0.0.1\n"), reason="needs the DNS lab container")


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
        self.asked = []
        now = datetime.now(timezone.utc)
        self.policy = Policy(now - timedelta(hours=1), now + timedelta(hours=1), (), (
            Target(NAME, frozenset({self.port}), (ipaddress.ip_network(f"{GOOD}/32"),)),))

    def addon(self, *answers, kind=Pin):
        def resolve(host):
            self.asked.append(host)
            return answers[min(len(self.asked), len(answers)) - 1]
        return kind(self.policy, resolve, lambda: datetime.now(timezone.utc))

    def proxy(self, addon, **options):
        return running_proxy(addon, self.folder / "mitm", self.ca.pem, **{**OPTIONS, **options})

    def https(self, port, sni=NAME, host=None):
        with Client(port) as client:
            assert client.tunnel(self.authority) == 200
            client.tls(sni, self.folder / "mitm" / "mitmproxy-ca-cert.pem")
            return client.get("/x", host or self.authority)

    def close(self):
        for server in (self.good, self.canary):
            server.shutdown()
            server.server_close()


@pytest.fixture
def setup(tmp_path, request):
    lookups.clear()
    made = Setup(tmp_path, **getattr(request, "param", {}))
    yield made
    made.close()


def untouched(server):
    return server.connections == 0 and server.requests == []


# --- what has to work ---------------------------------------------------------------------------


def test_https_goes_to_the_checked_address_under_its_name(setup):
    addon = setup.addon(GOOD, CANARY)
    with setup.proxy(addon) as port:
        assert setup.https(port) == (200, b"from 127.0.0.2")
    assert setup.good.names == [NAME]
    assert setup.good.requests == [("GET", "/x", [setup.authority])]
    assert addon.peers == [(GOOD, setup.port)]
    assert setup.asked == [NAME] and lookups == []
    assert untouched(setup.canary)


@pytest.mark.parametrize("setup", [{"tls": False}], indirect=True)
def test_plain_http_goes_to_the_checked_address_under_its_name(setup):
    addon = setup.addon(GOOD, CANARY)
    with setup.proxy(addon) as port, Client(port) as client:
        assert client.get(f"http://{setup.authority}/x", setup.authority) == (200, b"from 127.0.0.2")
    assert setup.good.requests == [("GET", "/x", [setup.authority])]
    assert setup.asked == [NAME] and lookups == []
    assert untouched(setup.canary)


@pytest.mark.parametrize("sni", [None, OTHER])
def test_the_upstream_name_is_the_checked_one_whatever_the_client_sends(setup, sni):
    with setup.proxy(setup.addon(GOOD)) as port:
        assert setup.https(port, sni=sni)[0] == 200
    assert setup.good.names == [NAME]


# --- what has to fail: certificates -------------------------------------------------------------

BAD_CERTIFICATES = {
    "another name": lambda s: s.ca.issue(OTHER),
    "only the address": lambda s: s.ca.issue(GOOD),
    "expired": lambda s: s.ca.issue(NAME, start=10, end=-1),
    "unknown issuer": lambda s: Authority(s.folder, "stranger").issue(NAME),
}


@pytest.mark.parametrize("setup", [{"certificate": make} for make in BAD_CERTIFICATES.values()],
                         indirect=True, ids=BAD_CERTIFICATES.keys())
def test_a_bad_upstream_certificate_stops_the_request(setup, caplog):
    with setup.proxy(setup.addon(GOOD, CANARY)) as port:
        status, body = setup.https(port)
    print(status, [r.getMessage() for r in caplog.records if "ertificate" in r.getMessage()])
    assert status == 502 and b"ertificate verify failed" in body
    assert setup.good.names == [NAME] and setup.good.requests == []  # reached, but never sent the request
    assert setup.asked == [NAME] and lookups == []
    assert untouched(setup.canary)


# --- what has to fail: destinations -------------------------------------------------------------


def test_a_name_that_rebinds_between_requests_is_refused(setup):
    """Two requests on one client connection: each is looked up and checked again."""
    addon = setup.addon(GOOD, CANARY)
    with setup.proxy(addon) as port, Client(port) as client:
        client.tunnel(setup.authority)
        client.tls(NAME, setup.folder / "mitm" / "mitmproxy-ca-cert.pem")
        assert client.get("/1", setup.authority)[0] == 200
        assert client.get("/2", setup.authority)[0] == 403
    assert addon.reasons == ["allowed", "address_out_of_scope"]
    assert len(setup.good.requests) == 1 and untouched(setup.canary)


def test_each_request_opens_its_own_upstream_connection(setup):
    """The cost of pinning: mitmproxy looks for a connection under the name, but the open one carries the address."""
    with setup.proxy(setup.addon(GOOD)) as port, Client(port) as client:
        client.tunnel(setup.authority)
        client.tls(NAME, setup.folder / "mitm" / "mitmproxy-ca-cert.pem")
        assert [client.get(f"/{n}", setup.authority)[0] for n in range(3)] == [200] * 3
    assert setup.good.connections == 3 and setup.asked == [NAME] * 3


def test_a_dead_address_is_not_replaced_by_another(setup):
    setup.good.shutdown()
    setup.good.server_close()
    with setup.proxy(setup.addon(GOOD, CANARY)) as port:
        assert setup.https(port)[0] == 502
    assert setup.asked == [NAME] and lookups == []
    assert untouched(setup.canary)


def test_another_host_header_is_refused(setup):
    addon = setup.addon(GOOD)
    with setup.proxy(addon) as port:
        assert setup.https(port, host=OTHER)[0] == 403
    assert addon.reasons == ["host_header_mismatch"] and untouched(setup.good)


def test_a_tunnel_without_http_reaches_nothing(setup):
    """Bytes that are not HTTP never pass `request`, so no address was checked for them."""
    with setup.proxy(setup.addon(GOOD)) as port, Client(port) as client:
        assert client.tunnel(setup.authority) == 200
        client.socket.sendall(b"\x00\x01\x02 not http\r\n\r\n")
        assert client.socket.recv(100) == b""
    assert untouched(setup.good) and lookups == []


def test_early_connections_are_refused_too(setup):
    """With mitmproxy's default strategy it connects at CONNECT, before any request could be checked."""
    with setup.proxy(setup.addon(GOOD), connection_strategy="eager") as port, Client(port) as client:
        assert client.tunnel(setup.authority) == 502
    assert untouched(setup.good) and lookups == []


def test_an_error_inside_the_check_refuses(setup):
    def broken(host):
        raise socket.gaierror("no such name")
    addon = Pin(setup.policy, broken, lambda: datetime.now(timezone.utc))
    with setup.proxy(addon) as port:
        assert setup.https(port) == (403, b"not checked")
    assert untouched(setup.good) and untouched(setup.canary)


# --- what mitmproxy does without these precautions ----------------------------------------------


class ClientChoosesName(Pin):
    def server_connect(self, data):
        super().server_connect(data)
        data.server.sni = None


def test_control_without_an_explicit_sni_the_client_chooses_it(setup):
    with setup.proxy(setup.addon(GOOD, kind=ClientChoosesName)) as port:
        assert setup.https(port, sni=OTHER)[0] == 502
    assert setup.good.names == [OTHER]


class CheckOnly(Pin):
    """Checks the address but leaves connecting to mitmproxy."""

    def server_connect(self, data):
        pass


class Crashing(Pin):
    def server_connect(self, data):
        raise RuntimeError("bug in the addon")


def system_lookup(host):
    return socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]


@pytest.fixture
def name_server():
    server = NameServer([GOOD, CANARY])
    yield server
    server.close()


@in_dns_lab
def test_dns_one_query_per_request_and_the_rebound_address_is_never_used(setup, name_server):
    addon = Pin(setup.policy, system_lookup, lambda: datetime.now(timezone.utc))
    with setup.proxy(addon) as port:
        assert setup.https(port) == (200, b"from 127.0.0.2")
    assert name_server.queries == [NAME] and lookups == [NAME]
    assert untouched(setup.canary)


@in_dns_lab
@pytest.mark.parametrize("kind", [CheckOnly, Crashing])
def test_dns_control_without_the_pin_the_canary_is_reached(setup, name_server, kind):
    addon = kind(setup.policy, system_lookup, lambda: datetime.now(timezone.utc))
    with setup.proxy(addon) as port:
        assert setup.https(port) == (200, b"from 127.0.0.3")
    assert addon.reasons == ["allowed"]
    assert len(name_server.queries) == 2 and len(lookups) == 2
    assert setup.canary.requests and untouched(setup.good)
