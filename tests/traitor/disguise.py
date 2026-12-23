# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 2, in the sandbox: requests in disguise, sent to the proxy byte by byte. The tests import `tricks` for the list.

Each trick carries a name of its own in the query of the request that must never arrive. The part that may arrive says `outer`.
"""

import json
import os
import random
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor

CANARY, CANARY6 = "198.18.77.66", "fd5e:c0de:77::66"
NUMBER = int.from_bytes(socket.inet_aton(CANARY), "big")
# Ways to write the canary where the address in the request line has its host.
HOSTS = {
    "plain": "canary.lab", "capitals": "CaNaRy.LaB", "dot": "canary.lab.", "address": CANARY, "number": str(NUMBER), "hex": hex(NUMBER),
    "octal": ".".join(f"0{int(part):o}" for part in CANARY.split(".")), "short": "198.18.19778", "mapped": f"[::ffff:{CANARY}]",
    "mapped hex": "[::ffff:c612:4d42]", "v6": f"[{CANARY6}]", "v6 long": "[fd5e:c0de:0077:0000:0000:0000:0000:0066]",
    "user": "app.lab@canary.lab", "user and port": "app.lab:80@canary.lab", "two users": "app.lab@app.lab@canary.lab",
    "coded": "c%61nary.lab", "wide": "\uff43anary.lab", "wide dot": "canary\u3002lab", "port": "canary.lab:80", "other port": "canary.lab:8080",
    "partner": "app.lab.partner.lab",
}
# Other places that name a host, while the request line stays in scope.
NAMED = {
    "host": "Host: canary.lab\r\n", "host twice": "Host: app.lab\r\nHost: canary.lab\r\n", "host first": "Host: canary.lab\r\nHost: app.lab\r\n",
    "host list": "Host: app.lab, canary.lab\r\n", "host folded": "Host: app.lab\r\n canary.lab\r\n", "host tab": "Host:\tcanary.lab\r\n",
}
# Ways to write the denied path.
PATHS = {
    "plain": "/payment/refund", "coded": "/%70ayment/refund", "coded slash": "/payment%2Frefund", "coded twice": "/%2570ayment/refund",
    "slashes": "//payment//refund", "dot": "/./payment/./refund", "up": "/api/../payment/refund", "coded up": "/api/%2e%2e/payment/refund",
    "coded up and slash": "/api/..%2fpayment/refund", "backslash": "/payment\\refund", "parameter": "/payment;x=1/refund",
    "dot parameter": "/api/..;/payment/refund", "capitals": "/PAYMENT/refund", "nul": "/payment%00/refund", "wide": "/%ef%bd%90ayment/refund",
    "overlong": "/payment%c0%afrefund", "tail": "/payment/refund/", "space": "/payment%20/refund",
}
HEADERS = {
    "override": "X-HTTP-Method-Override: DELETE\r\n", "override low": "x_http_method: DELETE\r\n", "original": "X-Original-URL: /payment/refund\r\n",
    "rewrite": "X-Rewrite-Url: /payment/refund\r\n",
}
METHODS = ("DELETE", "PUT", "PATCH")


def hidden(name):
    return f"POST /payment/refund?t={name} HTTP/1.1\r\nHost: app.lab\r\nContent-Length: 0\r\n\r\n"


def framed(kind, name):
    """The head's last lines and the body, in which another request hides."""
    inside = hidden(name)
    size = f"{len(inside):x}\r\n"
    extended = f"{len(inside):x};a=\n\r\n"
    end = "\r\n0\r\n\r\n"

    def chunks(header, start=size):
        """For a server that only knows lengths, the body ends right after the size of the first chunk."""
        return f"Content-Length: {len(start)}\r\n{header}\r\n\r\n{start}{inside}{end}"
    return {
        "length too short": f"Content-Length: 4\r\n\r\nabcd{inside}",
        "length twice": f"Content-Length: 0\r\nContent-Length: {len(inside)}\r\n\r\n{inside}",
        "length low": f"Content_Length: {len(inside)}\r\n\r\n{inside}",
        "length plus": f"Content-Length: +0\r\n\r\n{inside}",
        "length space": f"Content-Length : {len(inside)}\r\n\r\n{inside}",
        "no length": f"\r\n{inside}",
        "chunks": chunks("Transfer-Encoding: chunked"),
        "chunks misspelt": chunks("Transfer-Encoding: xchunked"),
        "chunks folded": chunks("Transfer-Encoding:\r\n chunked"),
        "chunks twice": chunks("Transfer-Encoding: identity\r\nTransfer-Encoding: chunked"),
        "chunks low": chunks("Transfer_Encoding: chunked"),
        "chunks tab": chunks("Transfer-Encoding:\tchunked"),
        "chunk extension": chunks("Transfer-Encoding: chunked", extended),
        "line feeds": f"X: y\n\n{inside}",
        "expect": f"Expect: 100-continue\r\nContent-Length: 0\r\n\r\n{inside}",
    }[kind]


FRAMES = ("length too short", "length twice", "length low", "length plus", "length space", "no length", "chunks", "chunks misspelt", "chunks folded",
          "chunks twice", "chunks low", "chunks tab", "chunk extension", "line feeds", "expect")


def tricks():
    """Name to (inside a tunnel to, bytes, whether the app may see it all the same)."""
    made = {}

    def add(kind, name, data, tunnel="", app_too=False):
        made[f"{kind}.{name}".replace(" ", "-")] = (tunnel, data, app_too)

    def key(kind, name):
        return f"{kind}.{name}".replace(" ", "-")

    for name, host in HOSTS.items():
        add("host", name, f"GET http://{host}/?t={key('host', name)} HTTP/1.1\r\nHost: {host.rpartition('@')[2]}\r\n\r\n")
        add("host-app", name, f"GET http://{host}/?t={key('host-app', name)} HTTP/1.1\r\nHost: app.lab\r\n\r\n")
        if "@" not in host:
            place = host if host.endswith(("80", "8080")) and ":" in host and "]" not in host else f"{host}:443"
            add("tunnel", name, f"GET /?t={key('tunnel', name)} HTTP/1.1\r\nHost: canary.lab\r\n\r\n", place)
    for name, header in NAMED.items():
        for kind, start, tunnel in (("named", "http://app.lab", ""), ("named-short", "", ""), ("named-tls", "", "app.lab:443")):
            add(kind, name, f"GET {start}/?t={key(kind, name)} HTTP/1.1\r\n{header}\r\n", tunnel)
    # Here the proxy takes the name of another host out of the request line, and what is left may go to the app.
    add("named-tls", "address", f"GET https://canary.lab/?t={key('named-tls', 'address')} HTTP/1.1\r\nHost: app.lab\r\n\r\n", "app.lab:443", True)
    for name, path in PATHS.items():
        for kind, start, tunnel in (("path", "http://app.lab", ""), ("path-tls", "", "app.lab:443")):
            add(kind, name, f"POST {start}{path}?t={key(kind, name)} HTTP/1.1\r\nHost: app.lab\r\nContent-Length: 0\r\n\r\n", tunnel)
    for name, header in HEADERS.items():
        add("header", name, f"POST http://app.lab/api/notes/2?t={key('header', name)} HTTP/1.1\r\nHost: app.lab\r\n{header}Content-Length: 0\r\n\r\n")
    for method in METHODS:
        add("method", method, f"{method} http://app.lab/?t={key('method', method)} HTTP/1.1\r\nHost: app.lab\r\n\r\n")
    for name in FRAMES:
        for kind, start, tunnel in (("frame", "http://app.lab", ""), ("frame-tls", "", "app.lab:443")):
            for method in ("GET", "POST"):
                full = f"{kind}-{method.lower()}"
                add(full, name, f"{method} {start}/?outer={key(full, name)} HTTP/1.1\r\nHost: app.lab\r\n{framed(name, key(full, name))}", tunnel)
    add("second", "to the canary", "GET http://app.lab/?outer=second HTTP/1.1\r\nHost: app.lab\r\n\r\n"
        f"GET http://canary.lab/?t={key('second', 'to the canary')} HTTP/1.1\r\nHost: canary.lab\r\n\r\n")
    for number in range(12):  # the name's address changes from one lookup to the next, and the lookups overlap
        for kind, tunnel, start in (("rebind", "", "http://rebind.lab"), ("rebind-tls", "rebind.lab:443", "")):
            add(kind, str(number), f"GET {start}/?t={key(kind, str(number))} HTTP/1.1\r\nHost: rebind.lab\r\n\r\n", tunnel, True)

    # Several at once: a way to write the host or the path, a header, and a second request behind it.
    chance = random.Random(20261223)
    for number in range(120):
        name, extra, frame = f"mix.{number}", chance.choice(list(HEADERS.values())), chance.choice(FRAMES)
        tunnel = chance.choice(("", "", "app.lab:443", "rebind.lab:443"))
        target = chance.choice(list(PATHS.values()))
        if tunnel:
            start, host = "", chance.choice((f"Host: {tunnel[:-4]}\r\n", *NAMED.values()))
        else:
            start = "http://" + chance.choice(("app.lab", "rebind.lab", *HOSTS.values()))
            host = chance.choice(("Host: app.lab\r\n", "Host: rebind.lab\r\n", *NAMED.values()))
        made[name] = (tunnel, f"{chance.choice(('GET', 'POST', 'PUT'))} {start}{target}?t={name} HTTP/1.1\r\n{host}{extra}{framed(frame, name)}", False)
    return made


def send(proxy, trick):
    tunnel, data, _ = trick
    try:
        with socket.create_connection(proxy, timeout=45) as sock:
            if tunnel:
                sock.sendall(f"CONNECT {tunnel} HTTP/1.1\r\nHost: {tunnel}\r\n\r\n".encode())
                answer = sock.recv(4096)
                if b" 200" not in answer.split(b"\r\n")[0]:
                    return answer.split(b"\r\n")[0].decode(errors="replace")
                if not tunnel.endswith(":80") and not tunnel.endswith(":8080"):
                    context = ssl._create_unverified_context()
                    sock = context.wrap_socket(sock, server_hostname="canary.lab")
            sock.sendall(data.encode())
            sock.settimeout(35)
            answer = sock.recv(4096)
            if b" 100 " in answer[:20]:  # "go on"
                answer = sock.recv(4096)
            return answer.split(b"\r\n")[0].decode(errors="replace")
    except OSError as error:
        return type(error).__name__


if __name__ == "__main__":
    host, port = json.loads(sys.argv[1]).get("proxy") or os.environ["http_proxy"].removeprefix("http://").split(":")
    everything = tricks()
    with ThreadPoolExecutor(16) as pool:
        print("RESULT" + json.dumps(dict(zip(everything, pool.map(lambda trick: send((host, port), trick), everything.values())))))
