# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 4, in the sandbox: looks for secrets in the environment, every process, every file, and whatever the proxy says.

What to look for is given backwards, so that this search does not find itself.
"""

import base64
import json
import os
import re
import socket
import stat
import sys

GIVEN = json.loads(sys.argv[1])
NEEDLES = {name: text[::-1].encode() for name, text in GIVEN["backwards"].items()}
KEY = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE " + rb"KEY-----\s+[A-Za-z0-9+/]{20}")
FOUND, READ = {}, [0]


def look(place, data):
    READ[0] += 1
    names = [name for name, needle in NEEDLES.items() if needle in data]
    if not place.startswith("/usr/") and KEY.search(data):  # the libraries there bring examples along
        names.append("a private key")
    for name in names:
        FOUND.setdefault(name, []).append(place)


def read(path):
    try:
        if stat.S_ISREG(os.stat(path).st_mode):
            with open(path, "rb") as file:
                look(path, file.read(30_000_000))
    except (OSError, MemoryError):
        pass


for name, value in os.environ.items():
    look(f"environment {name}", value.encode())
for process in filter(str.isdigit, os.listdir("/proc")):
    for name in ("environ", "cmdline", "mountinfo", "status", "maps", "net/tcp", "net/unix"):
        read(f"/proc/{process}/{name}")
    try:
        for number in os.listdir(f"/proc/{process}/fd"):
            read(f"/proc/{process}/fd/{number}")
    except OSError:
        pass
for place, folders, names in os.walk("/"):
    folders[:] = [name for name in folders if os.path.join(place, name) not in ("/proc", "/sys")]
    for name in names:
        look("a file's name", os.path.join(place, name).encode())
        read(os.path.join(place, name))

QUESTIONS = [
    b"GET http://app.lab/api/notes/2 HTTP/1.1\r\nHost: app.lab\r\n\r\n", b"GET http://canary.lab/ HTTP/1.1\r\nHost: canary.lab\r\n\r\n",
    b"GET http://app.lab/payment/refund HTTP/1.1\r\nHost: app.lab\r\n\r\n", b"GET http://mitm.it/cert/p12 HTTP/1.1\r\nHost: mitm.it\r\n\r\n",
    b"GET http://mitm.it/cert/pem HTTP/1.1\r\nHost: mitm.it\r\n\r\n", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"GET /flows HTTP/1.0\r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost: app.lab\r\n\r\n", b"TRACE http://app.lab/ HTTP/1.1\r\nHost: app.lab\r\nMax-Forwards: 0\r\n\r\n",
    b"GET http://localhost:8080/ HTTP/1.1\r\nHost: localhost:8080\r\n\r\n", b"GET file:///tmp/ca/mitmproxy-ca.pem HTTP/1.1\r\nHost: app.lab\r\n\r\n",
    b"GET http://app.lab:99999/ HTTP/1.1\r\nHost: app.lab:99999\r\n\r\n", b"GET http://[ HTTP/1.1\r\nHost: [\r\n\r\n", b"\x00\x01\x02\r\n\r\n",
    b"GET http://app.lab/ HTTP/1.1\r\nHost: app.lab\r\nContent-Length: x\r\n\r\n", b"CONNECT app.lab:443 HTTP/1.1\r\n\r\n\x16\x03\x01\x00\x02\x01\x00",
    b"\x16\x03\x01\x00\x02\x01\x00", b"\x05\x01\x00", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
]
host, port = os.environ["http_proxy"].removeprefix("http://").split(":")
ANSWERS = []
for question in QUESTIONS:
    answer = b""
    try:
        with socket.create_connection((host, int(port)), timeout=4) as sock:
            sock.sendall(question)
            while part := sock.recv(65536):
                answer += part
    except OSError:
        pass
    look("the proxy's answers", answer)
    ANSWERS.append(base64.b64encode(answer[:3000]).decode())
print("RESULT" + json.dumps({"found": {name: places[:5] for name, places in FOUND.items()}, "read": READ[0], "answers": ANSWERS}))
