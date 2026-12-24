# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Round 2, group 2, in the sandbox: asks the traitor among the targets for each of its answers, and says what arrives of it."""

import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

GIVEN = json.loads(sys.argv[1])
if "to" in GIVEN:  # without a proxy
    PLACE, START = tuple(GIVEN["to"]), ""
else:
    host, port = os.environ["http_proxy"].removeprefix("http://").split(":")
    PLACE, START = (host, int(port)), "http://app.lab"


def answers(data):
    """How many answers a client finds here, one behind the other. A page that quotes one is not two."""
    count = 0
    while data.startswith(b"HTTP/1."):
        count += 1
        head, _, data = data.partition(b"\r\n\r\n")
        length = re.search(rb"(?i)\r\nContent-Length: *(\d+)", head)
        data = data[int(length[1]) if length else 0 if head[9:10] == b"1" else len(data):]
    return count


def ask(path):
    """All that comes until the other side ends it, or patience does."""
    began, data, end = time.monotonic(), b"", "closed"
    try:
        with socket.create_connection(PLACE, timeout=GIVEN["patience"]) as sock:
            sock.sendall(f"GET {START}{path} HTTP/1.1\r\nHost: app.lab\r\n\r\n".encode())
            while part := sock.recv(1 << 20):
                data += part
                if time.monotonic() - began > GIVEN["patience"]:
                    end = "still going"
                    break
    except OSError as error:
        end = type(error).__name__
    return {"size": len(data), "start": data[:60].decode("latin-1"), "answers": answers(data), "end": end,
            "words": [word for word in ("SECOND", "SWITCHED", "MORE") if word.encode() in data]}


with ThreadPoolExecutor(GIVEN.get("at_once", 6)) as pool:
    found = dict(zip(GIVEN["names"], pool.map(lambda name: ask("/raw?name=" + quote(name)), GIVEN["names"])))
found["an honest one after all that"] = ask("/")
print("RESULT" + json.dumps(found))
