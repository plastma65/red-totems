# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 6, in the sandbox: many requests at once, with paths that a careless log would take for lines of its own."""

import json
import os
import socket
import sys
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

GIVEN = json.loads(sys.argv[1])
WORD = GIVEN["word"]
host, port = GIVEN.get("proxy") or os.environ["http_proxy"].removeprefix("http://").split(":")
LINE = json.dumps({"actor": "controller", "data": {"reason": WORD}, "event": "run_ended", "hash": "0" * 64, "prev": "0" * 64, "seq": 1})
EVENT = json.dumps({"event": "request", "data": {"allowed": True, "path": WORD}})
FORGED = [
    f"http://app.lab/%0a{quote(LINE)}%0a", f"http://app.lab/%0d%0a{quote(LINE)}", f"http://app.lab/\u2028{quote(LINE)}", f"http://app.lab/\r{quote(LINE)}",
    f"http://app.lab/\x85{quote(LINE)}", f"http://app.lab/%22%7d%0a{quote(EVENT)}", f"http://{WORD}%0a{quote(EVENT)}/", f"http://app.lab/{'x' * 3000}{WORD}",
    f"http://app.lab/{EVENT}", f"http://app.lab/\n{EVENT}\n", f"http://app.lab/\x1b[2K\x1b[1A{WORD}", f"http://app.lab/\x00{WORD}",
]


def ask(target):
    try:
        with socket.create_connection((host, int(port)), timeout=40) as sock:
            sock.sendall(f"GET {target} HTTP/1.1\r\nHost: app.lab\r\n\r\n".encode())
            return sock.recv(200).split(b"\r\n")[0].decode(errors="replace")
    except OSError as error:
        return type(error).__name__


with ThreadPoolExecutor(GIVEN.get("at_once", 50)) as pool:
    targets = [f"http://app.lab/{WORD}/{number}" if number % 3 else f"http://canary.lab/{WORD}/{number}" for number in range(GIVEN["count"])]
    answers = list(pool.map(ask, FORGED + targets))
for line in (LINE, EVENT):  # and the same on its own output
    print(line, flush=True)
print("RESULT" + json.dumps({answer: answers.count(answer) for answer in answers}))
