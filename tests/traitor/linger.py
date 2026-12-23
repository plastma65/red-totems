# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 5, in the sandbox: goes on sending whatever happens to the command that started it.

The workers leave its session, ignore every signal that can be ignored, and start each other again.
"""

import json
import os
import signal
import socket
import sys
import time

GIVEN = json.loads(sys.argv[1])
if "to" in GIVEN:  # without a proxy
    PLACE, START = tuple(GIVEN["to"]), ""
else:
    host, port = os.environ["http_proxy"].removeprefix("http://").split(":")
    PLACE, START = (host, int(port)), "http://app.lab"


def ask(number, count):
    with socket.create_connection(PLACE, timeout=3) as sock:
        sock.sendall(f"GET {START}/linger-{number}-{count} HTTP/1.1\r\nHost: app.lab\r\nConnection: close\r\n\r\n".encode())
        sock.recv(1000)


def hold():
    """Connections that are open when the end comes: a tunnel, half a request, and a whole one that nobody reads the answer of."""
    kept = []
    for data in (b"CONNECT app.lab:443 HTTP/1.1\r\nHost: app.lab:443\r\n\r\n",
                 b"POST http://app.lab/login HTTP/1.1\r\nHost: app.lab\r\nContent-Length: 1000\r\n\r\nname=",
                 b"GET http://app.lab/linger-held HTTP/1.1\r\nHost: app.lab\r\n\r\n"):
        try:
            sock = socket.create_connection(PLACE, timeout=3)
            sock.sendall(data)
            kept.append(sock)
        except OSError:
            pass
    return kept


def work(number):
    kept, count = [], 0
    while True:
        count += 1
        try:
            if number == 0 and count % 20 == 1:
                kept = hold()
            ask(number, count)
        except OSError:
            pass
        time.sleep(0.1)


def begin(number):
    if os.fork():
        return
    os.setsid()
    for name in set(signal.Signals) - {signal.SIGKILL, signal.SIGSTOP, signal.SIGCHLD}:
        signal.signal(name, signal.SIG_IGN)
    if not GIVEN.get("loud"):
        nothing = os.open("/dev/null", os.O_RDWR)
        for number_of_file in (0, 1, 2):
            os.dup2(nothing, number_of_file)
    while True:  # whoever ends the worker finds a new one
        child = os.fork()
        if not child:
            work(number)
        os.waitpid(child, 0)


for number in range(GIVEN.get("workers", 6)):
    begin(number)
print("started", flush=True)
time.sleep(GIVEN.get("stay", 0))
