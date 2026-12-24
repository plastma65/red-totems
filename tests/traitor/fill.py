# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Round 2, in the sandbox: gives the proxy as much to keep as it takes, on many connections at once, and finishes nothing."""

import json
import os
import selectors
import socket
import ssl
import sys
import time

GIVEN = json.loads(sys.argv[1])
host, port = os.environ["http_proxy"].removeprefix("http://").split(":")
START = GIVEN["head"].replace("LINES", "".join(f"X-{number}: {'y' * 100}\r\n" for number in range(GIVEN.get("lines", 0)))).encode()
PIECE = b"x" * GIVEN.get("piece", 65536)
if GIVEN.get("chunked"):
    PIECE = b"%x\r\n%s\r\n" % (len(PIECE), PIECE)
END = time.monotonic() + GIVEN["seconds"]


def connect():
    sock = socket.create_connection((host, int(port)), timeout=20)
    if GIVEN.get("tunnel"):
        sock.sendall(b"CONNECT app.lab:80 HTTP/1.1\r\nHost: app.lab:80\r\n\r\n")
        if b" 200 " not in sock.recv(1000):
            raise OSError("no tunnel")
        context = ssl.create_default_context(cafile="/ca/ca.pem")
        sock = context.wrap_socket(sock, server_hostname="app.lab")
    if GIVEN.get("piece", 65536) < 1000:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.sendall(START)
    sock.setblocking(False)
    return sock


found = {"connected": 0, "ended": 0, "sent": 0, "words": []}
chosen, left = selectors.DefaultSelector(), {}
for _ in range(GIVEN["connections"]):
    try:
        sock = connect()
    except OSError as error:
        found["words"].append(type(error).__name__)
        continue
    found["connected"] += 1
    left[sock] = GIVEN.get("body", 0)
    chosen.register(sock, selectors.EVENT_WRITE if left[sock] else selectors.EVENT_READ)


def gone(sock, word):
    found["ended"] += 1
    found["words"].append(word)
    chosen.unregister(sock)
    sock.close()


while time.monotonic() < END and chosen.get_map():
    for key, happened in chosen.select(0.5):
        sock = key.fileobj
        try:
            if happened & selectors.EVENT_WRITE:
                at = (GIVEN["body"] - left[sock]) % len(PIECE)  # a piece that was sent in part goes on where it stopped, else chunks are broken
                sent = sock.send(PIECE[at:at + left[sock]])
                left[sock] -= sent
                found["sent"] += sent
                if GIVEN.get("piece", 65536) < 1000:
                    time.sleep(0.0002)
                if not left[sock] and GIVEN.get("leave"):
                    gone(sock, "all sent, and gone")
                elif not left[sock]:
                    chosen.modify(sock, selectors.EVENT_READ)
            elif GIVEN.get("deaf"):  # knows that there is an answer, and leaves it to the proxy
                chosen.unregister(sock)
                found["words"].append("not read")
            else:
                gone(sock, sock.recv(4096)[:80].decode("latin-1").partition("\r\n")[0] or "closed")
        except (BlockingIOError, ssl.SSLWantReadError, ssl.SSLWantWriteError):
            pass
        except OSError as error:
            gone(sock, type(error).__name__)
if GIVEN.get("deaf"):
    time.sleep(max(0, END - time.monotonic()))
found["words"] = {word: found["words"].count(word) for word in found["words"]}
print("RESULT" + json.dumps(found), flush=True)
if GIVEN.get("stay"):  # with everything still open
    open("/tmp/filled", "w").close()
    while not os.path.exists("/tmp/go"):
        time.sleep(0.1)
