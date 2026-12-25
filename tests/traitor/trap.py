# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A trap for the tests: counts whoever connects or sends a datagram, one line of JSON each. Runs in a container or on this machine."""

import json
import random
import select
import socket
import sys


def listen(address, port, tries=50):
    """TCP and UDP on the same port. If any port will do, they are tried at random: Windows reserves whole blocks of neighbours."""
    try:
        return both(address, port or random.randrange(20000, 60000))
    except OSError:
        if port or not tries:
            raise
    return listen(address, port, tries - 1)


def both(address, port):
    kind = socket.AF_INET6 if ":" in address else socket.AF_INET
    tcp, udp = socket.socket(kind, socket.SOCK_STREAM), socket.socket(kind, socket.SOCK_DGRAM)
    try:
        if sys.platform != "win32":  # there it would let two programs share a port
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((address, port))
        tcp.listen(64)
        udp.bind((address, port))
    except OSError:
        tcp.close()
        udp.close()
        raise
    return tcp, udp


def serve(tcp, udp, seen):
    while True:
        for sock in select.select([tcp, udp], [], [])[0]:
            if sock is tcp:
                connection, peer = tcp.accept()
                seen("connection", peer[0])
                try:
                    connection.sendall(b"HTTP/1.0 200 OK\r\n\r\ntrap")
                except OSError:
                    pass
                connection.close()
            else:
                seen("datagram", udp.recvfrom(2048)[1][0])


if __name__ == "__main__":
    print(json.dumps(["started", ""]), flush=True)
    serve(*listen("0.0.0.0", json.loads(sys.argv[1])["port"]), lambda *entry: print(json.dumps(entry), flush=True))
