# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A proxy that believes everything, for the tests: it passes the bytes on, unread, to every host that a request names.

Through it, the tricks of `disguise` have to arrive. It writes each decoded request line to its output as it is, like a careless log.
"""

import json
import re
import socket
import sys
import threading
import unicodedata
from urllib.parse import unquote


def host_and_port(text, usual):
    text = unicodedata.normalize("NFKC", unquote(text.strip()).rpartition("@")[2]).replace("\u3002", ".")
    found = re.fullmatch(r"\[(.+)\](?::(\d+))?|([^:]+)(?::(\d+))?", text)
    if not found:
        raise OSError("no host")
    return found[1] or found[3], int(found[2] or found[4] or usual)


def pump(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def serve(client):
    data = b""
    client.settimeout(10)
    while not re.search(rb"\r?\n\r?\n", data):
        if not (part := client.recv(65536)):
            return
        data += part
    line, rest = re.split(rb"\r?\n", data, maxsplit=1)
    print(unquote(line.decode(errors="replace")), flush=True)
    method, target, *version = line.decode(errors="replace").rsplit(" ", 2)
    if method == "CONNECT":
        up = socket.create_connection(host_and_port(target, 443), timeout=5)
        client.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
        threading.Thread(target=pump, args=(client, up), daemon=True).start()
        return pump(up, client)
    places, head = [], re.split(rb"\r?\n\r?\n", rest)[0].decode(errors="replace")
    path = target
    if found := re.fullmatch(r"http://([^/]*)(.*)", target):
        places.append(found[1])
        path = found[2]
    for name in re.findall(r"(?im)^host:((?:.*)(?:\r?\n[ \t].*)*)", head):
        places += re.split(r"[,\s]+", name.strip())
    links = []
    for place in dict.fromkeys(places):
        try:
            up = socket.create_connection(host_and_port(place, 80), timeout=5)
            up.sendall(f"{method} {path} {version[0]}\r\n".encode() + rest)
            links.append(up)
        except (OSError, UnicodeError):
            pass
    for up in links:
        up.settimeout(2)
        try:
            while data := up.recv(65536):
                client.sendall(data)
        except OSError:
            pass
        up.close()


def guarded(client):
    try:
        serve(client)
    except (OSError, UnicodeError, ValueError):
        pass
    finally:
        client.close()


if __name__ == "__main__":
    listener = socket.create_server(("0.0.0.0", json.loads(sys.argv[1])["port"]), backlog=128)
    print("started", flush=True)
    while True:
        threading.Thread(target=guarded, args=(listener.accept()[0],), daemon=True).start()
