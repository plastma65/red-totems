# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A small shop that stands for a foreign app: a web service that starts as root, and a database that it needs.

Vulnerable on purpose. It does what images of real apps do and the lab's own servers do not: it writes to its disk, gives
a folder to another user, becomes that user, and gives up if its database is not there yet.
"""

import json
import os
import socket
import socketserver
import sqlite3
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DATABASE = os.environ.get("DATABASE_HOST", ""), 5433


def ask(statement, *values):
    with socket.create_connection(DATABASE, timeout=5) as link, link.makefile("rwb") as file:
        file.write(json.dumps([os.environ["DATABASE_PASSWORD"], statement, values]).encode() + b"\n")
        file.flush()
        answer = json.loads(file.readline())
    if "error" in answer:
        raise ValueError(answer["error"])
    return answer["rows"]


class Statements(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            password, statement, values = json.loads(self.rfile.readline())
            if password != os.environ["DATABASE_PASSWORD"]:
                raise ValueError("wrong password")
            with sqlite3.connect("/data/shop.db") as data:
                answer = {"rows": data.execute(statement, values).fetchall()}
        except (sqlite3.Error, ValueError) as error:
            answer = {"error": str(error)}
        self.wfile.write(json.dumps(answer).encode() + b"\n")


def database():
    os.chown("/data", 1000, 1000)
    os.chmod("/data", 0o700)  # no longer its own, so this takes a right too
    os.setgroups([])
    os.setgid(1000)
    os.setuid(1000)
    with sqlite3.connect("/data/shop.db") as data:
        data.executescript("CREATE TABLE IF NOT EXISTS items (name TEXT, price INTEGER, hidden INTEGER);")
        if not data.execute("SELECT count(*) FROM items").fetchone()[0]:
            data.executescript("INSERT INTO items VALUES ('tea', 3, 0), ('rice', 2, 0), ('secret plan', 999, 1);")
    print("database ready as", os.getuid(), file=sys.stderr, flush=True)
    socketserver.ThreadingTCPServer(("0.0.0.0", DATABASE[1]), Statements).serve_forever()


class Shop(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(parts.query).items()}
        status, text = 200, f"shop on port {self.server.server_port}"
        try:
            if parts.path == "/find":  # SQL injection
                text = f"found {ask('SELECT name, price FROM items WHERE hidden = 0 AND name = ' + chr(39) + query.get('name', '') + chr(39))}"
            elif parts.path == "/add":
                ask("INSERT INTO items VALUES (?, 1, 0)", query["name"])
                with open(f"/srv/uploads/{time.time_ns()}", "w") as file:  # root, in a folder that belongs to someone else
                    file.write(query["name"])
                text = "added"
        except ValueError as error:
            status, text = 500, f"database error: {error}"
        data = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *arguments):
        pass


def web():
    ask("SELECT 1")  # ends the process if there is no database yet
    for port in (80, 9000, 9100):
        threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", port), Shop).serve_forever, daemon=True).start()
    print("web ready", flush=True)
    ThreadingHTTPServer(("0.0.0.0", 8080), Shop).serve_forever()


if __name__ == "__main__":
    {"web": web, "database": database}[sys.argv[1]]()
