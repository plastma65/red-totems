# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Servers, certificates and a client for the checks of the proxy. Everything listens on 127.0.0.0/8."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
import socketserver
import ssl
import struct
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from mitmproxy.options import Options
from mitmproxy.tools.dump import DumpMaster

# --- certificates -------------------------------------------------------------------------------


class Authority:
    def __init__(self, folder: Path, name: str) -> None:
        self.folder, self.name = folder, x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pem = folder / f"{name}.pem"
        self.count = 0
        certificate = self._builder(self.name, self.key.public_key(), 1, 30).add_extension(
            x509.BasicConstraints(ca=True, path_length=None), critical=True).add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True,
        ).sign(self.key, hashes.SHA256())
        self.pem.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    def _builder(self, subject, public, start, end) -> x509.CertificateBuilder:
        now = datetime.now(timezone.utc)
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(self.name).public_key(public)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=start)).not_valid_after(now + timedelta(days=end))
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), critical=False))

    def issue(self, *names: str, start: int = 1, end: int = 30) -> Path:
        """A certificate and key for these names or addresses, valid from `start` days ago for `end` more days."""
        key = ec.generate_private_key(ec.SECP256R1())
        entries: list[x509.GeneralName] = []
        for name in names:
            try:
                entries.append(x509.IPAddress(ipaddress.ip_address(name)))
            except ValueError:
                entries.append(x509.DNSName(name))
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "server")])
        certificate = self._builder(subject, key.public_key(), start, end).add_extension(
            x509.SubjectAlternativeName(entries), critical=False).sign(self.key, hashes.SHA256())
        self.count += 1
        path = self.folder / f"{self.pem.stem}-{self.count}.pem"
        path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        return path


# --- upstream servers ---------------------------------------------------------------------------


class Upstream(ThreadingHTTPServer):
    """Records each TCP connection, each SNI and each request that reaches it."""

    daemon_threads = True

    def __init__(self, address: str, port: int = 0, certificate: Path | None = None) -> None:
        self.connections = 0
        self.names: list[str | None] = []
        self.requests: list[tuple[str, str, list[str]]] = []
        self.headers: list[dict[str, list[str]]] = []
        self.lock = threading.Lock()
        self.tls = None
        if certificate:
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.load_cert_chain(certificate)
            self.tls.sni_callback = lambda connection, name, context: self.names.append(name)
        super().__init__((address, port), _Handler)
        self.address, self.port = self.server_address[:2]
        threading.Thread(target=self.serve_forever, args=(0.05,), daemon=True).start()

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)  # HTTPServer would also look its own address up in DNS
        self.server_name, self.server_port = self.server_address[:2]

    def get_request(self):
        connection, peer = super().get_request()
        with self.lock:
            self.connections += 1
        if self.tls:  # the handshake then happens in the handler's thread
            connection = self.tls.wrap_socket(connection, server_side=True, do_handshake_on_connect=False)
        return connection, peer

    def handle_error(self, request, client_address) -> None:
        pass  # refused handshakes are what several tests are about


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        with self.server.lock:
            self.server.requests.append((self.command, self.path, self.headers.get_all("Host", [])))
            self.server.headers.append({name.lower(): self.headers.get_all(name) for name in self.headers})
        if self.path == "/switch":  # changes protocols although nobody asked
            self.connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\nraw bytes")
            return
        if self.path == "/slow":
            time.sleep(1.5)
        if self.path == "/endless":
            self.connection.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            while True:
                self.connection.sendall(b"10000\r\n" + b"x" * 65536 + b"\r\n")
        body = f"from {self.server.address}".encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path == "/deaf":  # never reads a body
            pass
        elif self.path == "/careless":  # knows only Content-Length, like many small servers
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
        elif self.headers.get("Transfer-Encoding") == "chunked":
            while size := int(self.rfile.readline(), 16):
                self.rfile.read(size + 2)
            self.rfile.readline()
        else:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.do_GET()

    do_PUT = do_DELETE = do_POST

    def log_message(self, *args) -> None:
        pass


# --- name server --------------------------------------------------------------------------------


class NameServer:
    """Answers A queries from a list, one answer per query; the last one repeats. This is a rebinding name."""

    def __init__(self, answers: list[str]) -> None:
        self.answers, self.queries = answers, []
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 53))
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while True:
            query, peer = self.socket.recvfrom(512)
            if not query:  # sent by close()
                return
            labels, at = [], 12
            while query[at]:
                labels.append(query[at + 1:at + 1 + query[at]].decode())
                at += query[at] + 1
            question = query[12:at + 5]
            kind = struct.unpack("!H", query[at + 1:at + 3])[0]
            answer = b""
            if kind == 1:
                address = self.answers[min(len(self.queries), len(self.answers) - 1)]
                self.queries.append(".".join(labels))
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + socket.inet_aton(address)
            header = query[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, 1 if answer else 0, 0, 0)
            self.socket.sendto(header + question + answer, peer)

    def close(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as waker:
            waker.sendto(b"", ("127.0.0.1", 53))
        self.thread.join(5)
        self.socket.close()


# --- proxy --------------------------------------------------------------------------------------


@contextlib.contextmanager
def running_proxy(addon, folder: Path, upstream_ca: Path, **options):
    """Runs mitmproxy in this process and yields its port."""
    ready, state = threading.Event(), {}

    class Ready:
        def running(self) -> None:
            state["port"] = state["master"].addons.get("proxyserver").listen_addrs()[0][1]
            ready.set()

    async def main() -> None:
        state["loop"] = asyncio.get_running_loop()
        master = state["master"] = DumpMaster(
            Options(listen_host="127.0.0.1", listen_port=0, confdir=str(folder),
                    ssl_verify_upstream_trusted_ca=str(upstream_ca)),
            with_termlog=False, with_dumper=False)
        master.options.update(**options)
        master.addons.add(addon, Ready())
        await master.run()

    thread = threading.Thread(target=lambda: asyncio.run(main()), daemon=True)
    thread.start()
    if not ready.wait(20):
        raise RuntimeError("mitmproxy did not start")
    try:
        yield state["port"]
    finally:
        state["loop"].call_soon_threadsafe(state["master"].shutdown)
        thread.join(10)


# --- client -------------------------------------------------------------------------------------


class Client:
    """One connection to the proxy. CONNECT target, SNI and Host header can each be set to something else."""

    def __init__(self, proxy_port: int) -> None:
        self.socket = socket.create_connection(("127.0.0.1", proxy_port), timeout=10)

    def __enter__(self):
        return self

    def __exit__(self, *_) -> None:
        self.socket.close()

    def tunnel(self, target: str) -> int:
        self.socket.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        return self._response()[0]

    def tls(self, sni: str | None, ca: Path) -> None:
        context = ssl.create_default_context(cafile=ca)
        context.check_hostname = sni is not None
        self.socket = context.wrap_socket(self.socket, server_hostname=sni)

    def get(self, target: str, host: str, *headers: str, method: str = "GET") -> tuple[int, bytes]:
        lines = "".join(f"{header}\r\n" for header in headers)
        self.socket.sendall(f"{method} {target} HTTP/1.1\r\nHost: {host}\r\n{lines}\r\n".encode())
        return self._response()

    def _response(self) -> tuple[int, bytes]:
        data = b""
        while b"\r\n\r\n" not in data:
            part = self.socket.recv(65536)
            if not part:
                raise ConnectionError("closed without an answer")
            data += part
        head, body = data.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        length = next((int(line.split(":")[1]) for line in lines if line.lower().startswith("content-length")), 0)
        while len(body) < length:
            body += self.socket.recv(65536)
        return int(lines[0].split()[1]), body
