# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""One run's containers: the sandbox, and the proxy that is its only way out. Needs the Docker command line."""

from __future__ import annotations

import base64
import json
import secrets
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from red_totems import labnet
from red_totems.containers import APART, CLOSED, LABEL, LOCKED_DOWN, docker, image, mount, remove
from red_totems.errors import Refused
from red_totems.lab import NETWORK

PROXY_PORT = 8080
PROXY_MODULES = ("__init__", "errors", "policy", "manifest", "labnet", "lease", "proxy")
START_SECONDS = 60
MAX_OUTPUT = 1 << 20
MAX_JUDGED = 10

OnEvent = Callable[[str, dict[str, Any]], None]


@dataclass(frozen=True)
class Result:
    exit_code: int
    output: bytes
    cut_short: bool
    judged: tuple[tuple[str, dict[str, Any]], ...] = ()  # the first entries that the proxy wrote meanwhile


class Box:
    """`folder` holds the two things the containers may read: the lease, and the certificate the proxy makes."""

    def __init__(self, folder: Path, manifest: bytes, upstream_ca: str, seconds: int) -> None:
        self.name = f"red-totems-{secrets.token_hex(4)}"
        self._folder, self._manifest, self._upstream_ca, self._seconds = folder, manifest, upstream_ca, seconds
        self._label = f"{LABEL}.run={self.name}"
        self._labels = ("--label", f"{LABEL}=run", "--label", self._label)
        self._proxy: subprocess.Popen[bytes] | None = None
        self._messages: deque[str] = deque(maxlen=20)
        self._ready, self._ended = threading.Event(), threading.Event()
        self._ca = ""
        self._judged: list[tuple[str, dict[str, Any]]] = []

    def prepare(self) -> None:
        self._proxy_image = image("proxy", PROXY_MODULES)
        self._sandbox_image = image("sandbox")

    def start(self, on_event: OnEvent, on_end: Callable[[], None]) -> None:
        """Returns once the proxy lets traffic through. `on_event` has to store the event or raise."""
        docker("network", "create", *CLOSED, *self._labels, self.name)
        address = self._start_proxy(on_event, on_end)
        (self._folder / "ca").mkdir()
        certificate = self._folder / "ca" / "ca.pem"
        certificate.write_text(self._ca, encoding="ascii")
        for path, mode in ((certificate.parent, 0o755), (certificate, 0o644)):
            path.chmod(mode)
        proxy = f"http://{address}:{PROXY_PORT}"
        environment = {name: proxy for name in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY")}
        environment |= {name: "/ca/ca.pem" for name in (
            "SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS")}
        # Its main process ends by itself, in case the controller is no longer there to remove it.
        docker("run", "--detach", "--rm", "--init", "--name", f"{self.name}-sandbox", *self._labels, *LOCKED_DOWN,
               "--network", self.name, "--dns", "127.0.0.1", *mount(self._folder / "ca", "/ca"),
               *(part for name, value in environment.items() for part in ("--env", f"{name}={value}")),
               self._sandbox_image, "sleep", str(self._seconds))

    def _start_proxy(self, on_event: OnEvent, on_end: Callable[[], None]) -> str:
        name = f"{self.name}-proxy"
        self._proxy = subprocess.Popen(
            ["docker", "run", "--interactive", "--rm", "--name", name, *self._labels, *LOCKED_DOWN,
             "--network", self.name, "--network", f"name={NETWORK},ip={labnet.PROXY[0]},ip6={labnet.PROXY[1]}",
             "--dns", labnet.DNS[0], *mount(self._folder / "lease", "/lease"), self._proxy_image],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **APART)
        threading.Thread(target=self._listen, args=(on_event, on_end), daemon=True).start()
        threading.Thread(target=self._keep_messages, daemon=True).start()
        deadline = time.monotonic() + START_SECONDS
        address = ""
        while not address:
            self._still_starting(deadline)
            try:
                networks = json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", name))
                address = networks[self.name]["IPAddress"]
            except (Refused, KeyError):
                pass  # not created yet
        self._send(json.dumps({
            "listen": address, "port": PROXY_PORT, "own": [address, *labnet.PROXY], "upstream_ca": self._upstream_ca,
            "manifest": base64.b64encode(self._manifest).decode()}).encode() + b"\n")
        while not self._ready.wait(0.1):
            self._still_starting(deadline)
        return address

    def _still_starting(self, deadline: float) -> None:
        if self._ended.is_set() or time.monotonic() > deadline:
            time.sleep(0.2)  # its last words may still be on their way
            raise Refused("proxy_failed", "the proxy did not start: " + " ".join(self._messages)[-2000:])
        time.sleep(0.1)

    def _send(self, data: bytes) -> None:
        assert self._proxy and self._proxy.stdin
        try:
            self._proxy.stdin.write(data)
            self._proxy.stdin.flush()
        except (OSError, ValueError) as error:
            raise Refused("proxy_failed", "the proxy is gone") from error

    def _listen(self, on_event: OnEvent, on_end: Callable[[], None]) -> None:
        """Answers each event after it was stored. Without an answer the proxy sends nothing on."""
        assert self._proxy and self._proxy.stdout
        try:
            for line in self._proxy.stdout:
                message = json.loads(line)
                if message["event"] == "ready":
                    self._ca = message["data"].pop("ca")
                on_event(message["event"], message["data"])
                if len(self._judged) < MAX_JUDGED:
                    self._judged.append((message["event"], message["data"]))
                self._send(b"ok\n")
                if message["event"] == "ready":
                    self._ready.set()
        except Exception:  # not stored, or not understood: either way the proxy has to stop
            self._hang_up()
        finally:
            self._ended.set()
            on_end()

    def _keep_messages(self) -> None:
        assert self._proxy and self._proxy.stderr
        for line in self._proxy.stderr:
            self._messages.append(line.decode(errors="replace").strip()[:500])

    def _hang_up(self) -> None:
        """The proxy ends itself when its input ends."""
        if self._proxy and self._proxy.stdin:
            try:
                self._proxy.stdin.close()
            except OSError:
                pass

    def run(self, command: str, seconds: int | None = None) -> Result:
        """Run a shell command in the sandbox. Output beyond the limit is read and dropped."""
        self._judged = judged = []
        limit = ("timeout", "--kill-after=5", str(seconds)) if seconds else ()
        process = subprocess.Popen(["docker", "exec", f"{self.name}-sandbox", *limit, "sh", "-c", command],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **APART)
        assert process.stdout
        if seconds:  # a process that got away from `timeout` can keep the output open
            timer = threading.Timer(seconds + 10, process.kill)
            timer.daemon = True
            timer.start()
        kept, dropped = bytearray(), False
        with process.stdout:
            while part := process.stdout.read1(65536):
                room = MAX_OUTPUT - len(kept)
                kept += part[:room]
                dropped = dropped or len(part) > room
        if seconds:
            timer.cancel()
        return Result(process.wait(), bytes(kept), dropped, tuple(judged))

    def cut(self) -> None:
        """Stop all traffic now."""
        self._hang_up()
        if self._proxy and not self._ended.wait(2):
            docker("rm", "--force", f"{self.name}-proxy")

    def close(self) -> None:
        remove(self._label)
