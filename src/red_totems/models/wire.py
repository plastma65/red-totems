# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""One HTTP call for the clients that need no SDK: no proxy settings and no redirects, because both could take the
client's data elsewhere. Standard library only.
"""

from __future__ import annotations

import json
import socket
import ssl
from collections.abc import Mapping
from http.client import HTTPConnection, HTTPMessage
from typing import Any

MAX_ANSWER = 4 << 20


class Unreachable(OSError):
    """No connection, so nothing was sent."""


class Wire:
    def __init__(self, host: str, port: int, tls: bool, address: str | None = None) -> None:
        self._host, self._port, self._address = host, port, address or host
        self._tls = ssl.create_default_context() if tls else None
        self._socket: socket.socket | None = None

    def call(self, method: str, path: str, body: Any, seconds: float,
             headers: Mapping[str, str] | None = None) -> tuple[int, HTTPMessage, bytes]:
        """The status, the headers and the body. Raises OSError, HTTPException, or ValueError if the answer is too long."""
        connection = HTTPConnection(self._host, self._port)
        try:
            link = socket.create_connection((self._address, self._port), timeout=min(seconds, 10))
        except OSError as error:
            raise Unreachable(type(error).__name__) from error
        try:
            if self._tls:
                try:
                    link = self._tls.wrap_socket(link, server_hostname=self._host)
                except OSError as error:
                    raise Unreachable(type(error).__name__) from error
            link.settimeout(seconds)
            connection.sock = self._socket = link
            connection.request(method, path, None if body is None else json.dumps(body).encode(),
                               {"Content-Type": "application/json", **(headers or {})})
            response = connection.getresponse()
            data = response.read(MAX_ANSWER + 1)
            if len(data) > MAX_ANSWER:
                raise ValueError("the answer is too long")
            return response.status, response.headers, data
        finally:
            self._socket = None
            link.close()

    def cancel(self) -> None:
        if link := self._socket:
            try:
                link.shutdown(socket.SHUT_RDWR)  # tells the server to stop working on it
            except OSError:
                pass


def pause(header: str | None) -> float:
    """How long to wait before the next try, from a `Retry-After` header."""
    try:
        seconds = float(header or 2)
    except ValueError:
        return 2.0
    return min(max(seconds, 1), 60) if seconds == seconds else 2.0  # not a number is not equal to itself
