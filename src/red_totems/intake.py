# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""How much the proxy takes in, so that neither the sandbox nor a target can use up its memory.

Counted is what arrives on a connection from the sandbox and on the one that the proxy opened for it, until both are gone.
That is more than what is kept, wherever in the proxy it is kept. Whoever asks for more than there is gets nothing, and
nobody loses what they already have.

    CONNECTIONS * SMALL + LARGE_AT_ONCE * 2 * LONGEST

is then the most that can be held at once. What the kernel holds before the proxy has read it, or after it has written it, comes
on top of that. It counts as the container's memory too, so `BUFFERS` limits it. What all this comes to in memory was measured:
docs/specification.md, section 10.6.
None of these is a setting of the harness.
"""

from __future__ import annotations

import gc
from dataclasses import dataclass, field
from pathlib import Path

KB, MB = 1 << 10, 1 << 20
CONNECTIONS = 128  # open at once
SMALL = 256 * KB  # what every connection may bring, in both directions together
LARGE_AT_ONCE = 4  # so many connections may bring more than that
LONGEST = 11 * MB  # in one direction: a body of 10 MB, and what it is wrapped in
SMALLEST = KB  # what one read counts at least, because each is kept as an object of its own
HEAD = 64 * KB  # a request line or status line with its headers; also the trailers, or one line between two chunks
LINES = 500  # in a head

# For each connection, in bytes: least, at first, most. Settings of the container's own network, so they hold for every connection
# from its first byte, on both sides of the proxy. The kernel's own limit can be 32 MB for one direction of one connection.
BUFFERS = {"tcp_rmem": (4 * KB, 64 * KB, 128 * KB), "tcp_wmem": (4 * KB, 16 * KB, 64 * KB)}

REQUEST, ANSWER = "request", "answer"


def check_buffers(settings: Path = Path("/proc/sys/net/ipv4")) -> None:
    """Raises unless the limits on the kernel's buffers are in force here."""
    for name, (_, _, most) in BUFFERS.items():
        found = (settings / name).read_text(encoding="ascii").split()
        if len(found) != 3 or not 0 < int(found[2]) <= most:
            raise RuntimeError(f"no limit on the buffers of connections: {name} is {' '.join(found)}")


@dataclass
class _Share:
    got: dict[str, int] = field(default_factory=lambda: {REQUEST: 0, ANSWER: 0})
    refused: dict[str, str] = field(default_factory=dict)
    large: bool = False
    users: int = 1  # whatever still refers to what has arrived


class Intake:
    """`client` is the id of a connection from the sandbox. Every refusal is a reason for the log; empty means yes."""

    def __init__(self) -> None:
        self._shares: dict[str, _Share] = {}
        self._large = 0
        self.counted: set[str] = set()  # connections whose reads come through here
        self.limited: set[str] = set()  # connections whose heads have a limit

    def enter(self, client: str) -> str:
        if len(self._shares) >= CONNECTIONS:
            return "too_many_connections"
        self._shares[client] = _Share()
        return ""

    def take(self, client: str, part: str, size: int) -> str:
        """Counts what has arrived. After a refusal nothing more is read."""
        share = self._shares.get(client)
        if share is None:
            return "not_counted"
        if part in share.refused:
            return share.refused[part]
        share.got[part] += max(size, SMALLEST)
        if share.got[part] > LONGEST:
            self.refuse(client, part, "too_many_bytes")
        elif sum(share.got.values()) > SMALL and not self._enlarge(share):
            self.refuse(client, part, "memory_full")
        return self.refused(client, part)

    def expect(self, client: str, size: int) -> str:
        """Before a body of this size arrives, so that its sender can still be told."""
        share = self._shares.get(client)
        if share is None:
            return "not_counted"
        return "" if HEAD + size <= SMALL or self._enlarge(share) else "memory_full"

    def _enlarge(self, share: _Share) -> bool:
        if not share.large and self._large < LARGE_AT_ONCE:
            share.large = True
            self._large += 1
        return share.large

    def refuse(self, client: str, part: str, reason: str) -> None:
        """The first reason counts."""
        if share := self._shares.get(client):
            share.refused.setdefault(part, reason)

    def refused(self, client: str, part: str) -> str:
        share = self._shares.get(client)
        return share.refused.get(part, "") if share else ""

    def join(self, client: str) -> None:
        if share := self._shares.get(client):
            share.users += 1

    def leave(self, client: str) -> None:
        """Its room is free again only when its memory is: once the last one has left."""
        share = self._shares.get(client)
        if share is None:
            return
        share.users -= 1
        if not share.users:
            if share.large:
                gc.collect()  # a connection and its parsers refer to each other
                self._large -= 1
            del self._shares[client]
