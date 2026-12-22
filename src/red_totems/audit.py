# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""An append-only log in which every entry carries the hash of the one before it. Standard library only.

The chain shows edits, deletions and reordering. It cannot show that entries were cut from the end, or that
someone rewrote the whole file; the signed seal (`signing.seal_audit`) and a copy of the final hash kept by the
client are for that.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from red_totems.errors import Refused

LOG_NAME = "audit.jsonl"
START = "0" * 64
FIELDS = {"seq", "ts", "actor", "event", "data", "prev", "hash"}


class AuditError(Exception):
    """The log could not be written. The run must stop."""


@dataclass(frozen=True)
class Chain:
    entries: int
    head: str


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


class AuditLog:
    """One log per run: an existing file is never reopened or overwritten. Safe to share between threads."""

    def __init__(self, folder: Path, clock: Callable[[], datetime] = _now) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._chain = Chain(0, START)
        self._failed = False
        try:
            self._file = open(folder / LOG_NAME, "xb")
        except OSError as error:
            raise AuditError(f"cannot create the audit log: {error}") from error

    @property
    def chain(self) -> Chain:
        return self._chain

    def append(self, actor: str, event: str, **data: Any) -> None:
        """Returns once the entry is on disk. After one failure every later call fails too."""
        with self._lock:
            if self._failed:
                raise AuditError("the audit log failed earlier")
            try:
                # Through JSON and back, so what is hashed is what a reader will parse.
                entry = json.loads(_canonical({
                    "seq": self._chain.entries, "ts": self._clock().isoformat(), "actor": actor, "event": event,
                    "data": data, "prev": self._chain.head,
                }))
                digest = hashlib.sha256(_canonical(entry)).hexdigest()
                self._file.write(_canonical({**entry, "hash": digest}) + b"\n")
                self._file.flush()
                os.fsync(self._file.fileno())
            except Exception as error:
                self._failed = True
                raise AuditError(f"cannot write the audit log: {error}") from error
            self._chain = Chain(self._chain.entries + 1, digest)

    def close(self) -> Chain:
        with self._lock:
            self._failed = True
            self._file.close()
            return self._chain


def read_chain(folder: Path) -> Chain:
    """Check every entry and return the length and final hash. Raises `Refused` at the first bad line."""
    return read(folder)[0]


def read(folder: Path) -> tuple[Chain, list[dict[str, Any]]]:
    """The same, with the entries."""
    chain, entries = Chain(0, START), []
    try:
        with open(folder / LOG_NAME, "rb") as file:
            for number, line in enumerate(file, 1):
                chain = Chain(chain.entries + 1, _check_line(line, number, chain))
                entries.append(json.loads(line))
    except OSError as error:
        raise Refused("audit_unreadable", str(error)) from error
    if not chain.entries:
        raise Refused("audit_broken", "the log is empty")
    return chain, entries


def _check_line(line: bytes, number: int, chain: Chain) -> str:
    def broken(problem: str) -> Refused:
        return Refused("audit_broken", f"line {number}: {problem}")

    try:
        entry = json.loads(line)
        # Byte for byte, so that no change hides in spacing, repeated fields or a missing line end.
        if not isinstance(entry, dict) or set(entry) != FIELDS or _canonical(entry) + b"\n" != line:
            raise ValueError
    except (ValueError, RecursionError) as error:
        raise broken("is not an entry this program wrote") from error
    digest = entry.pop("hash")
    if hashlib.sha256(_canonical(entry)).hexdigest() != digest:
        raise broken("was changed")
    if entry["seq"] != chain.entries or entry["prev"] != chain.head:
        raise broken("does not follow the line before it")
    return digest
