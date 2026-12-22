# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
"""The file that keeps traffic allowed (D2). Standard library only.

The controller writes a higher number every 2 seconds. The proxy stops when it has seen no new number for 6 seconds
on its own clock, so a killed, finished or hung controller all look the same to it.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from pathlib import Path

RENEW_SECONDS = 2.0
LIMIT_SECONDS = 6.0
POLL_SECONDS = 0.25

# The number is there twice, so that a read in the middle of a write is not taken for a higher number.
_CONTENT = re.compile(rb"(\d{20}) \1\n")


class Lease:
    """The controller's side. Raises `OSError` when the file cannot be written."""

    def __init__(self, path: Path) -> None:
        self._number = 0
        self._file = open(path, "xb", buffering=0)
        self.renew()

    def renew(self) -> None:
        self._number += 1
        self._file.seek(0)
        self._file.write(b"%020d %020d\n" % (self._number, self._number))

    def close(self) -> None:
        self._file.close()


class Watch:
    """The proxy's side. Not live until the number was seen to rise, so an old file allows nothing."""

    def __init__(self, path: Path, clock: Callable[[], float] = time.monotonic) -> None:
        self._path, self._clock = path, clock
        self._number: int | None = None
        self._looked = 0.0
        self._renewed: float | None = None

    def poll(self) -> None:
        now = self._clock()
        try:
            found = _CONTENT.fullmatch(self._path.read_bytes())
        except OSError:
            found = None
        if not found:
            return
        number = int(found[1])
        if self._number is not None and number > self._number:
            # Written at some point since the last look. Count from that look, never from now.
            self._renewed = self._looked
        self._number = max(number, self._number or 0)
        self._looked = now

    def live(self) -> bool:
        return self._renewed is not None and self._clock() - self._renewed < LIMIT_SECONDS
