# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A file with one JSON object per line. Its hash goes into the audit log, so a later change shows."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


class Lines:
    def __init__(self, path: Path) -> None:
        self._file = open(path, "ab")
        self._hash = hashlib.sha256()

    def add(self, **entry: Any) -> None:
        line = json.dumps(entry).encode("ascii") + b"\n"
        self._hash.update(line)
        self._file.write(line)
        self._file.flush()

    def close(self) -> str:
        self._file.close()
        return self._hash.hexdigest()
