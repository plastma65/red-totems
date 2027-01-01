# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""What ends a program from outside: Ctrl-C, another stop signal, or a terminal that is closed. Standard library only."""

from __future__ import annotations

import signal
import sys
import threading
from collections.abc import Callable
from typing import Any

CLOSED = (2, 5, 6)  # Windows: the window was closed, the user signs out, the machine shuts down
_kept: list[Any] = []  # Windows calls these, so they must not be thrown away


def on_end(stop: Callable[[], object]) -> None:
    """Call `stop` when the program is told to end. It must be safe to call from a signal handler and from any thread, and more than once."""
    for name in ("SIGINT", "SIGTERM", "SIGBREAK", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), lambda *_: stop())
    if sys.platform == "win32":
        # Windows ends a program as soon as its handler for a closed window returns, and Python's returns at once. This one
        # does not return, so that the program goes on until it ends by itself, or until Windows loses patience after 5 seconds.
        import ctypes

        @ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint32)
        def told(kind: int) -> int:
            if kind in CLOSED:
                stop()
                threading.Event().wait()
            return 0  # for Python's own handler, which hears of Ctrl-C
        _kept.append(told)
        ctypes.WinDLL("kernel32").SetConsoleCtrlHandler(told, 1)
