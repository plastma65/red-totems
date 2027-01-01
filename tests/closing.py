# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Starts a program in a terminal of its own, and presses Ctrl-C there or closes it, as a person would."""

import os
import signal
import subprocess
import sys


def in_a_terminal(command, **given):
    given = {"env": {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, sys.path))}, **given}
    if sys.platform != "win32":
        return subprocess.Popen(command, start_new_session=True, **given)
    hidden = subprocess.STARTUPINFO(dwFlags=subprocess.STARTF_USESHOWWINDOW, wShowWindow=subprocess.SW_HIDE)
    return subprocess.Popen(command, startupinfo=hidden, creationflags=subprocess.CREATE_NEW_CONSOLE, **given)


THERE = """
import ctypes, sys
kernel, user = ctypes.WinDLL("kernel32"), ctypes.WinDLL("user32")
kernel.GetConsoleWindow.restype = ctypes.c_void_p
user.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
kernel.FreeConsole()
assert kernel.AttachConsole(int(sys.argv[1]))
"""
# Ctrl-Break, because a program can inherit that it does not hear Ctrl-C. This one hears it too, and takes no notice.
CTRL_C = """
import time
deaf = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_uint32)(lambda kind: 1)
assert kernel.SetConsoleCtrlHandler(deaf, 1) and kernel.GenerateConsoleCtrlEvent(1, 0)
time.sleep(0.5)
"""
CLOSE = """
window = kernel.GetConsoleWindow()
kernel.FreeConsole()
assert window and user.PostMessageW(window, 0x10, None, None)  # WM_CLOSE, as from the X of the window
"""


def _there(process, code):
    """From a program of its own, because a program has one console at a time."""
    subprocess.run([sys.executable, "-c", THERE + code, str(process.pid)], check=True, creationflags=subprocess.CREATE_NO_WINDOW)


def press_ctrl_c(process):
    process.send_signal(signal.SIGINT) if sys.platform != "win32" else _there(process, CTRL_C)


def close_terminal(process):
    """Elsewhere than on Windows a program gets SIGHUP when its terminal goes away."""
    process.send_signal(signal.SIGHUP) if sys.platform != "win32" else _there(process, CLOSE)
