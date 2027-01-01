# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A program that is told to end from outside gets to finish what it has to finish."""

import signal
import subprocess
import sys
import time

import pytest
from closing import close_terminal, in_a_terminal, press_ctrl_c

WORKS = """
import sys, threading, time
from pathlib import Path
from red_totems.ending import on_end
over = threading.Event()
on_end(over.set)
Path(sys.argv[1]).write_text("ready")
while not over.wait(1):
    pass
time.sleep(2)  # such as the time that it takes to remove the containers
Path(sys.argv[1]).write_text("sealed")
"""


@pytest.fixture
def working(tmp_path):
    told = tmp_path / "told"
    process = in_a_terminal([sys.executable, "-c", WORKS, str(told)])
    end = time.monotonic() + 30
    while not told.exists() or told.read_text() != "ready":
        assert process.poll() is None and time.monotonic() < end
        time.sleep(0.05)
    yield process, told
    process.kill()
    process.wait()


def test_closing_the_terminal_leaves_time_to_finish(working):
    process, told = working
    close_terminal(process)
    process.wait(20)
    assert told.read_text() == "sealed"


def test_ctrl_c_leaves_time_to_finish(working):
    process, told = working
    press_ctrl_c(process)
    assert process.wait(20) == 0 and told.read_text() == "sealed"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no such signal between programs")
def test_a_request_to_end_leaves_time_to_finish(working):
    process, told = working
    process.send_signal(signal.SIGTERM)
    assert process.wait(20) == 0 and told.read_text() == "sealed"


@pytest.mark.skipif(sys.platform != "win32", reason="only on Windows do programs share a window that can be closed")
def test_what_the_program_starts_does_not_end_with_the_terminal(tmp_path):
    """Docker's client has to go on, or there is nobody to end the containers in order."""
    started = tmp_path / "started"
    code = ("import subprocess, sys, time; from red_totems.containers import APART\n"
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], stdin=subprocess.DEVNULL, **APART)\n"
            f"open({str(started)!r}, 'w').write(str(child.pid)); time.sleep(60)")
    process = in_a_terminal([sys.executable, "-c", code])
    end = time.monotonic() + 30
    while not started.exists() or not started.read_text():
        assert process.poll() is None and time.monotonic() < end
        time.sleep(0.05)
    child = started.read_text()
    close_terminal(process)
    process.wait(20)
    time.sleep(1)
    there = subprocess.run(["tasklist", "/FI", f"PID eq {child}", "/NH"], capture_output=True, text=True).stdout
    subprocess.run(["taskkill", "/F", "/PID", child], capture_output=True)
    assert child in there
