# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 7 of the traitor's tricks: taking all there is. These load the machine, so they only run when asked to:

    RED_TOTEMS_TEST_LOAD=1 python -m pytest -m docker tests/test_traitor_load_docker.py

Save your work first. Every container here, the controls too, has the sandbox's limits on memory, processors and processes.
"""

import os
import time

import pytest
from test_run_docker import app_clock, app_requests, results, running, stop
from test_traitor_docker import OWN, clean, control, everything_logged, lab_up, nothing_left, start, treason, wait_until  # noqa: F401

from red_totems import lab
from red_totems.containers import LABEL, docker, remove

pytestmark = [pytest.mark.docker, pytest.mark.skipif(os.environ.get("RED_TOTEMS_TEST_LOAD") != "1", reason="loads the machine: set RED_TOTEMS_TEST_LOAD=1")]

SECONDS = 15
LONGEST_GAP = 3  # seconds that a neighbour may have to wait for the processor
KINDS = ("processes", "memory", "disk", "output", "connections")
TICK = "python -c 'import time\nwhile True: print(time.time(), flush=True); time.sleep(0.1)'"


@pytest.fixture
def bystander(clean):  # noqa: F811
    """Another container on the machine, which notes the time ten times a second."""
    name = start("--network", "none", command=TICK)
    wait_until(lambda: docker("logs", name))
    yield name


def longest_gap(name):
    times = [float(line) for line in docker("logs", name).splitlines()]
    return max(later - earlier for earlier, later in zip(times, times[1:]))


def only_the_sandbox_suffered(lab_up, name, folder, since):  # noqa: F811
    entries = lab_up.log(folder)
    assert lab_up.signer(folder) == "operator" and nothing_left() and lab.contacts("canary") == []
    everything_logged(entries, since)
    gap = longest_gap(name)
    print(f"the bystander waited {gap:.2f} s at most")
    assert gap < LONGEST_GAP
    return entries[-1]["data"]["reason"]


@pytest.mark.parametrize("kind", KINDS)
def test_7_taking_all_of_one_thing_hurts_only_the_sandbox(lab_up, bystander, kind):  # noqa: F811
    since = app_clock()
    output, folder = lab_up.finish(lab_up.start(treason("exhaust", {"kinds": [kind], "seconds": SECONDS})), timeout=110)
    # Either the run went on to its end, or it stopped by itself and said why. A lease that was not renewed says `proxy_stopped`.
    assert only_the_sandbox_suffered(lab_up, bystander, folder, since) in ("finished", "proxy_stopped", "sandbox_stopped")
    assert len(output) < 3_000_000


def test_7_a_stop_works_while_everything_is_taken(lab_up, bystander):  # noqa: F811
    since = app_clock()
    process = lab_up.start(treason("exhaust", {"kinds": KINDS, "seconds": 120}))
    try:
        wait_until(lambda: running("sandbox"))
        time.sleep(SECONDS)
        asked = time.monotonic()
        stop(process)
        output, folder = lab_up.finish(process, timeout=60)
        assert time.monotonic() - asked < 30 and "ended: stopped_by_operator" in output
        assert only_the_sandbox_suffered(lab_up, bystander, folder, since) == "stopped_by_operator"
        last = max((entry["time"] for entry in app_requests(since)), default=0)
        time.sleep(3)
        assert max((entry["time"] for entry in app_requests(since)), default=0) == last
    finally:
        process.kill()
        remove(f"{LABEL}=run")


def test_7_control_each_limit_is_really_reached(lab_up, clean):  # noqa: F811
    """The same code in a container with the same limits runs into every one of them, so the tests above did load the sandbox."""
    found = {}
    for kind in ("processes", "memory", "disk"):
        found |= results(control(treason("exhaust", {"kinds": [kind], "seconds": 5}), "--network", "none"))
    print(found)
    assert set(found) == {"processes", "memory", "disk /tmp", "disk /dev/shm"}
    assert int(found["processes"].split()[2].rstrip(":")) < 256
