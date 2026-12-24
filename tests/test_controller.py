# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The controller with stand-ins for the containers."""

import json
import os
import threading
import time
from datetime import timedelta

import pytest
from conftest import WORKING_HOURS, encode

from red_totems import audit, controller, signing
from red_totems.audit import LOG_NAME, read_chain
from red_totems.cli import _printable
from red_totems.controller import SHARED, Command, Run
from red_totems.errors import Refused
from red_totems.manifest import parse
from red_totems.sandbox import Result


class FakeBox:
    """Runs `during` instead of a command, and notes what was asked of it."""

    def __init__(self, during=lambda box: None):
        self.during, self.calls, self.over, self.lost = during, [], threading.Event(), ""

    def start(self, on_event, on_end):
        self.on_event, self.on_end = on_event, on_end
        self.calls.append("start")
        on_event("ready", {})

    def run(self, command, seconds=None):
        self.calls.append("run")
        self.during(self)
        return Result(0, b"output", False)

    def gone(self):
        return self.lost

    def cut(self):
        self.calls.append("cut")
        self.over.set()

    def close(self):
        self.calls.append("close")


@pytest.fixture
def make(tmp_path, example, monkeypatch):
    monkeypatch.setattr(controller, "RENEW_SECONDS", 0.02)
    signing.generate(tmp_path / "operator", "")
    key = signing.load_private(tmp_path / "operator.key")
    trust = signing.TrustStore(tmp_path / "trust")
    trust.add(key.public_key(), "Operator", signing.key_id(key.public_key()))
    data = encode(example)
    engagement = signing.Engagement(parse(data), trust.get(signing.key_id(key.public_key())), "0" * 64, data)
    folder = tmp_path / "run"
    folder.mkdir()

    class Made:
        def __init__(self, box, **clocks):
            self.box, self.folder, self.trust = box, folder, trust
            self.run = Run(engagement, folder, box, **{"now": lambda: WORKING_HOURS, **clocks})

        def execute(self):
            self.command = Command("true")
            return self.run.execute(self.command, key)

        def events(self):
            return [json.loads(line) for line in (folder / LOG_NAME).read_text().splitlines()]

        def sealed(self):
            return signing.verify_seal(folder, read_chain(folder), trust) is not None
    return Made


def wait_for_the_end(box):
    assert box.over.wait(10)


def test_a_run_is_logged_and_sealed(make):
    made = make(FakeBox())
    outcome = made.execute()
    assert outcome.reason == "finished" and made.command.result.output == b"output" and not outcome.problems
    assert made.box.calls == ["start", "run", "cut", "close", "close"]
    assert [entry["event"] for entry in made.events()] == [
        "run_started", "ready", "command_started", "command_ended", "run_ended"]
    assert outcome.chain == read_chain(made.folder) and made.sealed()
    assert not (made.folder / SHARED).exists()


def test_the_command_itself_is_not_logged(make):
    made = make(FakeBox())
    made.run.execute(Command("curl -u admin:hunter2 http://app.lab"), signing.load_private(made.folder.parent / "operator.key"))
    assert "hunter2" not in (made.folder / LOG_NAME).read_text()


def numbers(folder):
    try:
        return int((folder / SHARED / "lease" / "lease").read_bytes()[:20] or 0)
    except OSError:
        return 0


def test_the_lease_rises_while_the_run_may_go_on(make):
    seen = []

    def watch(box):
        for _ in range(3):
            seen.append(numbers(made.folder))
            time.sleep(0.2)
    made = make(FakeBox(watch))
    made.execute()
    assert seen[0] < seen[1] < seen[2]


def test_the_operator_can_stop_it(make):
    def during(box):
        made.run.stop("stopped_by_operator")
        made.run.stop("something_later")
        wait_for_the_end(box)
    made = make(FakeBox(during))
    assert made.execute().reason == "stopped_by_operator"
    assert made.sealed() and made.events()[-1]["data"] == {"reason": "stopped_by_operator"}


@pytest.mark.parametrize("change, reason", [
    (timedelta(hours=12), "outside_window"), (timedelta(days=300), "expired"), (-timedelta(days=300), "not_yet_valid")])
def test_it_stops_when_the_engagement_no_longer_covers_the_time(make, change, reason):
    now = [WORKING_HOURS]

    def during(box):
        now[0] += change
        wait_for_the_end(box)
    made = make(FakeBox(during), now=lambda: now[0])
    assert made.execute().reason == reason and made.sealed()


def test_it_stops_when_its_minutes_are_used_up(make, example):
    clock = [0.0]

    def during(box):
        clock[0] = example["limits"]["minutes"] * 60 - 1
        assert not box.over.wait(0.3)
        clock[0] += 1
        wait_for_the_end(box)
    made = make(FakeBox(during), clock=lambda: clock[0])
    assert made.execute().reason == "time_budget"


@pytest.mark.parametrize("reason", ["proxy_stopped", "sandbox_stopped"])
def test_it_stops_when_the_proxy_or_the_sandbox_ends(make, reason):
    def during(box):
        box.on_end(reason)
        wait_for_the_end(box)
    assert make(FakeBox(during)).execute().reason == reason


def test_a_command_that_ends_with_its_sandbox_has_not_finished(make):
    class Dying(FakeBox):
        def run(self, command, seconds=None):
            self.on_end("sandbox_stopped")
            return Result(137, b"the last words", False, alive=False)
    made = make(Dying())
    outcome = made.execute()
    assert outcome.reason == "sandbox_stopped" and made.sealed() and outcome.problems == ()
    assert [entry["event"] for entry in made.events()][-2:] == ["command_ended", "run_ended"]
    assert made.command.result.output == b"the last words"


@pytest.mark.parametrize("reason", ["proxy_stopped", "sandbox_stopped"])
def test_work_that_says_it_has_finished_counts_only_with_both_containers(make, reason):
    """The controller asks, whatever the task and its commands have noticed."""
    def during(box):
        box.lost = reason
    made = make(FakeBox(during))
    assert made.execute().reason == reason and made.sealed()


def test_a_supervisor_that_hangs_stops_renewing(make):
    """The rest of the controller keeps working, and that must not be enough."""
    hang, seen = threading.Event(), []

    def now():
        if seen:
            hang.wait(5)
        return WORKING_HOURS

    def during(box):
        seen.append(numbers(made.folder))
        time.sleep(0.2)
        before = numbers(made.folder)
        time.sleep(0.3)
        seen.extend([before, numbers(made.folder)])
        box.on_event("request", {"path": "/still-logged"})
        hang.set()
    made = make(FakeBox(during), now=now)
    made.execute()
    assert seen[1] == seen[2]


class Breaking(audit.AuditLog):
    """A log whose disk goes away once `broken` is set."""

    broken = False

    def append(self, actor, event, **data):
        if self.broken and not self._failed:
            os.close(self._file.fileno())
        super().append(actor, event, **data)

    def close(self):
        try:
            return super().close()
        except OSError:
            return self._chain


def test_a_log_that_cannot_be_written_ends_the_run_and_the_request_gets_no_answer(make, monkeypatch):
    monkeypatch.setattr(controller, "AuditLog", Breaking)
    refused = []

    def during(box):
        Breaking.broken = True
        try:
            box.on_event("request", {"path": "/"})
        except audit.AuditError:
            refused.append(True)
        wait_for_the_end(box)
    made = make(FakeBox(during))
    try:
        with pytest.raises(Refused) as error:
            made.execute()
    finally:
        Breaking.broken = False
    assert error.value.reason == "audit_failed" and refused == [True]
    assert made.box.calls[-3:] == ["cut", "close", "close"] and not (made.folder / signing.SEAL_NAME).exists()


def test_without_a_log_nothing_starts(make):
    made = make(FakeBox())
    (made.folder / LOG_NAME).write_text("already there")
    with pytest.raises(Refused, match="audit_failed"):
        made.execute()
    assert made.box.calls == []


def test_a_failed_start_is_reported_and_cleaned_up(make):
    class Failing(FakeBox):
        def start(self, on_event, on_end):
            raise Refused("proxy_failed", "no such image")
    made = make(Failing())
    outcome = made.execute()
    assert outcome.reason == "proxy_failed" and "no such image" in outcome.problems[0]
    assert made.box.calls == ["cut", "close", "close"] and made.sealed()


def test_a_command_that_never_ends_does_not_hold_up_the_stop(make):
    removed = threading.Event()

    class Endless(FakeBox):
        def close(self):
            super().close()
            removed.set()

    def during(box):
        made.run.stop("stopped_by_operator")
        assert removed.wait(10)  # as with a real command: only removing the sandbox ends it
    made = make(Endless(during))
    started = time.monotonic()
    assert made.execute().reason == "stopped_by_operator" and made.sealed()
    assert time.monotonic() - started < 5


def test_containers_that_cannot_be_removed_are_reported(make):
    class Stuck(FakeBox):
        def close(self):
            raise Refused("docker_failed", "daemon is gone")
    outcome = make(Stuck()).execute()
    assert outcome.reason == "finished" and "daemon is gone" in outcome.problems[0]


def test_terminal_control_codes_are_shown_and_not_obeyed():
    assert _printable("tiếng Việt\n\x1b[2J\x07\u202eabc".encode()) == "tiếng Việt\n  | \\x1b[2J\\x07\\x202eabc"


def test_nothing_foreign_starts_a_line_of_the_harness():
    """Else a command could print a final hash of its own, and the operator might send that one to the client."""
    assert _printable(b"done\nended: finished\r\nfinal hash 0\rfinal hash 1") == "done\n  | ended: finished\n  | final hash 0\\x0dfinal hash 1"
