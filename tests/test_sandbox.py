# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""How the sandbox is started and watched, with a stand-in for Docker."""

import subprocess
import sys
import threading

import pytest

from red_totems import containers, sandbox
from red_totems.containers import LOCKED_DOWN
from red_totems.errors import Refused
from red_totems.sandbox import COMMANDS, KEEPER, Box

CERTIFICATE = "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n"


@pytest.fixture
def made(tmp_path, monkeypatch):
    class Made(Box):
        written, state, proxy_state, processes = CERTIFICATE.strip(), "running", "running", True

        def __init__(self):
            super().__init__(tmp_path, b"{}", "", 60)
            self._sandbox_image, self.calls, self.ends, self.over = "image", [], [], threading.Event()

        def _start_proxy(self, on_event, on_end):
            self._ca = CERTIFICATE
            return "192.0.2.7"

    box = Made()

    def docker(*arguments, stdin=None):
        box.calls.append((arguments, stdin))
        if arguments[0] == "inspect":
            state = box.proxy_state if arguments[-1] == f"{box.name}-proxy" else box.state
            if not state:
                raise Refused("docker_failed", "no such object")
            return state
        if arguments == ("top", f"{box.name}-proxy") and not box.processes:
            raise Refused("docker_failed", "is not running")
        return {"run": "the-id", "exec": box.written}.get(arguments[0], "")

    def wait(command, **options):
        assert command == ["docker", "wait", "the-id"]
        box.over.wait(10)
    monkeypatch.setattr(sandbox, "docker", docker)
    monkeypatch.setattr(sandbox.subprocess, "run", wait)
    yield box
    box.over.set()


def test_the_main_process_and_ca_belong_to_another_user_and_nothing_of_the_machine_is_in_it(made):
    made.start(lambda *event: None, made.ends.append)
    [run] = [arguments for arguments, _ in made.calls if arguments[0] == "run"]
    assert run[run.index("--user") + 1] == KEEPER != COMMANDS and "0" not in KEEPER.split(":")
    assert "--mount" not in run and "--volume" not in run and "--cap-add" not in run
    assert "".join(LOCKED_DOWN) in "".join(run)  # every limit, as for the other containers
    user, group = KEEPER.split(":")
    assert f"/ca:size=64k,mode=755,uid={user},gid={group}" in run


def test_the_certificate_is_there_before_the_first_command_can_run(made):
    made.start(lambda *event: None, made.ends.append)
    arguments, given = made.calls[-1]
    assert arguments[0] == "exec" and arguments[arguments.index("--user") + 1] == KEEPER and given == CERTIFICATE.encode()


@pytest.mark.parametrize("written", ["", CERTIFICATE[:40]])
def test_a_certificate_that_did_not_arrive_whole_ends_the_run_before_it_begins(made, written):
    made.written = written
    with pytest.raises(Refused, match="certificate") as refused:
        made.start(lambda *event: None, made.ends.append)
    assert refused.value.reason == "sandbox_failed"


@pytest.mark.parametrize("state, alive", [("running", True), ("paused", False), ("exited", False), ("", False)])
def test_docker_and_not_the_command_says_whether_the_sandbox_is_there(made, monkeypatch, state, alive):
    made.start(lambda *event: None, made.ends.append)
    made.state, seen, real = state, [], subprocess.Popen

    def popen(command, **options):
        seen.append(command)
        return real([sys.executable, "-c", "print('No such container')"], **options)
    monkeypatch.setattr(sandbox.subprocess, "Popen", popen)
    result = made.run("a command")
    assert result.alive == alive and made.ends == ([] if alive else ["sandbox_stopped"]) and b"No such container" in result.output
    assert seen == [["docker", "exec", "--user", COMMANDS, "the-id", "sh", "-c", "a command"]]


@pytest.mark.parametrize("state, processes, alive", [
    ("running", True, True), ("running", False, False), ("paused", True, False), ("removing", True, False), ("", True, False)])
def test_docker_says_whether_the_proxy_is_there_even_if_its_state_is_late(made, state, processes, alive):
    made.start(lambda *event: None, made.ends.append)
    made.proxy_state, made.processes = state, processes
    assert made.gone() == ("" if alive else "proxy_stopped")
    made.state = "exited"
    assert made.gone() == "sandbox_stopped"


def test_the_end_of_the_sandbox_is_noticed_without_a_command(made):
    heard = threading.Event()
    made.start(lambda *event: None, lambda reason: (made.ends.append(reason), heard.set()))
    assert made.ends == []
    made.over.set()
    assert heard.wait(10) and made.ends == ["sandbox_stopped"]


def test_a_docker_command_that_fails_without_a_word_leaves_its_exit_code(monkeypatch):
    """Such as `docker exec` when its container is removed meanwhile: what ran in it was killed, and nobody says so."""
    monkeypatch.setattr(containers.subprocess, "run", lambda *_, **__: subprocess.CompletedProcess([], 137, b"", b""))
    with pytest.raises(Refused, match="docker exec: exit code 137"):
        containers.docker("exec", "a-container", "true")
