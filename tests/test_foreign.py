# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""What the description of a foreign app can say, and which commands Docker gets for it. Docker itself is not needed."""

import copy
import itertools
import json
from pathlib import Path

import pytest
from conftest import encode

from red_totems import cli, containers, foreign, lab, labnet
from red_totems.errors import Refused

EXAMPLE = json.loads((Path(__file__).parents[1] / "examples" / "app.example.json").read_text(encoding="utf-8"))
ZEROS = "sha256:" + "0" * 64


def changed(path, value):
    """The example with one field set, or removed if the value is `None`."""
    content = copy.deepcopy(EXAMPLE)
    *way, last = path
    place = content
    for step in way:
        place = place[step]
    if value is None:
        del place[last]
    else:
        place[last] = value
    return content


# --- what it can say -----------------------------------------------------------------------------


def test_the_example_is_understood():
    app = foreign.parse(encode(EXAMPLE))
    assert (app.name, app.port, app.ready, app.start_seconds) == ("shop", 8080, "/", 120)
    assert app.web == foreign.Service("web", ZEROS, (("DATABASE_URL", "postgres://shop:lab-only@db/shop"),))
    [database] = app.services
    assert (database.name, database.image, database.command[0]) == ("db", f"postgres@{ZEROS}", "postgres")
    small = foreign.parse(encode({name: EXAMPLE[name] for name in ("schema", "name", "web")}))
    assert small.services == () and small.start_seconds == foreign.START_SECONDS


# Words that Docker or Compose have for giving a container more than it should get.
MORE = ("privileged", "cap_add", "capabilities", "volumes", "mounts", "binds", "tmpfs", "devices", "gpus", "network", "networks", "network_mode",
        "ports", "expose", "publish", "security_opt", "user", "pid", "ipc", "userns_mode", "sysctls", "extra_hosts", "dns", "env_file", "labels",
        "restart", "memory", "cpus", "pids_limit", "build", "pull_policy", "entrypoint", "runtime", "options", "read_only", "Privileged")


@pytest.mark.parametrize("where", [(), ("web",), ("services", 0)], ids=["app", "web", "service"])
@pytest.mark.parametrize("name", MORE)
def test_there_is_no_way_to_ask_for_more(name, where):
    with pytest.raises(Refused) as refused:
        foreign.parse(encode(changed((*where, name), True)))
    assert refused.value.reason == "unknown_field" and name in refused.value.detail


@pytest.mark.parametrize("path, value", [
    (("schema",), "app/2"), (("schema",), None), (("name",), None), (("name",), "Shop"), (("name",), "a b"), (("web",), None), (("web",), []),
    # an image that can change, that would have to be fetched, or that Docker would take for an option
    *[(("web", "image"), image) for image in ("nginx", "nginx:1.27", "nginx:latest", "sha256:12", ZEROS.upper(), f"--privileged@{ZEROS}",
                                              f"-v@{ZEROS}", f"a b@{ZEROS}", f"{ZEROS}\n", f"{ZEROS} --privileged", "", 5, None)],
    *[(("web", "port"), port) for port in (0, -1, 65536, "80", 8.5, True, None, [80])],
    *[(("web", "ready"), ready) for ready in ("", "health", "http://canary.lab/", "/a b", "/a\r\nHost: x", "/ế", None)],
    *[(("web", "environment"), given) for given in ([], "A=1", {"A": 1}, {"A": "1\n2"}, {"A=B": "1"}, {"": "1"}, {"--env": "1"}, {"A": None})],
    *[(("web", "command"), command) for command in ("sh", [], [5], ["a\0b"], ["a\nb"])],
    (("services",), {}), (("services", 0, "image"), None), (("services", 0, "name"), None),
    *[(("services", 0, "name"), name) for name in ("web", "localhost", "DB", "a.b", "-db", "db,alias=dns", "", "d" * 32)],
    (("services",), [EXAMPLE["services"][0]] * 2), (("services",), [{**EXAMPLE["services"][0], "name": f"s{number}"} for number in range(5)]),
    *[(("start_seconds",), seconds) for seconds in (0, 601, "9", 1.5)]])
def test_anything_unexpected_is_refused(path, value):
    with pytest.raises(Refused, match="app_invalid"):
        foreign.parse(encode(changed(path, value)))


@pytest.mark.parametrize("data", [b"", b"[]", b"{", b'"x"', b'{"schema": "app/1", "schema": "app/1"}', b"\xff", b"[" * 20_000, b" " * 20_001])
def test_what_is_no_description_is_refused(data):
    with pytest.raises(Refused, match="app_invalid") as refused:
        foreign.parse(data)
    assert "manifest" not in str(refused.value)


# --- what Docker is told -------------------------------------------------------------------------


class Docker:
    """Notes every command. The images are there, and what is started runs, unless a test says otherwise."""

    def __init__(self, monkeypatch, tmp_path):
        self.calls, self.volumes, self.missing, self.answers, self.running = [], ["/data"], (), itertools.repeat("200"), itertools.repeat(True)
        self.folder = tmp_path / "lab"
        for module in (lab, containers):
            monkeypatch.setattr(module, "docker", self)
        monkeypatch.setattr(lab, "image", lambda name, modules=(): f"own-{name}")
        monkeypatch.setattr(lab, "contacts", lambda role, *events: [{}])
        monkeypatch.setattr(lab.time, "sleep", lambda seconds: None)

    def __call__(self, *arguments, **more):
        self.calls.append(arguments)
        if arguments[:2] == ("image", "inspect"):
            if arguments[2] in self.missing:
                raise Refused("docker_failed", "docker image: No such image")
            return json.dumps([{"Id": f"id-of-{arguments[2]}", "Config": {"Volumes": dict.fromkeys(self.volumes, {}) or None}}])
        if arguments[0] == "inspect":
            return "\n".join("true" if next(self.running) else "false" for _ in arguments[3:])
        if arguments[0] == "exec":
            answer = next(self.answers)
            if not answer.isdigit():
                raise Refused("docker_failed", answer)
            return answer
        return "the last words" if arguments[0] == "logs" else ""

    def up(self, content=EXAMPLE):
        lab.up(self.folder, foreign.parse(encode(content)) if content else None)

    def started(self):
        """The arguments of each `docker run`, by the container's name without what they all begin with."""
        return {call[call.index("--name") + 1].removeprefix("red-totems-lab-"): call for call in self.calls if call[0] == "run"}


@pytest.fixture
def docker(monkeypatch, tmp_path):
    return Docker(monkeypatch, tmp_path)


def options(call, name):
    return [value for option, value in zip(call, call[1:]) if option == name]


# Every option of `docker run` that a foreign container may get. A new one has to be added here on purpose.
KNOWN = {"--detach", "--pull", "--name", "--label", "--cap-drop", "--cap-add", "--security-opt", "--pids-limit", "--memory", "--memory-swap", "--cpus",
         "--sysctl", "--network", "--dns", "--mount", "--env", "--ip", "--ip6"}


def test_the_containers_of_a_foreign_app_are_confined(docker):
    docker.up()
    started = docker.started()
    assert list(started) == ["dns", "canary", "foreign-db", "foreign-web"]
    for name, image in (("foreign-db", f"id-of-postgres@{ZEROS}"), ("foreign-web", f"id-of-{ZEROS}")):
        call = started[name]
        before = call[1:call.index(image)]
        assert {part for part in before if part.startswith("--")} <= KNOWN
        assert options(before, "--pull") == ["never"] and options(before, "--label") == [lab.LAB_LABEL]
        assert options(before, "--cap-drop") == ["ALL"] and options(before, "--cap-add") == ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"]
        assert options(before, "--security-opt") == ["no-new-privileges"] and options(before, "--pids-limit") == ["512"]
        assert options(before, "--memory") == options(before, "--memory-swap") == ["2g"] and options(before, "--cpus") == ["2"]
        assert options(before, "--sysctl") == ["net.ipv4.ip_forward=0", "net.ipv6.conf.all.forwarding=0"]
        assert options(before, "--mount") == [f"type=volume,target=/data,volume-label={lab.LAB_LABEL}"]
    assert options(started["foreign-web"], "--env") == ["DATABASE_URL=postgres://shop:lab-only@db/shop"]
    assert started["foreign-db"][-3:] == ("postgres", "-c", "log_statement=all")


def test_the_labs_own_containers_are_as_locked_down_as_before(docker):
    docker.up()
    for name in ("dns", "canary"):
        call = docker.started()[name]
        at = call.index("--cap-drop")
        assert call[at:at + len(containers.LOCKED_DOWN)] == containers.LOCKED_DOWN and "--cap-add" not in call
    assert "--read-only" in containers.LOCKED_DOWN and "--cap-add" not in containers.LOCKED_DOWN and "512m" in containers.LOCKED_DOWN


def test_only_the_web_service_is_on_both_networks(docker):
    docker.up()
    networks = {call[-1]: call for call in docker.calls if call[:2] == ("network", "create")}
    assert set(networks) == {lab.NETWORK, lab.INNER} and all("--internal" in call and lab.LAB_LABEL in call for call in networks.values())
    assert "com.docker.network.bridge.gateway_mode_ipv4=isolated" in networks[lab.INNER] and "--ipv6=false" in networks[lab.INNER]
    started = docker.started()
    v4, v6 = labnet.APP
    assert options(started["foreign-web"], "--network") == [f"name={lab.NETWORK},ip={v4},ip6={v6}", f"name={lab.INNER},alias=web"]
    assert options(started["foreign-db"], "--network") == [f"name={lab.INNER},alias=db"] and options(started["foreign-db"], "--dns") == ["127.0.0.1"]
    docker.calls.clear()
    docker.up({name: EXAMPLE[name] for name in ("schema", "name", "web")})
    assert options(docker.started()["foreign-web"], "--network") == [f"name={lab.NETWORK},ip={v4},ip6={v6}"]
    assert [call[-1] for call in docker.calls if call[:2] == ("network", "create")] == [lab.NETWORK]


def test_nothing_is_pulled_or_built_and_a_missing_image_leaves_the_old_lab(docker):
    docker.missing = (f"postgres@{ZEROS}",)
    with pytest.raises(Refused, match="app_image_missing: db"):
        docker.up()
    assert {call[:2] for call in docker.calls} == {("image", "inspect")}
    docker.missing = ()
    docker.up()
    assert not {"pull", "build", "load", "import"} & {part for call in docker.calls for part in call[:2]}


@pytest.mark.parametrize("folder", ["/x,type=bind,source=/", "/a b", "relative", '/"x"', "/x\n"])
def test_an_image_cannot_smuggle_in_a_mount(docker, folder):
    docker.volumes = [folder]
    with pytest.raises(Refused, match="app_image_unfit"):
        docker.up()
    assert not docker.started()


def test_a_service_that_ended_too_early_is_started_again(docker):
    docker.running = itertools.chain([True, False, True, True], itertools.repeat(True))  # the web service, before its database was there
    docker.answers = itertools.chain(["Connection refused", "503", "404"], itertools.repeat("302"))
    docker.up()
    assert [call for call in docker.calls if call[0] == "start"] == [("start", "red-totems-lab-foreign-web")]
    asked = [call for call in docker.calls if call[0] == "exec"]
    assert len(asked) == 4 and asked[0][1:3] == ("red-totems-lab-dns", "python") and asked[0][-3:] == (labnet.APP[0], "8080", "/")


@pytest.mark.parametrize("running, answer", [(True, "500"), (True, "Connection refused"), (False, "200")])
def test_an_app_that_does_not_get_ready_is_removed(docker, monkeypatch, running, answer):
    clock = itertools.count(0, 50)
    monkeypatch.setattr(lab.time, "monotonic", lambda: next(clock))
    docker.answers, docker.running = itertools.repeat(answer), itertools.repeat(running)
    removed = []
    monkeypatch.setattr(lab, "remove", removed.append)
    with pytest.raises(Refused, match="lab_failed") as refused:
        docker.up()
    assert "the last words" in refused.value.detail and removed == [lab.LAB_LABEL] * 2  # once before and once after
    assert not docker.folder.exists()


def test_without_a_description_the_lab_is_as_before(docker):
    docker.up(None)
    assert list(docker.started()) == ["dns", "app", "canary"] and not any(call[0] in ("exec", "image") for call in docker.calls)


def test_everything_with_the_label_is_removed_and_nothing_else(monkeypatch):
    left = {"ps": ["c1", "c2"], "network": ["n1"], "volume": ["v1", "v2"]}
    calls = []

    def docker(*arguments, **more):
        calls.append(arguments)
        if "ls" in arguments or arguments[0] == "ps":
            assert arguments[-2:] == ("--filter", f"label={lab.LAB_LABEL}")
            return "\n".join(left[arguments[0]])
        left["ps" if arguments[0] == "rm" else arguments[0]] = []
        return ""
    monkeypatch.setattr(containers, "docker", docker)
    containers.remove(lab.LAB_LABEL)
    assert [call for call in calls if "rm" in call] == [("rm", "--force", "--volumes", "c1", "c2"), ("network", "rm", "n1"), ("volume", "rm", "v1", "v2")]


# --- the command ---------------------------------------------------------------------------------


def test_the_command_starts_the_app_it_is_given(docker, monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("RED_TOTEMS_HOME", str(tmp_path))
    path = tmp_path / "app.json"
    path.write_bytes(encode(EXAMPLE))
    assert cli.main(["lab", "up", "--app", str(path)]) == 0
    assert "with shop at http://app.lab:8080/" in capsys.readouterr().out and "foreign-web" in docker.started()
    docker.calls.clear()
    path.write_bytes(encode(changed(("web", "privileged"), True)))
    assert cli.main(["lab", "up", "--app", str(path)]) == 1 and cli.main(["lab", "up", "--app", str(tmp_path / "none")]) == 1
    said = capsys.readouterr().err
    assert "unknown_field" in said and "app_invalid" in said and docker.calls == []


def test_what_an_app_said_cannot_control_the_terminal(monkeypatch, capsys):
    def refuse(options):
        raise Refused("lab_failed", "\x1b[2Jgone")
    parser = cli.build_parser()
    monkeypatch.setattr(cli, "build_parser", lambda: parser)
    monkeypatch.setattr(parser, "parse_args", lambda argv: type("Options", (), {"run_command": staticmethod(refuse)}))
    assert cli.main([]) == 1
    assert capsys.readouterr().err == "refused: lab_failed: \\x1b[2Jgone\n"
