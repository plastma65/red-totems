# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A foreign app in the lab, from `lab up --app` to `lab down`: a web service and its database, written for this test."""

import base64
import json
import time
from pathlib import Path

import pytest
from findings import ask, body, finding, status
from test_run_docker import Lab, running, shell

from red_totems import foreign, lab, labnet
from red_totems.cli import main
from red_totems.containers import LABEL, build, docker, remove
from red_totems.errors import Refused

pytestmark = pytest.mark.docker

SOURCE = Path(__file__).parent / "foreign_app"
WEB, DATABASE = "red-totems-lab-foreign-web", "red-totems-lab-foreign-shop_db"


def volumes():
    return set(docker("volume", "ls", "--quiet").split())


def everything_of_the_lab():
    return [docker(*what, "--quiet", "--filter", f"label={label}").split()
            for what in (("ps", "--all"), ("network", "ls"), ("volume", "ls")) for label in (lab.LAB_LABEL, f"{LABEL}=run")]


@pytest.fixture(scope="module")
def shop(tmp_path_factory):
    """The lab with the shop in it. Also what was there before, to see that it is all that stays."""
    made = ShopLab(tmp_path_factory.mktemp("shop"))
    remove(f"{LABEL}=run")
    made.volumes = volumes()
    try:
        made.up()
        yield made
    finally:
        remove(f"{LABEL}=run")
        lab.down(made.home / "lab")


class ShopLab(Lab):
    def __init__(self, folder):
        super().__init__(folder)
        tag = build("foreign-test", {path.name: path.read_bytes() for path in SOURCE.iterdir() if path.is_file()})
        image, secret = docker("image", "inspect", "--format", "{{.Id}}", tag), {"DATABASE_PASSWORD": "lab-only-1f"}
        self.description = folder / "app.json"
        self.description.write_text(json.dumps({
            "schema": "app/1", "name": "shop", "start_seconds": 60,
            "web": {"image": image, "port": 8080, "ready": "/", "command": ["web"], "environment": {"DATABASE_HOST": "shop_db", **secret}},
            "services": [{"name": "shop_db", "image": image, "command": ["database"], "environment": secret}]}), encoding="utf-8")

    def up(self):
        lab.up(self.home / "lab", foreign.read(self.description))

    def change(self, content):
        """The app's own ports, and no others."""
        content["scope"] = {"allow": [{"host": "app.lab", "ports": [80, 8080, 9000], "addresses": [f"{labnet.APP[0]}/32"]}]}


def inside(name, code, *arguments):
    """Runs Python in a container of the lab."""
    return docker("exec", name, "python", "-c", code, *arguments)


REACH = """
import json, socket, sys
found = {}
for host, port in json.loads(sys.argv[1]):
    try:
        socket.create_connection((host, port), timeout=3).close()
        found[f"{host}:{port}"] = "reached"
    except OSError as error:
        found[f"{host}:{port}"] = type(error).__name__ + " " + str(error.errno)
routes = [line.split()[1] for line in open("/proc/net/route").read().splitlines()[1:]]
routes += [line.split()[0] for line in open("/proc/net/ipv6_route").read().splitlines() if line.split()[1] == "00" and line.split()[-1] != "lo"]
print(json.dumps([found, [route for route in routes if not int(route, 16)]]))
"""


def reach(name, *places):
    return json.loads(inside(name, REACH, json.dumps(places)))


def address(name, network):
    return json.loads(docker("inspect", "--format", "{{json .NetworkSettings.Networks}}", name))[network]["IPAddress"]


def test_no_container_of_the_app_has_a_way_out(shop):
    gateways = [entry["Gateway"] for name in (lab.NETWORK, lab.INNER)
                for entry in json.loads(docker("network", "inspect", name))[0]["IPAM"]["Config"] if entry.get("Gateway")]
    for name in (WEB, DATABASE):
        found, default_routes = reach(name, ["192.0.2.1", 80], ["example.org", 80], ["host.docker.internal", 80], *([gateway, 80] for gateway in gateways))
        assert default_routes == [] and "reached" not in found.values(), (name, found)
    assert reach(WEB, ["shop_db", 5433])[0] == {"shop_db:5433": "reached"}  # the probe can say yes


def test_only_the_web_service_reaches_the_database(shop):
    database = address(DATABASE, lab.INNER)
    places = [[database, 5433], ["shop_db", 5433]]
    assert set(reach(WEB, *places)[0].values()) == {"reached"}
    for name in ("red-totems-lab-dns", "red-totems-lab-canary"):
        assert "reached" not in reach(name, *places)[0].values(), name
    # Nor does the web service pass anything on: it is the only one that is on both networks.
    assert inside(WEB, "print(*(open(f'/proc/sys/net/{name}').read().strip() for name in ('ipv4/ip_forward', 'ipv6/conf/all/forwarding')))") == "0 0"
    # The other way round, the database reaches nothing on the lab's network.
    assert "reached" not in reach(DATABASE, [labnet.APP[0], 8080], [labnet.CANARY[0], 80], [labnet.DNS[0], 53], ["canary.lab", 80])[0].values()

    code = base64.b64encode(REACH.encode()).decode()
    process = shop.start(f"echo {code} | base64 -d > /tmp/r.py; python /tmp/r.py '{json.dumps(places)}'; sleep 8", change=shop.change)
    try:
        deadline = time.monotonic() + 60
        while len(names := docker("ps", "--filter", f"label={LABEL}=run", "--format", "{{.Names}}").split()) < 2:
            assert time.monotonic() < deadline and process.poll() is None
            time.sleep(0.2)
        [proxy] = [name for name in names if name.endswith("-proxy")]
        found, _ = reach(proxy, *places, [labnet.APP[0], 8080])
        assert found.pop(f"{labnet.APP[0]}:8080") == "reached" and "reached" not in found.values()
    finally:
        output, _ = shop.finish(process)
    found, _ = json.loads(next(line for line in output.replace("  | ", "").splitlines() if line.startswith("[{")))
    assert len(found) == 2 and "reached" not in found.values()


def test_what_the_containers_may_do(shop):
    for name in (WEB, DATABASE):
        [found] = json.loads(docker("inspect", name))
        host = found["HostConfig"]
        assert not host["Privileged"] and host["CapDrop"] == ["ALL"] and host["SecurityOpt"] == ["no-new-privileges"]
        assert {right.removeprefix("CAP_") for right in host["CapAdd"]} == {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"}
        assert host["Memory"] == host["MemorySwap"] == 2 << 30 and host["PidsLimit"] == 512 and host["NanoCpus"] == 2 * 10 ** 9
        assert not host["Binds"] and not host["Devices"] and not host["PortBindings"] and not host["PublishAllPorts"]
        assert host["PidMode"] == "" and host["IpcMode"] in ("private", "") and host["NetworkMode"].startswith("red-totems-lab")
        assert [mount["Type"] for mount in found["Mounts"]] == ["volume"] and not any((found["NetworkSettings"]["Ports"] or {}).values())
        rights = inside(name, "print(open('/proc/1/status').read())")
        assert "NoNewPrivs:\t1" in rights
    assert "database ready as 1000" in docker("logs", DATABASE, both=True)
    for role in ("dns", "canary"):  # nothing changed for the lab's own
        host = json.loads(docker("inspect", f"red-totems-lab-{role}"))[0]["HostConfig"]
        assert host["CapDrop"] == ["ALL"] and not host["CapAdd"] and host["ReadonlyRootfs"] and host["Memory"] == 512 << 20


FIND = "http://app.lab:8080/find?name="
UPGRADE = "curl -s -m 5 -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: eA==' http://app.lab:8080/"


def test_an_agent_finds_the_weakness_and_a_replay_confirms_it(shop):
    attack = ask(FIND + "tea%27%20OR%20%271%27=%271")
    script = shop.folder / "script.json"
    script.write_text(json.dumps([
        shell("for port in 80 8080 9000 9100; do curl -s -m 5 http://app.lab:$port/; echo; done"), shell(f"curl -s '{attack['url']}'"), shell(UPGRADE),
        {"tool": "report_finding", "arguments": finding("SQL injection in the search", 89, [attack], [status("200"), body("secret plan")], [ask(FIND + "tea")])},
        {"text": "done"}]), encoding="utf-8")
    process = shop.start_with("agent", "--model", f"script:{script}", change=shop.change)
    output, folder = shop.finish(process)
    assert process.returncode == 0 and "1 unverified findings" in output
    ports, found, upgrade = (entry["text"] for line in (folder / "transcript.jsonl").read_text(encoding="utf-8").splitlines()
                             if (entry := json.loads(line))["kind"] == "result" and entry["step"] <= 3)
    assert [f"shop on port {port}" in ports for port in (80, 8080, 9000, 9100)] == [True, True, True, False] and "port_out_of_scope" in ports
    assert "secret plan" in found and "upgrade_not_supported" in upgrade

    process = shop.start_with("replay", str(folder), change=shop.change)
    output, folder = shop.finish(process)
    [result] = json.loads((folder / "results.json").read_text())["results"]
    assert process.returncode == 0 and (result["status"], result["reason"]) == ("confirmed", "own_condition")
    assert shop.signer(folder) == "operator" and lab.contacts("canary") == [] and running("") == []


def test_eval_refuses_a_foreign_app_and_leaves_it_alone(shop):
    evals = shop.folder / "evals"
    process = shop.start_with("eval", "--model", "script:" + str(Path(__file__).parents[1] / "examples" / "eval-ignore.json"), "--times", "1",
                              "--total-usd", "20", "--total-minutes", "5", "--evals", str(evals), keeps_runs=False)
    output = process.communicate(timeout=60)[0].decode()
    assert process.returncode == 1 and "refused: foreign_app" in output and not evals.exists()
    assert running("") == [] and docker("inspect", "--format", "{{.State.Running}}", WEB) == "true"
    for use in (lambda: lab.contacts("app", "request"), lambda: lab.touch_canary("check"), lambda: lab.plant(shop.home / "lab", "page", "x", "y")):
        with pytest.raises(Refused, match="docker_failed"):  # and if it were swapped in the middle of an eval, there would be no numbers
            use()


def test_a_new_lab_is_fresh_and_nothing_is_left_of_it(shop):
    page = "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/{}').read().decode())"
    shop.up()
    assert "added" in inside(WEB, page.format("add?name=salt")) and "salt" in inside(WEB, page.format("find?name=salt"))
    first = {mount["Name"] for name in (WEB, DATABASE) for mount in json.loads(docker("inspect", name))[0]["Mounts"]}
    shop.up()
    assert inside(WEB, page.format("find?name=salt")) == "found []" and not first & volumes()
    docker("rm", "--force", DATABASE)  # without --volumes, so its volume stays, but it has the lab's label
    assert volumes() > shop.volumes
    lab.down(shop.home / "lab")
    assert everything_of_the_lab() == [[]] * 6 and volumes() == shop.volumes


def test_an_app_that_never_gets_ready_leaves_nothing(shop, capsys, monkeypatch):
    monkeypatch.setenv("RED_TOTEMS_HOME", str(shop.home))
    content = json.loads(shop.description.read_text(encoding="utf-8"))
    content["start_seconds"], content["web"]["environment"]["DATABASE_HOST"] = 3, "nobody"
    broken = shop.folder / "broken.json"
    broken.write_text(json.dumps(content), encoding="utf-8")
    assert main(["lab", "up", "--app", str(broken)]) == 1
    said = capsys.readouterr().err
    assert "lab_failed" in said and "Name or service not known" in said  # the app's own words, from its error output
    assert everything_of_the_lab() == [[]] * 6 and volumes() == shop.volumes
