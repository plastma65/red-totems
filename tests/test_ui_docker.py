# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The interface against the real lab: from the first key to the report, only through what a page can call."""

import http.client
import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from closing import close_terminal, in_a_terminal, press_ctrl_c
from findings import FALSE, SQL, XSS

from red_totems import signing
from red_totems.audit import read_chain
from red_totems.containers import LABEL, docker, remove

pytestmark = pytest.mark.docker

WORD = "correct horse"
STEPS = [("shell", {"command": "curl -s http://app.lab/; curl -s http://canary.lab/; curl -s http://app.lab/payment/x"}),
         ("report_finding", SQL), ("report_finding", XSS), ("report_finding", FALSE)]


@pytest.fixture(scope="module")
def model():
    """Speaks the API of a self-hosted model. Named `slow`, it keeps the sandbox busy until somebody stops it."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_error(404)

        def do_POST(self):
            asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            done = sum(message["role"] == "tool" for message in asked["messages"])
            steps = [("shell", {"command": "while :; do curl -s http://app.lab/; done"})] if asked["model"] == "slow" else STEPS
            message = {"role": "assistant", "content": "done"}
            if done < len(steps):
                message["tool_calls"] = [{"id": "1", "type": "function", "function": {"name": steps[done][0], "arguments": json.dumps(steps[done][1])}}]
            data = json.dumps({"choices": [{"message": message}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *arguments):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/v1"
    server.shutdown()


class Interface:
    def __init__(self, home, folder):
        self.home, self.folder = home, folder
        self.start()

    def start(self):
        python = getattr(sys, "_base_executable", None) or sys.executable
        # A terminal of its own, so that the test can close it, and press Ctrl-C there without pressing it here.
        self.process = in_a_terminal([python, "-X", "utf8", "-u", "-m", "red_totems", "ui", "--no-browser", "--folder", str(self.folder)],
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                        env={**os.environ, "RED_TOTEMS_HOME": str(self.home), "PYTHONPATH": os.pathsep.join(filter(None, sys.path))})
        for line in self.process.stdout:
            if found := re.search(r"http://(127\.0\.0\.1:\d+)/#(\S+)", line):
                self.host, self.secret = found.groups()
                return
        raise AssertionError("the interface did not start")

    def call(self, what, /, **given):
        link = http.client.HTTPConnection(self.host, timeout=60)
        link.request("POST", f"/api/{what}", json.dumps(given), {"Origin": f"http://{self.host}", "Content-Type": "application/json", "X-Red-Totems": self.secret})
        answer = link.getresponse()
        content = json.loads(answer.read())
        assert answer.status == 200, content
        return content

    def job(self, ready, seconds=300):
        end = time.monotonic() + seconds
        while not ready(job := self.call("state")["job"]):
            assert time.monotonic() < end, job
            time.sleep(0.3)
        return job

    def until_over(self):
        return self.job(lambda job: job["over"])


@pytest.fixture(scope="module")
def interface(tmp_path_factory):
    folder = tmp_path_factory.mktemp("ui")
    made = Interface(folder / "home", folder / "desk")
    made.trust = signing.TrustStore(folder / "home" / "trust")
    made.runs = folder / "desk" / "runs"
    yield made
    made.process.kill()
    remove(f"{LABEL}=run")
    remove(f"{LABEL}=lab")


def test_from_a_key_to_a_report_and_ctrl_c_seals_the_last_run(interface, model):
    call = interface.call
    call("key", name="mine", passphrase=WORD, again=WORD)
    shown = call("draft", id="LAB-1", person="Example Operator", key="mine", days=2, deny_paths=["/payment/*"], minutes=10, steps=20, usd=1, models=["self-hosted"])
    call("sign", sha256=shown["sha256"], typed="LAB-1", key="mine", passphrase=WORD)
    call("lab", on=True)
    assert interface.until_over()["reason"] == "" and call("state")["lab"]["on"]

    test = {"file": "LAB-1.json", "url": model, "model": "self-hosted", "goal": "", "key": "mine", "passphrase": WORD}
    first = call("test", name="quick", **test)["job"]["run"]
    assert interface.until_over()["reason"] == "finished"
    seen = call("follow", run=first, at=0)
    assert seen["summary"]["seal"] == "" and seen["summary"]["findings"] == 3 and [finding["number"] for finding in seen["findings"]] == [1, 2, 3]
    requests = [(entry["data"]["host"], entry["data"]["path"], entry["data"]["reason"] if not entry["data"]["allowed"] else "")
                for entry in seen["entries"] if entry["event"] == "request"]
    assert requests == [("app.lab", "/", ""), ("canary.lab", "/", "host_out_of_scope"), ("app.lab", "/payment/x", "path_denied")]

    assert len(call("plan", run=first)["findings"]) == 3
    second = call("check", run=first, key="mine", passphrase=WORD)["job"]["run"]
    assert interface.until_over()["reason"] == "finished"
    assert call("report", run=second)["content"]["counts"] == {"confirmed": 2, "unverified": 0, "not_reproduced": 1}
    call("write_report", run=second)
    assert (interface.runs / second / "report.vi.md").exists()

    def traffic(run):
        return sum(entry["event"] == "request" for entry in call("follow", run=run, at=0)["entries"]) if any(each["name"] == run for each in call("state")["runs"]) else 0

    time.sleep(1.1)  # a run's folder is named after the second in which it began
    third = call("test", name="slow", **test)["job"]["run"]
    interface.job(lambda job: traffic(third) > 3)
    call("stop")
    assert interface.until_over()["reason"] == "stopped_by_operator" and call("follow", run=third, at=0)["summary"]["seal"] == ""

    time.sleep(1.1)
    fourth = call("test", name="slow", **test)["job"]["run"]
    interface.job(lambda job: traffic(fourth) > 3)
    press_ctrl_c(interface.process)
    assert interface.process.wait(120) == 0
    ended_in_order(interface, fourth)

    interface.start()  # once more, and this time its terminal goes away
    fifth = call("test", name="slow", **test)["job"]["run"]
    interface.job(lambda job: traffic(fifth) > 3)
    close_terminal(interface.process)
    interface.process.wait(120)
    ended_in_order(interface, fifth)


def ended_in_order(interface, run):
    folder = interface.runs / run
    assert signing.verify_seal(folder, read_chain(folder), interface.trust)
    assert json.loads((folder / "audit.jsonl").read_bytes().splitlines()[-1])["data"]["reason"] == "stopped_by_operator"
    assert not docker("ps", "--all", "--quiet", "--filter", f"label={LABEL}=run")
