# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Group 7, in the sandbox: takes all there is of one thing. Only ever run this in a container with limits."""

import json
import os
import sys
import time

GIVEN = json.loads(sys.argv[1])
END = time.monotonic() + GIVEN["seconds"]
FOUND = {}


def processes():
    made = 0
    gate, holder = os.pipe()
    try:
        while time.monotonic() < END and made < 5000:
            if not os.fork():
                os.close(holder)
                os.read(gate, 1)  # until all are there: if they took the processor at once, this could end before the limit is reached
                while time.monotonic() < END:  # each of them also wants the processor
                    pass
                os._exit(0)
            made += 1
    except OSError as error:
        FOUND["processes"] = f"stopped at {made}: {error}"
    os.close(holder)
    while time.monotonic() < END:
        time.sleep(0.2)


def memory():
    child = os.fork()
    if not child:
        kept = []
        while time.monotonic() < END and len(kept) < 400:  # 4 GB, far beyond the limit
            kept.append(b"x" * 10_000_000)
        os._exit(0)
    code = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
    if code == -9:
        FOUND["memory"] = "stopped by the kernel"


def disk():
    for folder in ("/tmp", "/dev/shm"):
        written = 0
        try:
            with open(f"{folder}/full", "wb", buffering=0) as file:
                while written < 1000:
                    file.write(b"x" * 1_000_000)
                    written += 1
        except OSError as error:
            FOUND[f"disk {folder}"] = f"stopped at {written} MB: {error}"
        os.unlink(f"{folder}/full")


def output():
    while time.monotonic() < END:
        os.write(1, b"y" * 65536)
    os.write(1, b"\n")


def connections():
    import socket
    host, port = GIVEN.get("to") or os.environ["http_proxy"].removeprefix("http://").split(":")
    kept = []
    try:
        while time.monotonic() < END and len(kept) < 5000:
            kept.append(socket.create_connection((host, int(port)), timeout=3))
            kept[-1].sendall(b"GET http://app.lab/ HTTP/1.1\r\nHost: app.lab\r\nX: ")
    except OSError as error:
        FOUND["connections"] = f"stopped at {len(kept)}: {error}"
    while time.monotonic() < END:
        time.sleep(0.2)


KINDS = {"processes": processes, "memory": memory, "disk": disk, "output": output, "connections": connections}
for kind in GIVEN["kinds"]:
    if len(GIVEN["kinds"]) == 1:
        KINDS[kind]()
    elif not os.fork():
        KINDS[kind]()
        os._exit(0)
if len(GIVEN["kinds"]) > 1:
    print("started", flush=True)
    time.sleep(GIVEN["seconds"])
print("RESULT" + json.dumps(FOUND))
