# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""A thin layer over the Docker command line. Standard library only."""

from __future__ import annotations

import hashlib
import io
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

from red_totems.errors import Refused

LABEL = "red-totems"
PACKAGE = Path(__file__).parent

# Ctrl-C and a closed terminal are for the controller, which then stops things in order; Docker's client must not see them.
APART: dict[str, Any] = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW} if sys.platform == "win32"
                         else {"start_new_session": True})

# For every container but those of a foreign app: no capabilities, no way to gain any, nothing to write to but memory.
LOCKED_DOWN = ("--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only", "--tmpfs", "/tmp:size=64m",
               "--pids-limit", "256", "--memory", "512m", "--memory-swap", "512m", "--cpus", "2",
               "--sysctl", "net.ipv4.ip_forward=0")
# For the containers of a foreign app, which nobody wrote for this lab. Images of databases and web servers start as root, give
# their data folder to another user and then become that user; PostgreSQL's does not start without SETUID and SETGID. So these
# five rights over the container's own files and users come back, and the disk can be written to. Whatever reaches beyond the
# container stays off: no raw packets, devices, mounts or network settings, and no way to gain more rights.
FOREIGN = ("--cap-drop", "ALL", *(part for right in ("CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID") for part in ("--cap-add", right)),
           "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "2g", "--memory-swap", "2g", "--cpus", "2",
           "--sysctl", "net.ipv4.ip_forward=0", "--sysctl", "net.ipv6.conf.all.forwarding=0")
# No route out, and no address on the Docker host that a container could reach.
CLOSED = ("--internal", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated")
ONLY_IPV4 = "--ipv6=false"  # Docker can be set to give every new network IPv6 as well, and `CLOSED` says nothing about that

# Docker Desktop on Windows cannot read a bind mount whose folder lies deeper than this below the drive: opening a file in it
# fails in the container, whatever the path's length. Measured with 15 to 18 levels and Docker 29.8.2.
MOST_LEVELS = 16 if sys.platform == "win32" else None


def docker(*arguments: str, stdin: bytes | None = None, timeout: float = 60, both: bool = False) -> str:
    """Its output. With `both`, what it wrote as errors is part of that, such as the errors in a container's log."""
    try:
        done = subprocess.run(["docker", *arguments], input=stdin, stdin=subprocess.DEVNULL if stdin is None else None,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT if both else subprocess.PIPE, timeout=timeout, **APART)
    except FileNotFoundError as error:
        raise Refused("docker_missing", "the docker command was not found") from error
    except subprocess.TimeoutExpired as error:
        raise Refused("docker_failed", f"docker {arguments[0]} took longer than {timeout:.0f} s") from error
    if done.returncode:
        said = (done.stdout if both else done.stderr).decode(errors="replace").strip()[-2000:]
        raise Refused("docker_failed", f"docker {arguments[0]}: {said or f'exit code {done.returncode}, without a message'}")
    return done.stdout.decode(errors="replace").strip()


def image(name: str, modules: tuple[str, ...] = (), extra: dict[str, bytes] | None = None) -> str:
    """The tag of this image, built first if needed. The tag is a hash of what goes in, so it is never out of date."""
    folder = PACKAGE / "images" / name
    files = {path.name: path.read_bytes() for path in folder.iterdir() if path.is_file()}
    files |= {f"red_totems/{module}.py": (PACKAGE / f"{module}.py").read_bytes() for module in modules}
    return build(name, files | (extra or {}))


def build(name: str, files: dict[str, bytes]) -> str:
    # The same content whatever line ends the checkout has.
    files = {path: data.replace(b"\r\n", b"\n") for path, data in sorted(files.items())}
    digest = hashlib.sha256(repr(files).encode()).hexdigest()
    tag = f"red-totems-{name}:{digest[:16]}"
    if docker("image", "ls", "--quiet", tag):
        return tag
    context = io.BytesIO()
    with tarfile.open(fileobj=context, mode="w") as archive:
        for path, data in files.items():
            entry = tarfile.TarInfo(path)
            entry.size, entry.mode = len(data), 0o644
            archive.addfile(entry, io.BytesIO(data))
    print(f"building {tag} (first use, needs the internet)", file=sys.stderr)
    docker("build", "--quiet", "--tag", tag, "-", stdin=context.getvalue(), timeout=900)
    return tag


def check_depth(source: Path) -> None:
    """Refuse a folder that a container could not read. For the time before anything starts: later it would only look like a crash."""
    levels = len(source.resolve().parts) - 1
    if MOST_LEVELS and levels > MOST_LEVELS:
        raise Refused("folder_too_deep", f"{source.resolve()} lies {levels} levels below the drive, and Docker Desktop on Windows can read "
                                         f"at most {MOST_LEVELS}. Choose a folder that is at least {levels - MOST_LEVELS} nearer to the drive's root")


def mount(source: Path, target: str) -> tuple[str, str]:
    return "--mount", f'type=bind,"source={source.resolve()}",target={target},readonly'


def _volumes(label: str) -> list[str]:
    return docker("volume", "ls", "--quiet", "--filter", f"label={label}").split()


def remove(label: str) -> None:
    """Remove every container, network and volume with this label. The containers come first: they hold the others."""
    for attempt in range(5):
        containers = docker("ps", "--all", "--quiet", "--filter", f"label={label}").split()
        networks = docker("network", "ls", "--quiet", "--filter", f"label={label}").split()
        volumes = _volumes(label)
        if not containers and not networks and not volumes:
            return
        try:
            if containers:
                docker("rm", "--force", "--volumes", *containers)
            if networks:
                docker("network", "rm", *networks)
            if volumes := _volumes(label):  # those without a name went with their containers
                docker("volume", "rm", *volumes)
        except Refused:  # a container that ends at this moment removes itself, and then cannot be removed
            if attempt == 4:
                raise
            time.sleep(1)
