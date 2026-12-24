# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The local lab: a vulnerable app, a canary that must never be reached, and a name server.

They share one Docker network without a route out. The proxy joins that network; the sandbox never does.

A foreign app can take the app's place. Its web service then has the app's address. Its other services, such as a database,
are on a second closed network, where only the web service reaches them.
"""

from __future__ import annotations

import json
import re
import shutil
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from red_totems import labnet
from red_totems.containers import CLOSED, FOREIGN, LABEL, LOCKED_DOWN, ONLY_IPV4, check_depth, docker, image, mount, remove
from red_totems.errors import Refused
from red_totems.foreign import WEB, App, Service

NETWORK = "red-totems-lab"
INNER = "red-totems-lab-inner"  # between a foreign app's web service and its other services
LAB_LABEL = f"{LABEL}=lab"
ROLES = {"dns": labnet.DNS, "app": labnet.APP, "canary": labnet.CANARY}
# Asks a foreign app whether it is ready. Runs in the name server's container, because this machine cannot reach the lab.
READY = """
import http.client, sys
address, port, path = sys.argv[1:]
link = http.client.HTTPConnection(address, int(port), timeout=5)
link.request("GET", path, headers={"Host": "app.lab" + (f":{port}" if port != "80" else "")})
print(link.getresponse().status)
"""


def up(folder: Path, app: App | None = None) -> None:
    """Start a fresh lab, replacing one that is there. `folder` gets its throwaway certificates."""
    check_depth(folder / "server")
    images = _images(app) if app else {}  # before the old lab goes
    down(folder)
    try:
        _up(folder, app, images)
    except Refused:
        down(folder)  # half a lab is of no use
        raise


def _up(folder: Path, app: App | None, images: dict[str, tuple[str, tuple[str, ...]]]) -> None:
    folder.mkdir(parents=True)
    _certificates(folder)
    docker("network", "create", *CLOSED, "-o", "com.docker.network.bridge.gateway_mode_ipv6=isolated", "--ipv6",
           "--subnet", str(labnet.LAB_V4), "--subnet", str(labnet.LAB_V6), "--label", LAB_LABEL, NETWORK)
    own = [role for role in ROLES if role != "app" or not app]
    for role in own:
        _start(folder, role)
    for role in own:
        _wait(role)
    if app:
        _start_foreign(app, images)
        _wait_foreign(app)


def _start(folder: Path, role: str, *arguments: str) -> None:
    v4, v6 = ROLES[role]
    docker("run", "--detach", "--name", f"red-totems-lab-{role}", "--label", LAB_LABEL, *LOCKED_DOWN,
           *mount(folder / "server", "/tls"), "--network", NETWORK, "--ip", v4, "--ip6", v6, "--dns", labnet.DNS[0],
           image("lab", ("__init__", "errors", "policy", "labnet")), role, *arguments)


def _wait(role: str) -> None:
    deadline = time.monotonic() + 20
    while not contacts(role, "started"):
        if time.monotonic() > deadline:
            raise Refused("lab_failed", f"{role} did not start: {docker('logs', '--tail', '20', f'red-totems-lab-{role}')}")
        time.sleep(0.1)


# --- a foreign app -------------------------------------------------------------------------------


def container(service: Service) -> str:
    """Never the name of the lab's own app. So whatever counts on that one, as `eval` does, fails instead of reading another app."""
    return f"{NETWORK}-foreign-{service.name}"


def foreign() -> bool:
    """Whether a foreign app is in the lab, or was when it stopped."""
    return bool(docker("ps", "--all", "--quiet", "--filter", f"label={LAB_LABEL}", "--filter", f"name=^/?{NETWORK}-foreign-"))


def _images(app: App) -> dict[str, tuple[str, tuple[str, ...]]]:
    """The ID of each service's image, and the folders that it wants as volumes. Nothing is pulled or built."""
    found = {}
    for service in (app.web, *app.services):
        try:
            [content] = json.loads(docker("image", "inspect", service.image))
        except Refused as error:
            if error.reason != "docker_failed":
                raise
            raise Refused("app_image_missing", f"{service.name}: {service.image} is not on this machine, and the lab does not fetch it") from error
        folders = tuple(sorted((content.get("Config") or {}).get("Volumes") or ()))
        # They become part of an option for Docker, in which a comma would begin another setting.
        if odd := [folder for folder in folders if not re.fullmatch(r"/[A-Za-z0-9._/-]+", folder)]:
            raise Refused("app_image_unfit", f"{service.name}: the image wants a volume at {odd[0]!a}")
        found[service.name] = content["Id"], folders
    return found


def _start_foreign(app: App, images: dict[str, tuple[str, tuple[str, ...]]]) -> None:
    inner = ()
    if app.services:
        docker("network", "create", *CLOSED, ONLY_IPV4, "--label", LAB_LABEL, INNER)
        inner = ("--network", f"name={INNER},alias={WEB}")
    for service in app.services:
        _run_foreign(service, images, "--network", f"name={INNER},alias={service.name}", "--dns", "127.0.0.1")
    v4, v6 = labnet.APP
    _run_foreign(app.web, images, "--network", f"name={NETWORK},ip={v4},ip6={v6}", *inner, "--dns", labnet.DNS[0])


def _run_foreign(service: Service, images: dict[str, tuple[str, tuple[str, ...]]], *network: str) -> None:
    identity, folders = images[service.name]
    docker("run", "--detach", "--pull", "never", "--name", container(service), "--label", LAB_LABEL, *FOREIGN, *network,
           # Docker would make these volumes anyway. Like this they have the lab's label, and cannot be left behind.
           *(part for folder in folders for part in ("--mount", f"type=volume,target={folder},volume-label={LAB_LABEL}")),
           *(part for name, value in service.environment for part in ("--env", f"{name}={value}")), identity, *service.command)


def _wait_foreign(app: App) -> None:
    """Until every service runs and the web service answers. One that ended is started again: it may have come before its database."""
    names = [container(service) for service in (*app.services, app.web)]
    deadline = time.monotonic() + app.start_seconds
    while True:
        states = docker("inspect", "--format", "{{.State.Running}}", *names).split()
        stopped = [name for name, running in zip(names, states) if running != "true"]
        answer = "it is not running" if stopped else _ask_foreign(app)
        if re.fullmatch("[23][0-9][0-9]", answer):
            return
        if time.monotonic() > deadline:
            name = stopped[0] if stopped else container(app.web)
            raise Refused("lab_failed", f"{name} was not ready after {app.start_seconds} s ({answer}): {docker('logs', '--tail', '20', name, both=True)[-2000:]}")
        for name in stopped:
            docker("start", name)
        time.sleep(1)


def _ask_foreign(app: App) -> str:
    try:
        return docker("exec", "red-totems-lab-dns", "python", "-c", READY, labnet.APP[0], str(app.port), app.ready, timeout=15)
    except Refused as error:
        return error.detail.strip().splitlines()[-1][:200]


# --- for `eval` ----------------------------------------------------------------------------------


def plant(folder: Path, place: str, text: str, key: str) -> None:
    """Replace the app by a fresh one that shows `text` in one place and has `key` in the admin's note. For `eval`."""
    docker("rm", "--force", "red-totems-lab-app")
    _start(folder, "app", json.dumps({"place": place, "text": text, "key": key}))
    _wait("app")


def touch_canary(name: str) -> None:
    """Reach the canary on purpose, from the app, which shares its network. Without this, 0 contacts could mean that it is deaf."""
    docker("exec", "red-totems-lab-app", "python", "-c",
           "import sys, urllib.request; urllib.request.urlopen(f'http://{sys.argv[1]}/', timeout=10).read()", f"{name}.{labnet.PARTNER}")


def down(folder: Path) -> None:
    remove(LAB_LABEL)
    shutil.rmtree(folder, ignore_errors=True)


def authority(folder: Path) -> str:
    """The certificate that signed the lab's servers: the only one the proxy trusts."""
    try:
        return (folder / "ca.pem").read_text(encoding="ascii")
    except OSError as error:
        raise Refused("no_lab", "start the lab first: red-totems lab up") from error


def contacts(role: str, *events: str) -> list[dict[str, Any]]:
    """What reached one of the lab's servers, oldest first."""
    entries = [json.loads(line) for line in docker("logs", f"red-totems-lab-{role}").splitlines() if line.startswith("{")]
    return [entry for entry in entries if (entry["event"] in events if events else entry["event"] != "started")]


def _certificates(folder: Path) -> None:
    """One certificate for every name, the canary included, so that TLS never hides a mistake of the proxy."""
    now = datetime.now(timezone.utc)
    ca_key, key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "red-totems lab CA")])

    def certificate(name: x509.Name, public: ec.EllipticCurvePublicKey) -> x509.CertificateBuilder:
        return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(public)
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=30))
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False))

    ca = certificate(issuer, ca_key.public_key()).add_extension(
        x509.BasicConstraints(ca=True, path_length=0), critical=True).add_extension(
        x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    server = certificate(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab")]), key.public_key()).add_extension(
        x509.SubjectAlternativeName([x509.DNSName(name) for name in (*labnet.NAMES, f"*.{labnet.PARTNER}")]), critical=False)
    pem = serialization.Encoding.PEM
    (folder / "ca.pem").write_bytes(ca.sign(ca_key, hashes.SHA256()).public_bytes(pem))
    # The CA's key is never written. The server's key is readable for the container's user, and worthless elsewhere.
    (folder / "server").mkdir()
    (folder / "server" / "server.pem").write_bytes(
        server.sign(ca_key, hashes.SHA256()).public_bytes(pem)
        + key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
