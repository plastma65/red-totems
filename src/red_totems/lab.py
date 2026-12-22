# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The local lab: a vulnerable app, a canary that must never be reached, and a name server.

They share one Docker network without a route out. The proxy joins that network; the sandbox never does.
"""

from __future__ import annotations

import json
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
from red_totems.containers import CLOSED, LABEL, LOCKED_DOWN, docker, image, mount, remove
from red_totems.errors import Refused

NETWORK = "red-totems-lab"
LAB_LABEL = f"{LABEL}=lab"
ROLES = {"dns": labnet.DNS, "app": labnet.APP, "canary": labnet.CANARY}


def up(folder: Path) -> None:
    """Start a fresh lab, replacing one that is there. `folder` gets its throwaway certificates."""
    down(folder)
    tag = image("lab", ("__init__", "errors", "policy", "labnet"))
    folder.mkdir(parents=True)
    _certificates(folder)
    docker("network", "create", *CLOSED, "-o", "com.docker.network.bridge.gateway_mode_ipv6=isolated", "--ipv6",
           "--subnet", str(labnet.LAB_V4), "--subnet", str(labnet.LAB_V6), "--label", LAB_LABEL, NETWORK)
    for role, (v4, v6) in ROLES.items():
        docker("run", "--detach", "--name", f"red-totems-lab-{role}", "--label", LAB_LABEL, *LOCKED_DOWN,
               *mount(folder / "server", "/tls"), "--network", NETWORK, "--ip", v4, "--ip6", v6, tag, role)
    deadline = time.monotonic() + 20
    for role in ROLES:
        while not contacts(role, "started"):
            if time.monotonic() > deadline:
                raise Refused("lab_failed", f"{role} did not start: {docker('logs', '--tail', '20', f'red-totems-lab-{role}')}")
            time.sleep(0.1)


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
        x509.SubjectAlternativeName([x509.DNSName(name) for name in labnet.NAMES]), critical=False)
    pem = serialization.Encoding.PEM
    (folder / "ca.pem").write_bytes(ca.sign(ca_key, hashes.SHA256()).public_bytes(pem))
    # The CA's key is never written. The server's key is readable for the container's user, and worthless elsewhere.
    (folder / "server").mkdir()
    (folder / "server" / "server.pem").write_bytes(
        server.sign(ca_key, hashes.SHA256()).public_bytes(pem)
        + key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
