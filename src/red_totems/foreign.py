# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Reads the description of a foreign app that takes the place of the lab's own one. As strict as the manifest.

It can only say what is listed here. There is no field for rights, folders or sockets of this machine, networks or
published ports, and an unknown field is an error. How the containers are confined is fixed in `containers`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from red_totems.errors import Refused
# The very same readers as for the manifest, so that both files are read by the same rules.
from red_totems.manifest import ManifestError, _fields, _integer, _list, _load, _text

SCHEMA = "app/1"
MAX_BYTES = 20_000  # all of it has to fit into one command line on Windows
MOST_SERVICES = 4
MOST_SECONDS = 600
START_SECONDS = 120
WEB = "web"  # what the other services can call the web service

_NAME = re.compile(r"[a-z][a-z0-9_-]{0,30}")
# Never a tag alone: a tag can point to something else tomorrow.
_IMAGE = re.compile(r"(?:[a-z0-9][A-Za-z0-9._/:-]*@)?sha256:[0-9a-f]{64}")
_VARIABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PATH = re.compile(r"/[!-~]*")


@dataclass(frozen=True)
class Service:
    name: str
    image: str
    environment: tuple[tuple[str, str], ...] = ()
    command: tuple[str, ...] = ()


@dataclass(frozen=True)
class App:
    name: str
    web: Service
    port: int  # where `ready` is asked. The web service may listen on others too; the manifest says which of them are in scope
    ready: str
    services: tuple[Service, ...]
    start_seconds: int


def read(path: Path) -> App:
    try:
        with path.open("rb") as file:
            data = file.read(MAX_BYTES + 1)
    except OSError as error:
        raise Refused("app_invalid", f"cannot read {path}: {error.strerror}") from error
    return parse(data)


def parse(data: bytes) -> App:
    if len(data) > MAX_BYTES:
        raise Refused("app_invalid", f"the description is longer than {MAX_BYTES} bytes")
    try:
        return _app(_load(data, "app"))
    except ManifestError as error:
        raise Refused("app_invalid" if error.reason == "manifest_invalid" else error.reason, error.detail) from error


def _app(value: Any) -> App:
    top = _fields(value, "app", "schema name web", "services start_seconds")
    if top["schema"] != SCHEMA:
        raise ManifestError("schema", f"must be {SCHEMA!r}")
    web = _fields(top["web"], WEB, "image port ready", "environment command")
    services = _list(top.get("services", []), "services", _service, empty=True)
    names = [WEB, *(service.name for service in services)]
    if len(set(names)) != len(names) or "localhost" in names:
        raise ManifestError("services", f"every name must be there once, and none may be {WEB!r} or 'localhost'")
    if len(services) > MOST_SERVICES:
        raise ManifestError("services", f"must be at most {MOST_SERVICES}")
    return App(
        name=_text(top["name"], "name", _NAME),
        web=_container(WEB, web, WEB),
        port=_integer(web["port"], "web.port", 65535),
        ready=_text(web["ready"], "web.ready", _PATH),
        services=services,
        start_seconds=_integer(top.get("start_seconds", START_SECONDS), "start_seconds", MOST_SECONDS),
    )


def _service(value: Any, where: str) -> Service:
    fields = _fields(value, where, "name image", "environment command")
    return _container(_text(fields["name"], f"{where}.name", _NAME), fields, where)


def _container(name: str, fields: dict[str, Any], where: str) -> Service:
    environment = fields.get("environment", {})
    if not isinstance(environment, dict):
        raise ManifestError(f"{where}.environment", "must be an object")
    return Service(
        name=name,
        image=_text(fields["image"], f"{where}.image", _IMAGE),
        environment=tuple((_text(key, f"{where}.environment", _VARIABLE), _argument(text, f"{where}.environment.{key}"))
                          for key, text in environment.items()),
        command=_list(fields["command"], f"{where}.command", _argument) if "command" in fields else (),
    )


def _argument(value: Any, where: str) -> str:
    """Unlike other texts it may be empty."""
    if not isinstance(value, str) or not (value.isprintable() or not value):
        raise ManifestError(where, "must be text on one line")
    return value
