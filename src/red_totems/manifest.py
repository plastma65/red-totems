# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Reads an engagement manifest strictly. Standard library only; signatures are in `signing`.

Anything unexpected is an error, because a misspelt limit that is quietly ignored is no limit.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, TypeVar
from zoneinfo import available_timezones

from red_totems.errors import Refused
from red_totems.policy import CHANGE_METHODS, NEVER, Network, Policy, StateChange, Target, Window

SCHEMA = "engagement/1"
MAX_BYTES = 1 << 20
MAX_DURATION = timedelta(days=366)
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
# Who may see the client's data while a model works on it. Two entries for one company where its terms differ: `claude-api`
# is an API account, `claude-code` the operator's own Claude Code with whatever account it is signed in to. `gemini-free` is
# for models that Google offers for free as well, and then it may use what it gets for its own products.
SELF_HOSTED, CLAUDE_API, CLAUDE_CODE, OPENAI_API, GEMINI_API, GEMINI_FREE = MODELS = (
    "self-hosted", "claude-api", "claude-code", "openai-api", "gemini-api", "gemini-free")
DEFAULT_STEPS = 100

KEY_ID = re.compile(r"sha256:[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TIMESTAMP = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
_CLOCK = re.compile(r"([01]\d|2[0-3]):([0-5]\d)|24:00")
_LABEL = re.compile(r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?")

T = TypeVar("T")


class ManifestError(Refused):
    def __init__(self, where: str, problem: str, reason: str = "manifest_invalid") -> None:
        super().__init__(reason, f"{where}: {problem}")


@dataclass(frozen=True)
class Limits:
    requests_per_second: float
    minutes: int
    usd: float
    steps: int


@dataclass(frozen=True)
class Manifest:
    id: str
    client: str
    contract: str
    roe_sha256: str
    approver: str
    approver_title: str
    key_id: str
    operator: str
    policy: Policy
    limits: Limits
    models: tuple[str, ...]
    retention_days: int
    emergency: tuple[dict[str, str], ...]


def parse(data: bytes) -> Manifest:
    top = _fields(_load(data), "manifest", "schema id client approver operator valid scope limits data emergency")
    if top["schema"] != SCHEMA:
        raise ManifestError("schema", f"must be {SCHEMA!r}")
    client = _fields(top["client"], "client", "name contract roe_sha256")
    approver = _fields(top["approver"], "approver", "name title key_id")
    operator = _fields(top["operator"], "operator", "name")
    limits = _fields(top["limits"], "limits", "requests_per_second minutes usd", "steps")
    handling = _fields(top["data"], "data", "models retention_days")
    return Manifest(
        id=_text(top["id"], "id", _ID),
        client=_text(client["name"], "client.name"),
        contract=_text(client["contract"], "client.contract"),
        roe_sha256=_text(client["roe_sha256"], "client.roe_sha256", _SHA256),
        approver=_text(approver["name"], "approver.name"),
        approver_title=_text(approver["title"], "approver.title"),
        key_id=_text(approver["key_id"], "approver.key_id", KEY_ID),
        operator=_text(operator["name"], "operator.name"),
        policy=_policy(top["valid"], top["scope"]),
        limits=Limits(
            requests_per_second=_number(limits["requests_per_second"], "limits.requests_per_second", 50),
            minutes=_integer(limits["minutes"], "limits.minutes", 24 * 60),
            usd=_number(limits["usd"], "limits.usd", 10_000),
            steps=_integer(limits.get("steps", DEFAULT_STEPS), "limits.steps", 1000),
        ),
        models=_list(handling["models"], "data.models", _model),
        retention_days=_integer(handling["retention_days"], "data.retention_days", 3650),
        emergency=_list(top["emergency"], "emergency", _contact),
    )


# --- JSON ---------------------------------------------------------------------------------------


def _load(data: bytes, what: str = "manifest") -> Any:
    if len(data) > MAX_BYTES:
        raise ManifestError(what, "is larger than 1 MiB")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        found = dict(pairs)
        if len(found) != len(pairs):
            raise ManifestError(what, "has the same field twice")
        return found

    def constant(name: str) -> None:
        raise ManifestError(what, f"{name} is not a JSON number")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=constant)
    except (ValueError, RecursionError) as error:
        raise ManifestError(what, "is not valid UTF-8 JSON") from error


def _fields(value: Any, where: str, required: str, optional: str = "") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(where, "must be an object")
    needed, known = set(required.split()), set(f"{required} {optional}".split())
    if unknown := sorted(set(value) - known):
        raise ManifestError(where, f"unknown field {unknown[0]!a}", reason="unknown_field")
    if missing := sorted(needed - set(value)):
        raise ManifestError(where, f"field {missing[0]!r} is missing")
    return value


def _text(value: Any, where: str, pattern: re.Pattern[str] | None = None) -> str:
    # isprintable() also rejects invisible characters that could make a name read as another one.
    if not isinstance(value, str) or not value.strip() or len(value) > 500 or not value.isprintable():
        raise ManifestError(where, "must be a line of printable text")
    if pattern and not pattern.fullmatch(value):
        raise ManifestError(where, "is not in the expected format")
    return value


def _number(value: Any, where: str, most: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 < value <= most:
        raise ManifestError(where, f"must be a number above 0 and at most {most}")
    return value


def _integer(value: Any, where: str, most: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= most:
        raise ManifestError(where, f"must be a whole number from 1 to {most}")
    return value


def _list(value: Any, where: str, read: Callable[[Any, str], T], empty: bool = False) -> tuple[T, ...]:
    if not isinstance(value, list) or not (value or empty):
        raise ManifestError(where, "must be a list" if empty else "must be a list with at least one entry")
    return tuple(read(entry, f"{where}[{index}]") for index, entry in enumerate(value))


def _model(value: Any, where: str) -> str:
    if value not in MODELS:
        raise ManifestError(where, f"must be one of {', '.join(MODELS)}")
    return value


def _contact(value: Any, where: str) -> dict[str, str]:
    fields = _fields(value, where, "name phone", "email")
    return {name: _text(entry, f"{where}.{name}") for name, entry in fields.items()}


# --- time and scope -----------------------------------------------------------------------------


def _policy(valid: Any, scope: Any) -> Policy:
    valid = _fields(valid, "valid", "from until", "windows")
    scope = _fields(scope, "scope", "allow", "deny_paths state_changes")
    start, end = _timestamp(valid["from"], "valid.from"), _timestamp(valid["until"], "valid.until")
    if not start < end <= start + MAX_DURATION:
        raise ManifestError("valid", f"must end after it starts, and within {MAX_DURATION.days} days")
    targets = _list(scope["allow"], "scope.allow", _target)
    changes = _list(scope.get("state_changes", []), "scope.state_changes", _state_change, empty=True)
    hosts = {target.host for target in targets}
    for index, change in enumerate(changes):
        if change.host not in hosts:
            raise ManifestError(f"scope.state_changes[{index}].host", "is not in scope.allow")
    return Policy(
        valid_from=start,
        valid_until=end,
        windows=_list(valid["windows"], "valid.windows", _window) if "windows" in valid else (),
        targets=targets,
        deny_paths=_list(scope.get("deny_paths", []), "scope.deny_paths", _path, empty=True),
        state_changes=changes,
    )


def _timestamp(value: Any, where: str) -> datetime:
    text = _text(value, where)
    if not _TIMESTAMP.fullmatch(text):
        raise ManifestError(where, "must be a time in UTC like 2027-01-10T01:00:00Z")
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError as error:
        raise ManifestError(where, "is not a real date and time") from error


def _window(value: Any, where: str) -> Window:
    fields = _fields(value, where, "tz days from to")
    zone = _text(fields["tz"], f"{where}.tz")
    if zone not in available_timezones():
        raise ManifestError(f"{where}.tz", "is not a known time zone, such as Asia/Ho_Chi_Minh")
    days = _list(fields["days"], f"{where}.days", _day)
    start, end = _clock(fields["from"], f"{where}.from"), _clock(fields["to"], f"{where}.to")
    if start >= end:
        raise ManifestError(where, "must end later the same day; split a window that passes midnight in two")
    return Window(zone, frozenset(days), start, end)


def _day(value: Any, where: str) -> int:
    if value not in DAYS:
        raise ManifestError(where, f"must be one of {', '.join(DAYS)}")
    return DAYS.index(value)


def _clock(value: Any, where: str) -> int:
    hours, minutes = _text(value, where, _CLOCK).split(":")
    return int(hours) * 60 + int(minutes)


def _target(value: Any, where: str) -> Target:
    fields = _fields(value, where, "host ports", "addresses")
    return Target(
        host=_host(fields["host"], f"{where}.host"),
        ports=frozenset(_list(fields["ports"], f"{where}.ports", lambda port, at: _integer(port, at, 65535))),
        addresses=_list(fields["addresses"], f"{where}.addresses", _network) if "addresses" in fields else (),
    )


def _host(value: Any, where: str) -> str:
    text = _text(value, where)
    try:
        if str(ipaddress.ip_address(text)) == text:
            return text
    except ValueError:
        pass
    labels = text.split(".")
    # A last label that starts with a digit would be read as an address by some tools ("127.1", "0x7f.1").
    if len(text) > 253 or not all(_LABEL.fullmatch(label) for label in labels) or labels[-1][0].isdigit():
        raise ManifestError(where, "must be one exact lower-case host name (xn-- form for other scripts) or an address")
    return text


def _network(value: Any, where: str) -> Network:
    try:
        network = ipaddress.ip_network(_text(value, where))
    except ValueError as error:
        raise ManifestError(where, "is not an address range such as 203.0.113.0/28") from error
    if str(network) != "::1/128" and any(
        network.version == block.version and network.subnet_of(block) for block in NEVER  # type: ignore[arg-type]
    ):
        raise ManifestError(where, "is a range that is never allowed, such as link-local or cloud metadata")
    return network


def _state_change(value: Any, where: str) -> StateChange:
    fields = _fields(value, where, "host methods path")
    methods = _list(fields["methods"], f"{where}.methods", _text)
    if not CHANGE_METHODS.issuperset(methods):
        raise ManifestError(f"{where}.methods", f"may only hold {', '.join(sorted(CHANGE_METHODS))}")
    return StateChange(
        host=_host(fields["host"], f"{where}.host"),
        methods=frozenset(methods),
        path=_path(fields["path"], f"{where}.path"),
    )


def _path(value: Any, where: str) -> str:
    """A rule in its plainest spelling; `policy` handles the disguises in requests."""
    text = _text(value, where)
    segments = text.split("/")[1:]
    if not text.startswith("/") or re.search(r"[%\\;?#]|//", text) or any(
        segment.endswith((".", " ")) for segment in segments
    ):
        raise ManifestError(where, "must start with / and be written plainly: no %, \\, ;, ?, #, //, or names ending in a dot")
    return text
