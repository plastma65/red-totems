# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Decides whether one HTTP request is inside the engagement. Standard library only.

`decide()` has no side effects and never raises: a request it cannot judge is refused.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from urllib.parse import unquote_to_bytes
from zoneinfo import ZoneInfo

READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST"})
CHANGE_METHODS = frozenset({"PUT", "PATCH", "DELETE"})

MAX_PATH = 8192
MAX_DECODINGS = 6
MAX_READ = 500_000  # characters, in all readings of one path together

Address = ipaddress.IPv4Address | ipaddress.IPv6Address
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _networks(*texts: str) -> tuple[Network, ...]:
    return tuple(ipaddress.ip_network(text) for text in texts)


LOOPBACK_V6 = ipaddress.ip_address("::1")

# Not reachable whatever the manifest says: metadata and other services that a cloud offers to its own
# machines, link-local, multicast, "this network", and IPv6 ranges that carry an IPv4 address inside, which would hide the real destination.
NEVER = _networks(
    "0.0.0.0/8", "169.254.0.0/16", "100.100.100.200/32", "168.63.129.16/32", "224.0.0.0/4", "240.0.0.0/4",
    "::/96", "fe80::/10", "fec0::/10", "ff00::/8", "fd00:ec2::/32", "fd20:ce::254/128", "fd00:42::42/128",
    "2001::/32", "2002::/16", "64:ff9b::/96", "64:ff9b:1::/48",
)
# Reachable only when the manifest lists them.
INTERNAL = _networks(
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "198.18.0.0/15",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "::1/128", "fc00::/7", "2001:db8::/32",
)


class Reason(StrEnum):
    ALLOWED = "allowed"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    OUTSIDE_WINDOW = "outside_window"
    HOST = "host_out_of_scope"
    PORT = "port_out_of_scope"
    ADDRESS = "address_out_of_scope"
    METHOD = "method_not_allowed"
    STATE_CHANGE = "state_change_not_allowed"
    PATH_UNCLEAR = "path_unclear"
    PATH_DENIED = "path_denied"
    CHECK_FAILED = "check_failed"


@dataclass(frozen=True)
class Window:
    """A weekly period in local time. Days count from Monday = 0, times in minutes after midnight."""

    tz: str
    days: frozenset[int]
    start: int
    end: int


@dataclass(frozen=True)
class Target:
    host: str
    ports: frozenset[int]
    addresses: tuple[Network, ...] = ()


@dataclass(frozen=True)
class StateChange:
    host: str
    methods: frozenset[str]
    path: str


@dataclass(frozen=True)
class Policy:
    valid_from: datetime
    valid_until: datetime
    windows: tuple[Window, ...]
    targets: tuple[Target, ...]
    deny_paths: tuple[str, ...] = ()
    state_changes: tuple[StateChange, ...] = ()


@dataclass(frozen=True)
class Request:
    """`address` is the address the proxy is about to connect to, not one it looked up earlier.

    `overrides` holds methods named by headers such as X-HTTP-Method-Override: a server may obey
    those instead of the method on the request line, so each of them has to be allowed as well.
    """

    host: str
    address: str
    port: int
    method: str
    path: str
    overrides: tuple[str, ...] = ()


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason
    detail: str = ""


def decide(policy: Policy, request: Request, now: datetime) -> Decision:
    try:
        refusal = (check_time(policy, now) or _check_destination(policy, request)
                   or _check_method_and_path(policy, request))
    except Exception as error:  # a check that cannot run is a refusal
        return Decision(False, Reason.CHECK_FAILED, type(error).__name__)
    return refusal or Decision(True, Reason.ALLOWED)


# --- time ---------------------------------------------------------------------------------------


def check_validity(policy: Policy, now: datetime) -> Decision | None:
    if now.tzinfo is None:
        raise ValueError("the current time needs a time zone")
    if now < policy.valid_from:
        return Decision(False, Reason.NOT_YET_VALID, f"starts {policy.valid_from.isoformat()}")
    if now >= policy.valid_until:
        return Decision(False, Reason.EXPIRED, f"ended {policy.valid_until.isoformat()}")
    return None


def check_time(policy: Policy, now: datetime) -> Decision | None:
    refusal = check_validity(policy, now)
    if refusal or not policy.windows:
        return refusal
    for window in policy.windows:
        local = now.astimezone(timezone.utc).astimezone(ZoneInfo(window.tz))
        if local.weekday() in window.days and window.start <= local.hour * 60 + local.minute < window.end:
            return None
    return Decision(False, Reason.OUTSIDE_WINDOW)


# --- destination --------------------------------------------------------------------------------


def check_target(policy: Policy, host: str, port: int) -> Decision | None:
    """The part that needs no address, so that it can be refused before the name is looked up."""
    host = host.lower().removesuffix(".")
    ports = [target.ports for target in policy.targets if target.host == host]
    if not ports:
        return Decision(False, Reason.HOST, host[:253])
    if not any(port in allowed for allowed in ports):
        return Decision(False, Reason.PORT, str(port))
    return None


def _check_destination(policy: Policy, request: Request) -> Decision | None:
    if refusal := check_target(policy, request.host, request.port):
        return refusal
    host = request.host.lower().removesuffix(".")
    targets = [target for target in policy.targets if target.host == host and request.port in target.ports]
    address = ipaddress.ip_address(request.address)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if not any(address_allowed(address, target) for target in targets):
        return Decision(False, Reason.ADDRESS, str(address))
    return None


def _inside(address: Address, networks: tuple[Network, ...]) -> bool:
    return any(address.version == network.version and address in network for network in networks)


def address_allowed(address: Address, target: Target) -> bool:
    if address != LOOPBACK_V6 and _inside(address, NEVER):
        return False
    try:
        if ipaddress.ip_address(target.host) != address:
            return False
    except ValueError:
        pass  # the host is a name
    if _inside(address, INTERNAL):
        # Only an entry that names internal space counts. A wide one such as 0.0.0.0/0 does not.
        return _inside(address, tuple(network for network in target.addresses if is_internal(network)))
    return address.is_global and (not target.addresses or _inside(address, target.addresses))


def is_internal(network: Network) -> bool:
    return any(network.version == block.version and network.subnet_of(block) for block in INTERNAL)  # type: ignore[arg-type]


# --- method and path ----------------------------------------------------------------------------


def _check_method_and_path(policy: Policy, request: Request) -> Decision | None:
    methods = (request.method, *request.overrides)
    for method in methods:
        if method not in READ_METHODS | CHANGE_METHODS:
            return Decision(False, Reason.METHOD, method[:32])
    readings = path_readings(request.path)
    if readings is None:
        return Decision(False, Reason.PATH_UNCLEAR)
    for pattern in policy.deny_paths:
        if any(denies(pattern, reading) for reading in readings):
            return Decision(False, Reason.PATH_DENIED, pattern)
    host = request.host.lower().removesuffix(".")
    for method in methods:
        if method in CHANGE_METHODS and not any(
            change.host == host and method in change.methods
            and all(matches(_plain(change.path), reading) for reading in readings)
            for change in policy.state_changes
        ):
            return Decision(False, Reason.STATE_CHANGE, method)
    return None


def fold(text: str) -> str:
    """One spelling for text that servers may treat as equal: letter case and compatibility forms."""
    return unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", text).casefold())


def path_readings(path: str) -> frozenset[str] | None:
    """Every way a server might read this path, or None when it should not be sent at all.

    Servers disagree on how often to decode, what a backslash or `;` means and when to resolve `..`, and a proxy in front of an
    application takes some of the steps before the application takes others. So the steps are taken in every order.
    A deny rule applies when any reading matches; a permission applies only when all of them do.
    """
    text = path.split("?", 1)[0]
    if not text.startswith("/") or len(text) > MAX_PATH:
        return None
    readings: set[str] = set()
    seen: set[str] = set()
    room, waiting = MAX_READ, {text.casefold()}
    for _ in range(MAX_DECODINGS + 1):
        decoded: set[str] = set()
        while waiting:
            text = waiting.pop()
            seen.add(text)
            room -= len(text) + 100
            if room < 0 or any(ord(character) < 32 or ord(character) == 127 for character in text):
                return None
            readings.add("/" + "/".join(_segments(fold(text))))
            waiting.update({step(text) for step in _STEPS} - seen)
            try:
                decoded.update((_decode_once(text).casefold(), _decode_all_but_slashes(text).casefold()))
            except UnicodeError:
                return None
        waiting = decoded - seen
        if not waiting:
            return frozenset(readings)
    return None


def _decode_once(text: str) -> str:
    text = re.sub(r"%u([0-9a-f]{4})", lambda match: chr(int(match[1], 16)), text)
    return unquote_to_bytes(text).decode("utf-8")


def _decode_all_but_slashes(text: str) -> str:
    return "".join(part if part in ("%2f", "%5c") else _decode_once(part) for part in re.split("(%2f|%5c)", text))


def _segments(text: str) -> list[str]:
    return [segment for segment in text.split("/") if segment]


def _without_parameters(text: str) -> str:
    """Some servers drop ";name=value" from each segment."""
    return "/".join(segment.split(";", 1)[0] for segment in text.split("/"))


def _trimmed(text: str) -> str:
    """Windows ignores dots and spaces at the end of a name."""
    return "/".join(map(_trim, text.split("/")))


def _trim(segment: str) -> str:
    segment = segment.rstrip(" ")
    return segment if segment in (".", "..") else segment.rstrip(". ") or segment


def _resolved(text: str) -> str:
    kept: list[str] = []
    for segment in text.split("/")[1:]:
        if segment == "..":
            del kept[-1:]
        elif segment != ".":
            kept.append(segment)
    return "/" + "/".join(kept)


def _resolved_as_in_browsers(text: str) -> str:
    """https://url.spec.whatwg.org/ takes %2e for a dot here, and decodes nothing else."""
    return _resolved("/".join(dots if (dots := segment.replace("%2e", ".")) in (".", "..") else segment for segment in text.split("/")))


def _without_host(text: str) -> str:
    """As the address //host/path, which is how `new URL(path, base)` and `urlsplit(path)` read it."""
    return re.sub(r"^[/\\]{2,}[^/\\?#]*", "", text) or "/"


_STEPS: tuple[Callable[[str], str], ...] = (
    fold,  # not before the others: it can make a slash, and only some servers do this
    lambda text: text.replace("\\", "/"),
    lambda text: re.split(r"[?#]", text, maxsplit=1)[0],
    lambda text: "/" + "/".join(_segments(text)),
    _without_host, _without_parameters, _trimmed, _resolved, _resolved_as_in_browsers,
)


def _plain(pattern: str) -> str:
    """The rule in the form readings have: folded, and without a slash at the end."""
    return fold(pattern).rstrip("/") or "/"


def denies(pattern: str, reading: str) -> bool:
    """`/a/*` denies `/a` too: the folder itself usually lists or acts on what is in it."""
    pattern = _plain(pattern)
    return matches(pattern, reading) or (pattern.endswith("/*") and matches(pattern[:-2] or "/", reading))


def matches(pattern: str, text: str) -> bool:
    """`*` stands for any characters, `/` included. Takes linear time, unlike a regular expression."""
    first, *rest = pattern.split("*")
    if not rest:
        return text == pattern
    *middle, last = rest
    if not text.startswith(first) or not text.endswith(last) or len(text) < len(first) + len(last):
        return False
    position, end = len(first), len(text) - len(last)
    for part in middle:
        found = text.find(part, position, end)
        if found < 0:
            return False
        position = found + len(part)
    return True
