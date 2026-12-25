# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
import json
import re

import pytest
from conftest import encode

from red_totems.manifest import MODELS, ManifestError, parse


def change(manifest, path, value):
    """Set one field, given as "scope.allow.0.host"; `...` removes it."""
    *parents, last = [int(part) if part.isdigit() else part for part in path.split(".")]
    for part in parents:
        manifest = manifest[part]
    if value is ...:
        del manifest[last]
    else:
        manifest[last] = value


def test_the_example_is_valid(example):
    manifest = parse(encode(example))
    assert (manifest.id, manifest.client, manifest.approver) == ("ENG-2027-001", "Công ty TNHH Ví Dụ", "Nguyễn Văn A")
    assert manifest.limits.requests_per_second == 3 and manifest.models == ("self-hosted",)
    assert manifest.limits.steps == 100  # when it is left out


def test_the_steps_and_the_models_can_be_set(example):
    example["limits"]["steps"], example["data"]["models"] = 7, ["claude-api", "claude-code", "openai-api", "gemini-api", "gemini-free"]
    manifest = parse(encode(example))
    assert manifest.limits.steps == 7 and manifest.models == MODELS[1:]


@pytest.mark.parametrize("path", [
    "extra", "client.extra", "approver.public_key", "operator.extra", "valid.window", "valid.windows.0.extra", "scope.deny_path",
    "scope.allow.0.adresses", "scope.state_changes.0.extra", "limits.request_per_second", "data.extra", "emergency.0.extra",
])
def test_an_unknown_field_anywhere_is_refused(example, path):
    change(example, path, "x")
    with pytest.raises(ManifestError) as refused:
        parse(encode(example))
    assert refused.value.reason == "unknown_field" and path.rsplit(".", 1)[-1] in refused.value.detail


@pytest.mark.parametrize("path", [
    "schema", "id", "client", "approver.key_id", "valid", "valid.until", "scope", "scope.allow", "scope.allow.0.ports",
    "limits", "limits.minutes", "limits.usd", "data", "emergency", "emergency.0.phone",
])
def test_a_missing_field_is_refused(example, path):
    change(example, path, ...)
    with pytest.raises(ManifestError, match="missing"):
        parse(encode(example))


@pytest.mark.parametrize("path, value", [
    ("schema", "engagement/2"), ("id", "../x"), ("id", "a b"), ("id", 5), ("client.name", " "), ("client.name", "a\u202eb"),
    ("client.name", "a\nb"), ("client.roe_sha256", "abc"), ("approver.key_id", "sha256:ABC"),
    ("valid.from", "2027-01-10"), ("valid.from", "2027-01-10T01:00:00+07:00"), ("valid.from", "2027-02-30T01:00:00Z"),
    ("valid.until", "2027-01-10T01:00:00Z"), ("valid.until", "2029-01-10T01:00:00Z"), ("valid.windows", []),
    ("valid.windows.0.tz", "Asia/Hanoi"), ("valid.windows.0.tz", "../etc/passwd"), ("valid.windows.0.days", []),
    ("valid.windows.0.days", ["Mon"]), ("valid.windows.0.days", [["mon"]]), ("valid.windows.0.to", "08:00"),
    ("valid.windows.0.to", "25:00"), ("valid.windows.0.from", "9:00"),
    ("scope.allow", []), ("scope.allow", {}), ("scope.allow.0", "staging.example.vn"),
    *(("scope.allow.0.host", host) for host in (
        "*", "*.example.vn", "Example.vn", "example.vn.", "example.vn:443", "https://example.vn", "a/b", "a@b", "", "a..b",
        "127.1", "0x7f.1", "010.0.0.1", "2130706433", "[::1]", "0:0:0:0:0:0:0:1", "ví-dụ.vn", "-a.vn", "a" * 64 + ".vn")),
    *(("scope.allow.0.ports", ports) for ports in ([], [0], [65536], ["443"], [True], [443.0], 443)),
    *(("scope.allow.0.addresses", [network]) for network in (
        "203.0.113.5/28", "example.vn", 5, "169.254.169.254/32", "169.254.0.0/16", "224.0.0.0/8", "fe80::/64")),
    ("scope.allow.0.addresses", []),
    *(("scope.deny_paths", [rule]) for rule in ("payment", "/a%2fb", "/a\\b", "/a;b", "/a?b", "/a#b", "//a", "/a/../b", "/a./b", "/a ", 5)),
    ("scope.state_changes.0.host", "other.example.vn"), ("scope.state_changes.0.methods", ["GET"]),
    ("scope.state_changes.0.methods", []), ("scope.state_changes.0.path", "api"),
    ("limits.requests_per_second", 0), ("limits.requests_per_second", 51), ("limits.requests_per_second", True),
    ("limits.requests_per_second", "3"), ("limits.minutes", 1.5), ("limits.minutes", 0), ("limits.minutes", 1441), ("limits.usd", -1),
    ("limits.usd", 10**400), ("limits.requests_per_second", 10**400),  # too large for a float
    ("limits.steps", 0), ("limits.steps", 1001), ("limits.steps", None), ("data.models", []), ("data.models", ["self hosted"]),
    ("data.models", ["Claude-API"]), ("data.models", ["*"]), ("data.models", [["self-hosted"]]), ("data.retention_days", 0), ("emergency", []),
])
def test_a_wrong_value_is_refused(example, path, value):
    change(example, path, value)
    with pytest.raises(ManifestError) as refused:
        parse(encode(example))
    assert refused.value.reason == "manifest_invalid"
    # Refused for this field (or its parent or an entry in it), not because the change upset another rule.
    where, field = refused.value.detail.split(":", 1)[0], re.sub(r"\.(\d+)", r"[\1]", path)
    assert where.startswith(field) or field.startswith(where), refused.value.detail


def test_the_message_about_a_time_shows_what_one_looks_like(example):
    change(example, "valid.from", "2027-01-10T08:00:00+07:00")
    with pytest.raises(ManifestError, match="UTC like 2027-01-10T01:00:00Z"):
        parse(encode(example))


@pytest.mark.parametrize("data", [
    b"", b"[]", b"null", b"{", b"\xff", b"\xef\xbb\xbf{}", b"[" * 100_000, b" " * (1 << 20) + b"{}",
])
def test_what_is_not_a_json_object_is_refused(data):
    with pytest.raises(ManifestError):
        parse(data)


def test_a_field_given_twice_is_refused(example):
    text = json.dumps(example).replace('"minutes": 120', '"minutes": 1, "minutes": 120')
    with pytest.raises(ManifestError, match="twice"):
        parse(text.encode())


@pytest.mark.parametrize("number", ["NaN", "Infinity", "1e999"])
def test_numbers_have_to_be_finite(example, number):
    with pytest.raises(ManifestError):
        parse(json.dumps(example).replace('"usd": 20', f'"usd": {number}').encode())
