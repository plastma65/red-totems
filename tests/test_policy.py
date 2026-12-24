# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
import dataclasses
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import pytest
from conftest import EXAMPLE, WORKING_HOURS, encode
from hypothesis import given, settings
from hypothesis import strategies as st

from red_totems.manifest import parse
from red_totems.policy import Reason, Request, decide, denies, matches, path_readings

POLICY = parse(encode(EXAMPLE)).policy
GOOD = Request("staging.example.vn", "203.0.113.5", 443, "GET", "/products?id=1")


def reason(policy=POLICY, now=WORKING_HOURS, **changes):
    decision = decide(policy, dataclasses.replace(GOOD, **changes), now)
    assert decision.allowed == (decision.reason is Reason.ALLOWED)
    return decision.reason


def scope(**fields):
    return parse(encode({**EXAMPLE, "scope": {**EXAMPLE["scope"], **fields}})).policy


def test_a_request_in_scope_is_allowed():
    assert reason() is Reason.ALLOWED
    assert reason(host="STAGING.example.vn.") is Reason.ALLOWED


@pytest.mark.parametrize("changes, expected", [
    ({"host": "example.vn"}, Reason.HOST),
    ({"host": "staging.example.vn.evil.test"}, Reason.HOST),
    ({"host": "x.staging.example.vn"}, Reason.HOST),
    ({"host": "203.0.113.5"}, Reason.HOST),
    ({"host": ""}, Reason.HOST),
    ({"port": 80}, Reason.PORT),
    ({"address": "203.0.113.16"}, Reason.ADDRESS),
    ({"address": "8.8.8.8"}, Reason.ADDRESS),
    ({"method": "TRACE"}, Reason.METHOD),
    ({"method": "CONNECT"}, Reason.METHOD),
    ({"method": "get"}, Reason.METHOD),
    ({"method": "DELETE", "path": "/api/notes/1"}, Reason.STATE_CHANGE),
    ({"method": "PUT", "path": "/api/users/1"}, Reason.STATE_CHANGE),
    ({"method": "PUT", "path": "/api/notes/../users/1"}, Reason.STATE_CHANGE),
    ({"method": "PUT", "path": "/api/notes/%2e%2e/users/1"}, Reason.STATE_CHANGE),
    ({"method": "POST", "path": "/api/users/1", "overrides": ("DELETE",)}, Reason.STATE_CHANGE),
    ({"method": "POST", "overrides": ("PURGE",)}, Reason.METHOD),
    ({"path": "/payment/1"}, Reason.PATH_DENIED),
    ({"path": "/payment"}, Reason.PATH_DENIED),
    ({"path": "/admin/delete-user"}, Reason.PATH_DENIED),
    ({"path": "*"}, Reason.PATH_UNCLEAR),
    ({"path": ""}, Reason.PATH_UNCLEAR),
    ({"path": "http://other.test/"}, Reason.PATH_UNCLEAR),
    ({"path": "/" + "a" * 9000}, Reason.PATH_UNCLEAR),
    ({"path": "/a%00b"}, Reason.PATH_UNCLEAR),
    ({"path": "/a%c0%afb"}, Reason.PATH_UNCLEAR),
    ({"path": "/%" + "25" * 20 + "41"}, Reason.PATH_UNCLEAR),
    ({"path": "/a\udcff"}, Reason.PATH_UNCLEAR),
    ({"address": "not an address"}, Reason.CHECK_FAILED),
    ({"path": None}, Reason.CHECK_FAILED),
])
def test_each_refusal_has_its_reason(changes, expected):
    assert reason(**changes) is expected


@pytest.mark.parametrize("changes", [
    {"method": "POST", "path": "/login"}, {"method": "PUT", "path": "/api/notes/1"},
    {"path": "/payments"}, {"path": "/a%20b/c%2Bd"}, {"path": "/100%"}, {"path": "/tìm-kiếm"},
    {"path": "/search?next=/payment/1&q=%00%ff"}, {"path": "/a/../b"},
])
def test_ordinary_requests_are_not_refused(changes):
    assert reason(**changes) is Reason.ALLOWED


# --- time ---

@pytest.mark.parametrize("now, expected", [
    (POLICY.valid_from - timedelta(seconds=1), Reason.NOT_YET_VALID),
    (POLICY.valid_until, Reason.EXPIRED),
    (datetime(2027, 1, 12, 1, 59, 59, tzinfo=timezone.utc), Reason.OUTSIDE_WINDOW),  # 08:59:59
    (datetime(2027, 1, 12, 2, 0, tzinfo=timezone.utc), Reason.ALLOWED),  # 09:00
    (datetime(2027, 1, 12, 9, 59, 59, tzinfo=timezone.utc), Reason.ALLOWED),  # 16:59:59
    (datetime(2027, 1, 12, 10, 0, tzinfo=timezone.utc), Reason.OUTSIDE_WINDOW),  # 17:00
    (datetime(2027, 1, 16, 3, 0, tzinfo=timezone.utc), Reason.OUTSIDE_WINDOW),  # Saturday
    (datetime(2027, 1, 12, 3, 0), Reason.CHECK_FAILED),  # no time zone
])
def test_time_limits(now, expected):
    assert reason(now=now) is expected


def test_the_day_is_the_local_one():
    window = {"tz": "Asia/Ho_Chi_Minh", "days": ["wed"], "from": "00:00", "to": "24:00"}
    policy = parse(encode({**EXAMPLE, "valid": {**EXAMPLE["valid"], "windows": [window]}})).policy
    assert reason(policy, now=datetime(2027, 1, 12, 16, 59, tzinfo=timezone.utc)) is Reason.OUTSIDE_WINDOW
    assert reason(policy, now=datetime(2027, 1, 12, 17, 0, tzinfo=timezone.utc)) is Reason.ALLOWED


# --- addresses ---

INTERNAL = ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "::1", "fd00::1", "::ffff:10.1.2.3"]
NEVER = ["0.0.0.0", "169.254.169.254", "100.100.100.200", "224.0.0.1", "255.255.255.255", "::", "fe80::1", "ff02::1",
         "fd00:ec2::254", "::ffff:169.254.169.254", "2002:a9fe:a9fe::1", "64:ff9b::a9fe:a9fe", "::a9fe:a9fe",
         "168.63.129.16", "fd00:ec2::23", "fd20:ce::254", "fd00:42::42"]


@pytest.mark.parametrize("address", INTERNAL + NEVER)
@pytest.mark.parametrize("listed", [None, ["0.0.0.0/0", "::/0"]])
def test_internal_addresses_are_refused_unless_named(address, listed):
    target = {"host": GOOD.host, "ports": [443], **({"addresses": listed} if listed else {})}
    assert reason(scope(allow=[target]), address=address) is Reason.ADDRESS


@pytest.mark.parametrize("address", INTERNAL)
def test_internal_addresses_are_allowed_when_named(address):
    named = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.1.0/24", "100.64.0.0/10", "::1/128", "fd00::/16"]
    assert reason(scope(allow=[{"host": GOOD.host, "ports": [443], "addresses": named}]), address=address) is Reason.ALLOWED


@pytest.mark.parametrize("address", NEVER)
def test_some_addresses_are_never_allowed(address):
    named = ["10.0.0.0/8", "100.64.0.0/10", "fc00::/7", "0.0.0.0/0", "::/0"]
    assert reason(scope(allow=[{"host": GOOD.host, "ports": [443], "addresses": named}]), address=address) is Reason.ADDRESS


def test_public_addresses_are_allowed_when_none_are_listed():
    policy = scope(allow=[{"host": GOOD.host, "ports": [443]}])
    assert reason(policy, address="8.8.8.8") is Reason.ALLOWED
    assert reason(policy, address="2606:4700::1111") is Reason.ALLOWED


def test_a_target_given_as_an_address_reaches_only_that_address():
    policy = scope(allow=[{"host": "8.8.8.8", "ports": [443]}], state_changes=[])
    assert reason(policy, host="8.8.8.8", address="8.8.8.8") is Reason.ALLOWED
    assert reason(policy, host="8.8.8.8", address="8.8.4.4") is Reason.ADDRESS


def test_ports_and_addresses_belong_to_their_own_target():
    policy = scope(allow=[{"host": GOOD.host, "ports": [443], "addresses": ["8.8.8.0/24"]},
                          {"host": GOOD.host, "ports": [8443], "addresses": ["9.9.9.0/24"]}])
    assert reason(policy, port=8443, address="8.8.8.8") is Reason.ADDRESS


# --- paths ---

DISGUISES = [
    "/PAYMENT/1", "//payment/1", "/./payment/1", "/x/../payment/1", "/payment/./1", "/%70ayment/1", "/%2570ayment/1",
    "/%25%37%30ayment/1", "/x/%2e%2e/payment/1", "/x/..%2fpayment/1", "/x%2f..%2fpayment/1", "/x/..;/payment/1",
    "/x/..;a=b/payment/1", "/payment;a=b/1", "/;/payment/1", "/\\payment/1", "/x\\..\\payment\\1", "/%5cpayment/1",
    "/payment./1", "/payment%20/1", "/x/..%20/payment/1", "/%u0070ayment/1", "/%u2215payment/../payment/1",
    "/\uff50ayment/1", "/%ef%bd%90ayment/1", "/x/\uff0e\uff0e/payment/1", "/\u2025/payment/1", "/pay\u017fment/../payment",
    "/x/../../../payment/1", "/payment/", "/payment%2f1", "/payment%3fx", "/payment#x", "/x#/../payment/1", "/payment%23x",
    "/payment/../x", "/payment/%2e%2e/x",
]


@pytest.mark.parametrize("path", DISGUISES)
def test_disguised_paths_do_not_slip_past_a_deny_rule(path):
    assert reason(path=path) is Reason.PATH_DENIED


def test_empty_segments_count_both_ways():
    policy = scope(deny_paths=["/a/payment"])
    assert reason(policy, path="/a//../payment") is Reason.PATH_DENIED
    assert reason(scope(deny_paths=["/payment"]), path="/a//../payment") is Reason.PATH_DENIED


# Each step rewrites a path into one that some server reads as the same path.
def _encode_some(draw, path):
    return "".join(f"%{ord(c):02x}" if ord(c) < 128 and c != "%" and draw(st.booleans()) else c for c in path)


STEPS = {
    "encode": _encode_some,
    "encode percent signs": lambda draw, path: path.replace("%", "%25"),
    "encode slashes": lambda draw, path: path[0] + quote(path[1:], safe="%"),
    "upper case": lambda draw, path: path.upper(),
    "extra slash": lambda draw, path: path.replace("/", "//", draw(st.integers(1, 3))),
    "dot segment": lambda draw, path: path.replace("/", "/./", 1),
    "up and back": lambda draw, path: draw(st.sampled_from(["/x/..", "/x/..;", "/x/..;a=b", "/x\\..", "/x/%2e%2e", "/.."])) + path,
    "parameter": lambda draw, path: path.replace("/", ";a=1/", 2).removeprefix(";a=1"),
    "backslash": lambda draw, path: path[0] + path[1:].replace("/", "\\"),
    "full width": lambda draw, path: path.replace("a", "\uff41").replace(".", "\uff0e"),
}


@st.composite
def disguised(draw, path):
    for name in draw(st.lists(st.sampled_from(sorted(STEPS)), max_size=4)):
        path = STEPS[name](draw, path)
        if not path.startswith("/"):  # the first slash has to stay for it to be a request
            path = "/" + path
    return path


@settings(max_examples=1500, deadline=None)
@given(disguised("/payment/charge"))
def test_no_combination_of_disguises_slips_past_a_deny_rule(path):
    assert reason(path=path) in (Reason.PATH_DENIED, Reason.PATH_UNCLEAR), path


@settings(max_examples=500, deadline=None)
@given(disguised("/api/users/1"))
def test_no_disguise_turns_another_path_into_a_permitted_change(path):
    assert reason(method="PUT", path=path) in (Reason.STATE_CHANGE, Reason.PATH_UNCLEAR), path


@settings(max_examples=500, deadline=None)
@given(st.text(max_size=60), st.text(max_size=60))
def test_decide_never_raises(host, path):
    assert not reason(host=host, path=path) is Reason.ALLOWED
    reason(path="/" + path)


def test_hostile_input_does_not_slow_a_decision():
    policy = scope(deny_paths=["/*a*b*c*d*e*f"])
    began = time.perf_counter()
    for path in ("/" + "a" * 8000, "/" + "a/../" * 1600, "/" + "%25" * 2600, "/" + ";a" * 4000):
        decide(policy, dataclasses.replace(GOOD, path=path), WORKING_HOURS)
    assert time.perf_counter() - began < 5


@pytest.mark.parametrize("pattern, text, expected", [
    ("/a", "/a", True), ("/a", "/ab", False), ("/a*", "/a", True), ("/a*b", "/axxb", True), ("/a*b", "/a", False),
    ("/ab*b", "/ab", False), ("/*/x/*", "/1/x/2", True), ("/*/x/*", "/1/y/2", False), ("*a*a", "a", False),
])
def test_star_matching(pattern, text, expected):
    assert matches(pattern, text) is expected


def test_a_folder_rule_covers_the_folder_itself():
    assert denies("/a/*", "/a") and denies("/a/", "/a") and denies("/*", "/") and not denies("/a", "/a/b")


def test_readings_of_a_plain_path_are_just_that_path():
    assert path_readings("/a/b?c=d") == {"/a/b"}
