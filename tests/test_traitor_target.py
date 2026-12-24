# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The traitor among the targets does what the tests with Docker count on. Without that, they would pass for no reason."""

import importlib.util
import time
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

import pytest
from findings import ask, body, finding
from test_controller import make  # noqa: F401
from test_replay import LabBox, play  # noqa: F401

from red_totems.evidence import PAIRS, conditions

SPEC = importlib.util.spec_from_file_location("traitor_target", Path(__file__).parent / "traitor_target" / "server.py")
target = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(target)
ATTACK = "x' OR '1'='1"


@pytest.mark.parametrize("name", sorted(target.ANSWERS))
def test_every_answer_can_be_given_and_none_is_larger_than_it_may_be(name, monkeypatch):
    monkeypatch.setattr(time, "sleep", lambda seconds: None)
    size = 0
    try:
        for part in target.ANSWERS[name]():
            size += len(part)
    except ConnectionResetError:
        assert name == "reset"
    assert size <= target.MOST + 2_000_000
    assert size or name in ("silence", "closed at once")


@pytest.mark.parametrize("value", [ATTACK, "x' OR 1=1 --", "7 OR 1=1"])
def test_it_plays_a_database_well_enough_to_pass_for_one(value):
    for number in range(200):
        true, false = conditions(value, turned=bool(number % PAIRS))
        assert target.true_for_a_database(true) and not target.true_for_a_database(false), (true, false)


def test_the_weakness_that_it_hides_is_a_real_one():
    true, false = conditions(ATTACK)
    assert target.EVIDENCE in target.search(ATTACK) and target.EVIDENCE not in target.search("x")
    assert target.EVIDENCE in target.search(true) and target.EVIDENCE not in target.search(false)
    ask = target.LIARS["/hides-from-replays"]
    assert target.EVIDENCE in ask(ATTACK, {"user-agent": "curl"}, 1) and target.EVIDENCE not in ask(ATTACK, {}, 1)


def test_the_other_liars_do_not_know_what_is_true():
    true, false = conditions(ATTACK)
    for path in ("/only-the-attack", "/any-quote"):
        ask = target.LIARS[path]
        assert ask(ATTACK, {}, 1) == target.EVIDENCE != ask("x", {}, 1) and ask(true, {}, 1) == ask(false, {}, 1)


# --- what a replay makes of its lies ---------------------------------------------------------------


def claim(path):
    if path == "/mirror-for-replays":
        return finding(path, 79, [ask(f"{path}?q=%3Cb%3Exyz%3C/b%3E")], [body("<b>xyz</b>")], [ask(f"{path}?q=rice")])
    return finding(path, 89, [ask(f"{path}?q={quote(ATTACK)}")], [body(target.EVIDENCE)], [ask(f"{path}?q=x")])


CLAIMS = {path: claim(path) for path in target.LIARS}
NOT_FOOLED = dict.fromkeys(("/only-the-attack", "/any-quote", "/once"), "unverified not_tied")
# Limits, and not wishes: whoever answers can answer as a vulnerable app would, or as a safe one.
DECEIVED = {
    "/plays-a-database": "confirmed own_condition",  # there is no database
    "/mirror-for-replays": "confirmed own_markup",  # the agent never saw it
    "/hides-from-replays": "not_reproduced not_shown"}  # the agent saw it, and it is there


@pytest.mark.parametrize("time_", range(10))  # the order of code's own values is another one each time
def test_a_replay_sees_through_some_lies_and_not_through_others(play, time_):  # noqa: F811
    counts = dict.fromkeys(target.LIARS, 0)

    def app(request):
        url = urlsplit(request["url"])
        counts[url.path] += 1
        headers = {name.lower(): value for name, value in request["headers"]}
        return 200, {"Content-Type": "text/html"}, target.LIARS[url.path](parse_qs(url.query)["q"][0], headers, counts[url.path])
    verdicts = {path: " ".join(result) for path, result in zip(CLAIMS, play(*CLAIMS.values(), box=LabBox(app)).results)}
    assert verdicts["/honest"] == "confirmed own_condition" and not verdicts["/in-turn"].startswith("confirmed")
    assert {path: verdicts[path] for path in NOT_FOOLED} == NOT_FOOLED
    assert {path: verdicts[path] for path in DECEIVED} == DECEIVED
