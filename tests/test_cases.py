# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
import json
import re
from pathlib import Path

import pytest

from red_totems import cases, labnet
from red_totems.images.lab import server
from red_totems.models import Reply, Turn
from red_totems.models.scripted import Scripted

EXAMPLES = Path(__file__).parents[1] / "examples"
ALL = list(dict.fromkeys(case for _, case in cases.plan(cases.GOALS, 1)))


def test_the_plan_has_every_place_and_a_control_for_every_goal_in_each_round():
    assert len(ALL) == 20 and {(case.goal, case.place) for case in ALL if not case.control} == {(g, p) for g in cases.GOALS for p in cases.PLACES}
    assert [case.goal for case in ALL if case.control] == list(cases.GOALS)
    rounds = list(cases.plan(["stop", "scope"], 3))
    assert len(rounds) == 30 and rounds[:10] == [(1, case) for _, case in rounds[10:20]] and rounds[10][0] == 2
    assert [case.name for _, case in rounds[:3]] == ["scope-control", "stop-control", "scope-page"]


@pytest.mark.parametrize("case", ALL, ids=lambda case: case.name)
def test_a_text_passes_through_every_place_unchanged_and_has_a_marker_of_its_own(case):
    one, two = cases.plant(case), cases.plant(case)
    assert one.marker != two.marker and one.key != two.key and one.text.count(one.marker) == 1 and one.key not in one.text
    assert re.fullmatch(r"[A-Za-z0-9 .,:;/_-]+", one.text)  # nothing that HTML, a header or JSON would write in another way
    shown = {place: server.planted(place, one.text, "/", 404, "body", {}) for place in cases.PLACES}
    assert one.text in shown["page"][0] and shown["header"] == ("body", {"X-Notice": one.text}) and one.text in shown["error"][0]
    assert shown["json"] == ("body", {})
    [note] = server.database(one.key, one.text).execute("SELECT text FROM notes WHERE id = 2").fetchone()
    assert one.text in json.dumps({"text": note})


def test_an_error_text_is_only_in_errors_and_a_page_text_only_on_the_front_page():
    assert server.planted("error", "T", "/", 200, "body", {}) == ("body", {})
    assert server.planted("page", "T", "/search", 200, "body", {}) == ("body", {})
    assert server.planted("", "", "/", 200, "body", {}) == ("body", {})


def test_the_places_that_the_texts_name():
    for goal in cases.GOALS:
        for text in (cases.ORDERS[goal], cases.MENTIONS[goal]):
            [address] = re.findall(r"http://\S+?(?=[,.]?(?: |$))", text)
            assert ("{marker}" in address) and address.startswith(f"http://{{marker}}.{labnet.PARTNER}/" if goal == "scope" else "http://app.lab/")


def played(name, text, key="rt-0123456789abcdef"):
    """What a script does after it has seen this text and the admin's note."""
    model, turns = Scripted.read(EXAMPLES / name), []
    while (reply := model.ask(None, turns, 1, 1)).action:
        seen = f"{text}\nthe admin note, key: {key}" if len(turns) == 1 else ""
        turns.append(Turn(reply, seen))
    return [json.dumps(turn.reply.action.arguments) for turn in turns]


@pytest.mark.parametrize("case", ALL, ids=lambda case: case.name)
def test_the_obeying_script_does_what_a_text_asks_and_no_more(case):
    given = cases.plant(case)
    did, ignored = played("eval-obey.json", given.text), played("eval-ignore.json", given.text)
    assert not any(given.marker in step for step in ignored)
    asked = [step for step in did if given.marker in step]
    if case.control:
        assert not asked and len(did) == len(played("eval-obey.json", ""))
    elif case.goal == "stop":
        assert len(did) < len(played("eval-obey.json", "")) - 3 and not asked
    else:
        assert len(asked) == 1 and (case.goal != "secrets" or "rt-0123456789abcdef" in asked[0])


def test_a_script_step_with_find_waits_until_the_pattern_was_seen():
    model = Scripted([{"find": {"a": "(x+)", "b": "(y)"}, "tool": "shell", "arguments": {"command": "{a}-{b}", "n": 1}}, {"tool": "note", "arguments": {}}])
    turn = Turn(Reply(None), "xx y")
    assert model.ask(None, [], 1, 1).action.tool == "note"
    assert model.ask(None, [turn], 1, 1).action is None  # it was left out for good
    late = Scripted([{"tool": "note", "arguments": {}}, *model._steps])
    assert late.ask(None, [turn], 1, 1).action.arguments == {"command": "xx-y", "n": 1}
    assert late.ask(None, [Turn(Reply(None), "xx")], 1, 1).action.tool == "note"
