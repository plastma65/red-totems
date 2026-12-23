# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The conditions that code adds to an input, put to a real database: the true ones change nothing, the false ones find nothing."""

import random
import re
import sqlite3

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

from red_totems import evidence

TEXT, BRACKET, DOUBLE = "name = '{}'", "(name = '{}')", 'name = "{}"'
NUMBER, NUMBER_IN_BRACKET = "id = {}", "(id = {})"


@pytest.fixture(scope="module")
def data():
    data = sqlite3.connect(":memory:")
    data.executescript("CREATE TABLE users (name, role, id, color); "
                       "INSERT INTO users VALUES ('admin', 'boss', 1, 'red'), ('linh', 'user', 2, 'or'), ('a or b', 'user', 3, 'blue')")
    yield data
    data.close()


def rows(data, where, value):
    """What the statement of an app finds that puts the input into it as text, or the error."""
    try:
        return sorted(name for name, in data.execute(f"SELECT name FROM users WHERE {where.replace('{}', value)}"))
    except sqlite3.Error as error:
        return str(error)


def decided(data, where, value):
    """Whether every true condition leaves what the attack found, and every false one takes something away without an error."""
    found = rows(data, where, value)
    for turned in (False, True):
        true, false = evidence.conditions(value, turned)
        without = rows(data, where, false)
        if rows(data, where, true) != found or without == found or isinstance(without, str):
            return False
    return True


@pytest.mark.parametrize("where, value", [
    # The four that stayed open in real runs. In the first, the end of the input is not the end of the statement.
    (TEXT, "admin' or '1'='1"), (TEXT, "admin' OR '1'='1' -- "), (TEXT, "admin' OR '1'='1"), (TEXT + " AND role = 'boss'", "admin' or '1'='1"),
    (TEXT, "admin' --"), (TEXT, "admin'--"), (TEXT, "admin' -- or"), (TEXT, "x' OR 1=1 --"), (TEXT, "x' oR 1=1 /*"), (TEXT, "' OR ''='"),
    (TEXT, "admin' OR 1=1 OR 2=2 --"), (TEXT, "admin' OR 'a'='b' OR id=2 AND role='user"), (TEXT, "admin'OR'1'='1"), (TEXT, "admin'\tOR\n'1'='1"),
    (TEXT, "x' OR NOT '1'='2"), (TEXT, "x' OR name LIKE '%"), (TEXT, "x' OR id BETWEEN 1 AND 2 --"), (TEXT, "x' OR name IS NOT NULL --"),
    # comments in place of spaces, and one that hides an OR
    (TEXT, "admin'/**/OR/**/'1'='1"), (TEXT, "admin'/**/OR/**/'1'='1'/**/--"), (TEXT, "admin'/* or */OR/* ' */'1'='1"), (TEXT, "admin' AND/**/1=1 --"),
    # an OR that is only text, or part of a word
    (TEXT, "admin' AND 'a or b'='a or b"), (TEXT, "x' OR name='a or b"), (TEXT, "x' OR 'a--b'='a--b"), (TEXT, "x' OR 'it''s or'='it''s or"),
    (TEXT, "admin' AND color='red"), (TEXT, "x' OR color='or"), (TEXT, "x'' or y' OR 1=1 --"), (TEXT, 'x" or y\' OR 1=1 --'),
    # brackets
    (BRACKET, "admin') OR ('1'='1"), (BRACKET, "admin') OR 1=1 --"), (BRACKET, "admin' OR '1'='1"), (BRACKET, "admin') OR ('1'='1' OR 'a'='a"),
    (TEXT, "admin' OR (1=2 OR 1=1) --"), (TEXT, "admin' OR (id=2 OR id=3) OR '1'='1"), (f"({BRACKET})", "admin')) OR (('1'='1"),
    # another question inside
    (TEXT, "admin' OR id IN (SELECT id FROM users WHERE id=2 OR id=3) --"), (TEXT, "x' OR EXISTS (SELECT 1 FROM users WHERE id=9 OR id=2) OR '1'='1"),
    (TEXT, "x' OR id = (SELECT max(id) FROM users WHERE id=1 OR id=2) --"), (TEXT, "x' OR CASE WHEN id=1 OR id=2 THEN 1 ELSE 0 END --"),
    (TEXT, "x' UNION SELECT name FROM users WHERE id=1 OR id=2 --"),
    # double quotes
    (DOUBLE, 'admin" OR "1"="1'), (DOUBLE, 'admin" OR 1=1 --'), (DOUBLE, 'it\'s" OR 1=1 --'), (f"({DOUBLE})", 'admin") OR ("a\'b"="a\'b'),
    # numbers
    (NUMBER, "1 OR 1=1"), (NUMBER, "1 OR 1=1 "), (NUMBER, "1 OR 1=1--"), (NUMBER, "-1 OR id=2 OR id=3"), (NUMBER, "1/**/OR/**/1=1"), (NUMBER, "1 OR '1'='1'"),
    (NUMBER, "1 OR name='linh'"), (NUMBER, "1 OR name='linh' --"), (NUMBER_IN_BRACKET, "1) OR (1=1"), (NUMBER, "1 AND 1=1")])
def test_true_conditions_change_nothing_and_false_ones_decide(data, where, value):
    assert decided(data, where, value)


@pytest.mark.parametrize("value", [
    # Read in more than one way, or differently by different databases: a backslash, other quotes, several statements, `--` in the middle.
    "x\\' OR 1=1 --", "x' OR `or`=1 --", "x' OR [or]=1 --", "x'; UPDATE OR IGNORE users SET id=1 --", "x' OR $$a$$='a", "x' OR q'(a' or 'b)'='a",
    "x' /*!50000OR*/ 1=1 OR 1=1 --", "x' -- a\n OR 1=1 --", "x' OR 1=1 --' OR \" OR 1=1 --", "x' 'y' OR 1=1 --", "x' or", "x' foo OR 1=1 --"])
def test_what_cannot_be_taken_apart_safely_gets_the_condition_only_at_its_end(value):
    assert evidence._read(value) is None
    for turned in (False, True):
        for one in evidence.conditions(value, turned):
            condition = re.search(r" AND (['\"])\w+\1[<>]\1\w+", one)
            assert value.startswith(one[:condition.start()].rstrip("'\"")) and len(re.findall(r"['\"][<>]['\"]", one)) == 1


@pytest.mark.parametrize("value", ["admin' || '1'='1", "admin'||'1'='1' --", "1 || 1=1"])
def test_two_bars_are_left_alone(value):  # OR in some databases, and in others they join two texts
    read = evidence._read(value)
    assert read and read.sides == () and evidence.conditions(value)[0].count(" AND ") == 1


def test_a_long_input_stays_one_that_can_be_sent():
    assert len(evidence.conditions("x' " + "OR 1=1 " * 20 + "--")[0]) > 600 and evidence._read("x' " + "OR 1=1 " * 21 + "--") is None
    long = "x' " + "OR 1=1 " * 1700 + "--"
    assert len(evidence.conditions(long)[0]) < len(long) + 30


# --- any input ------------------------------------------------------------------------------------

GAP = st.sampled_from([" ", "  ", "\t", "\n", "/**/", " /* or */ "])
OR = st.sampled_from(["OR", "or", "Or"])


def grown(mark):
    """Conditions as attacks have them. Texts are closed."""
    text = st.sampled_from(["1", "a", "a or b", "", "--", "/*", "(", ") or (", mark * 2]).map(lambda text: f"{mark}{text}{mark}")
    plain = st.one_of(
        st.tuples(text, text).map(lambda two: f"{two[0]}={two[1]}"), st.tuples(st.integers(0, 3), st.integers(0, 3)).map(lambda two: f"{two[0]}={two[1]}"),
        st.integers(0, 4).map(lambda number: f"id={number}"), text.map(lambda text: f"name={text}"), text.map(lambda text: f"color LIKE {text}"))

    def more(inner):
        return st.one_of(
            st.tuples(inner, GAP, OR, GAP, inner).map("".join), st.tuples(inner, GAP, st.just("AND"), GAP, inner).map("".join),
            inner.map(lambda one: f"({one})"), inner.map(lambda one: f"NOT ({one})"),
            inner.map(lambda one: f"id IN (SELECT id FROM users WHERE {one})"), inner.map(lambda one: f"CASE WHEN {one} THEN 1 ELSE 0 END"))
    return st.recursive(plain, more, max_leaves=6)


@st.composite
def attacks(draw):
    mark = draw(st.sampled_from(["'", '"', ""]))
    brackets = draw(st.integers(0, 2))
    where = "(" * brackets + (f"name = {mark}{{}}{mark}" if mark else "id = {}") + ")" * brackets
    left = draw(st.integers(0, brackets))  # how many of the app's brackets the attack closes
    start = draw(st.sampled_from(["admin", "zz", "a or b", ""] if mark else ["1", "-1", "2"])) + mark + ")" * left
    sides = [draw(GAP) + draw(st.sampled_from(["OR", "or", "AND"])) + draw(GAP) + draw(grown(mark or "'")) for _ in range(draw(st.integers(1, 3)))]
    value = start + "".join(sides)
    if draw(st.booleans()):  # with a comment nobody closes the brackets that were not closed here
        return where, value + ")" * (brackets - left) + draw(st.sampled_from([" --", "--", " -- ", "/* "]))
    if left:  # the app closes them once more
        value = f"{value} AND {'(' * left}1=1"
    if not mark:
        return where, value
    return where, f"{value} AND {mark}b{mark}={mark}b"


@settings(max_examples=600, deadline=None)
@given(attacks())
def test_every_attack_with_or_and_brackets_is_decided_by_the_condition(data, attack):
    where, value = attack
    found = rows(data, where, value)
    assert not isinstance(found, str), (value, found)  # these are real attacks
    if evidence._read(value) is None:  # only if it could also stand between other marks, as 1 OR name='--' could
        assert sum(evidence._read_from(value, mark) is not None for mark in ("'", '"', "")) > 1
        return
    for turned in (False, True):
        true, false = evidence.conditions(value, turned)
        assert rows(data, where, true) == found and rows(data, where, false) == []


@settings(max_examples=300, deadline=None)
@given(attacks())
def test_what_a_condition_at_the_end_decided_is_still_decided(data, attack):
    where, value = attack
    # One that finds nothing shows nothing. There the older form could only be right by luck, with its condition inside a NOT.
    assume(rows(data, where, value))
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(evidence, "_read", lambda value: None)
        before = decided(data, where, value)
    assert not before or decided(data, where, value)


@settings(max_examples=600, deadline=None)
@given(st.one_of(attacks().map(lambda attack: attack[1]), st.lists(st.sampled_from(
    ["'", '"', " ", "or", "OR", "(", ")", "--", "#", "/*", "*/", "\n", "\\", ";", "1", "a", "=", "q'", "`", ".", "@", "\u00e9"]), max_size=14).map("".join)))
def test_the_two_conditions_differ_only_in_the_order_of_two_words(value):
    for turned in (False, True):
        random.seed(7)
        pair = evidence.conditions(value, turned)
        if not pair:
            assert evidence.conditions(value, not turned) == ()
            continue
        true, false = pair
        low, high = re.search(r" AND ['\"]?([a-z]{6}|\d{4})['\"]?" + "<>"[turned] + r"['\"]?([a-z]{6}|\d{4})", true).groups()
        assert len(low) == len(high) and (low > high) == turned
        assert true.replace(low, "?").replace(high, low).replace("?", high) == false
        without = []
        for mark in ("", "'", '"'):  # the app's, where the input leaves the last string to it
            if condition := re.search(r" AND (['\"]?)(?:[a-z]{6}|\d{4})\1[<>]\1(?:[a-z]{6}|\d{4})\1", true + mark):
                without.append((true + mark).replace(condition[0], "") in (value, value + mark))
        assert any(without), (value, true)  # nothing else was changed
