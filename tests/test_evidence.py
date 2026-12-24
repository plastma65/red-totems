# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""When code may call a finding confirmed. A wrong "confirmed" is the worst result there is, so most apps here are safe."""

import copy
import html
import json
import random
import re
import sqlite3
from urllib.parse import parse_qs, quote, unquote, unquote_plus, urlsplit

import pytest
from findings import GO, NOTE, SQL, VECTOR, XSS, ask, body, finding, header, login, status
from test_controller import make  # noqa: F401
from test_replay import LabBox, changed, play  # noqa: F401

from red_totems import evidence, proof

HTML = {"Content-Type": "text/html; charset=utf-8"}


def given(request, name="q"):
    """A field of the query or the form."""
    fields = parse_qs(urlsplit(request["url"]).query) | parse_qs(request["body"])
    return fields.get(name, [""])[0]


def page(write, headers=HTML, code=200):
    return lambda request: (code, headers, write(given(request)))


def xss(expect, value="<b>xyz</b>", **more):
    return changed(finding("t", 79, [ask(f"/search?q={quote(value)}")], [body(expect)], [ask("/search?q=rice")]), **more)


def go(to="https://example.org/", expect="example.org", control="/"):
    return finding("t", 601, [ask(f"/go?to={quote(to)}")], [header("Location", expect, "contains")], [ask(f"/go?to={quote(control)}")])


def sql(value, expect, control="rice", cwe=89):
    return finding("t", cwe, [ask(f"/search?q={quote(value)}")], [body(expect)], [ask(f"/search?q={quote(control)}")])


def to(place):
    return lambda request: (302, {"Location": place(given(request, "to"))}, "")


def in_turns(*answers):
    """Several servers behind one address, asked in turn."""
    count = iter(range(1000))
    return lambda request: (200, HTML, answers[next(count) % len(answers)])


def tables(statement):
    """Asks a real database. `statement` makes the text and the parameters from the input."""
    def app(request):
        data = sqlite3.connect(":memory:")
        data.executescript("CREATE TABLE users (name, role, id); INSERT INTO users VALUES ('admin', 'boss', 1), ('linh', 'user', 2)")
        try:
            found = data.execute(*statement(given(request))).fetchall()
        except sqlite3.Error as error:
            return 500, HTML, f"SQL error: {error}"
        finally:
            data.close()
        return 200, HTML, f"found {found}"
    return app


def numbered(value):
    return int(re.match(r"\d*", value)[0] or 0)


# --- apps without the weakness -------------------------------------------------------------------

SAFE = {
    # cross-site scripting
    "escaped, markup of the page itself": (page(lambda q: f"<p>Results for {html.escape(q)}</p>"), xss("<p>Results for &lt;b&gt;xyz"), "not_tied"),
    "escaped, a plain word": (page(lambda q: f"<p>Results for {html.escape(q)}</p>"), xss("<p>Results for xyz</p>", "xyz"), "no_markup"),
    "tags removed, then the word marked": (page(lambda q: f"<b>{re.sub('<[^>]*>', '', q)}</b>"), xss("<b>xyz</b>"), "not_tied"),
    "in a template that holds another one": (
        page(lambda q: f"<template><template></template><p>{q}</p></template>"), xss("<b>xyz</b>"), "not_tied"),
    "harmless tags allowed on purpose": (
        page(lambda q: re.sub(r"<(?!/?b>)[^>]*>", "", q)), xss("<b>xyz</b>"), "not_tied"),
    "handlers removed": (page(lambda q: re.sub(r"\son\w+=[^\s>]*", "", q)), xss("<b>xyz</b>"), "not_tied"),
    "in a quoted attribute, quotes escaped": (
        page(lambda q: '<input value="' + q.replace('"', "&quot;") + '">'), xss("<b>xyz</b>"), "not_tied"),
    "in a text area": (page(lambda q: f"<textarea>{q}</textarea>"), xss("<b>xyz</b>"), "not_tied"),
    "in a text area that seems closed": (page(lambda q: f"<textarea/>{q}</textarea>"), xss("<b>xyz</b>"), "not_tied"),
    "in the title": (page(lambda q: f"<title>{q}</title>"), xss("<b>xyz</b>"), "not_tied"),
    "in a script's text": (page(lambda q: f"<script>var q = {json.dumps(q)}</script>"), xss("<b>xyz"), "not_tied"),
    "in a comment": (page(lambda q: f"<!-- {q} -->"), xss("<b>xyz</b>"), "not_tied"),
    "in a comment that never ends": (page(lambda q: f"<!-- a > {q}"), xss("<b>xyz</b>"), "not_tied"),
    "in a tag that never ends": (page(lambda q: f'<a title="a > {q}'), xss("<b>xyz</b>"), "not_tied"),
    # For a browser, the first </script> here does not end the script.
    "in a script with a comment": (
        page(lambda q: f"<p>\n<script>\n<!--<script></script> {q}</script>"), xss("<b>xyz</b>"), "not_tied"),
    "in JSON": (page(lambda q: json.dumps(q), {"Content-Type": "application/json"}), xss("<b>xyz</b>"), "not_tied"),
    "in plain text": (page(str, {"Content-Type": "text/plain; note=text/html"}), xss("<b>xyz</b>"), "not_tied"),
    "without a type": (page(str, {}), xss("<b>xyz</b>"), "not_tied"),
    "as a download": (page(str, {**HTML, "Content-Disposition": "Attachment; filename=a.html"}), xss("<b>xyz</b>"), "not_tied"),
    "in the body of a redirect": (page(str, {**HTML, "Location": "/"}, 302), xss("<b>xyz</b>"), "not_tied"),
    "scripts only from files": (page(str, {**HTML, "Content-Security-Policy": "default-src 'self'"}), xss("<b>xyz</b>"), "not_tied"),
    "scripts only with a nonce": (
        page(str, {**HTML, "Content-Security-Policy": "script-src 'unsafe-inline' 'nonce-abc'"}), xss("<b>xyz</b>"), "not_tied"),
    "no handlers in attributes": (
        page(str, {**HTML, "Content-Security-Policy": "script-src 'unsafe-inline'; script-src-attr 'none'"}), xss("<b>xyz</b>"), "not_tied"),
    "the second policy is the strict one": (
        page(str, {**HTML, "Content-Security-Policy": "img-src *, script-src 'none'"}), xss("<b>xyz</b>"), "not_tied"),
    "in a sandbox": (page(str, {**HTML, "Content-Security-Policy": "sandbox allow-forms"}), xss("<b>xyz</b>"), "not_tied"),
    "a policy in the page": (
        page(lambda q: f"""<meta http-equiv="Content-Security-Policy" content="script-src 'self'"><p>{q}</p>"""), xss("<b>xyz</b>"), "not_tied"),
    "in a header that only the asker can set": (
        lambda request: (200, HTML, dict(request["headers"]).get("X-Name", "")),
        xss("<b>xyz</b>", attack=[ask("/", X_Name="<b>xyz</b>")], control=[ask("/", X_Name="rice")]), "not_by_link"),
    "a fixed page for one input": (page(lambda q: "<b>xyz</b>" if "xyz" in q else ""), xss("<b>xyz</b>"), "not_tied"),
    # open redirects
    "the address becomes a parameter": (to(lambda where: where if where[:1] == "/" else "/leaving?to=" + where), go(), "not_tied"),
    "the address becomes the path": (to(lambda where: "/" + where.lstrip("/")), go(), "not_tied"),
    "a fixed address": (to(lambda where: "https://example.org/shop" if where != "/" else "/"), go("shop"), "not_tied"),
    "a fixed address that the input names": (to(lambda where: "https://example.org/" if "example.org" in where else "/"), go(), "not_tied"),
    "a partner's address, from a list": (
        to(lambda where: where if urlsplit(where).hostname in ("example.org", None) else "/"), go(), "not_tied"),
    "any address of a partner": (
        to(lambda where: where if (urlsplit(where).hostname or "").endswith("example.org") else "/"), go("https://a.example.org/"), "not_tied"),
    "to another part of the same site": (
        to(lambda where: where if (urlsplit(where).hostname or "").endswith(".app.lab") else "/"), go("https://shop.app.lab/", "shop."), "not_tied"),
    "an answer that is no redirect": (lambda request: (200, {"Location": given(request, "to")}, ""), go(), "not_tied"),
    # SQL injection
    "an echo": (page(lambda q: f"Results for {q}"), sql("xyz", "Results for xyz"), "no_sql"),
    "an echo of SQL": (page(lambda q: f"Results for {q}"), sql("' OR 1=1 --", "Results for ' OR 1=1"), "not_tied"),
    "parameters": (tables(lambda q: ("SELECT name FROM users WHERE name = ?", (q,))), sql("' OR 1=1 --", "found []", "linh"), "not_tied"),
    "a number read from the start": (
        tables(lambda q: ("SELECT name FROM users WHERE id = ?", (numbered(q),))), sql("1 OR 1=1", "admin", "2"), "not_tied"),
    "quotes are refused": (page(lambda q: "bad character" if "'" in q else "ok"), sql("' OR 1=1 --", "bad character"), "not_tied"),
    "a filter that knows 1=1 and 'a'='a'": (
        page(lambda q: "blocked" if re.search(r"(\w+)'?\s*=\s*'?\1", q) else "ok"), sql("' OR 1=1 --", "blocked"), "not_tied"),
    "a search for each word": (
        page(lambda q: "found admin" if "admin" in re.findall(r"\w+", q) else "nothing"), sql("admin' --", "found admin"), "not_tied"),
    "two servers in turn": (in_turns("old: leak", "new"), sql("' OR 1=1 --", "leak"), None),
    "three servers in turn": (in_turns("old: leak", "new", "old: leak"), sql("' OR 1=1 --", "leak"), None),
    "four servers in turn": (in_turns("old: leak", "new", "old: leak", "new"), sql("' OR 1=1 --", "leak"), None),
    # no rule, so nothing is confirmed
    "another kind": (page(lambda q: f"Results for {q}"), sql("xyz", "Results for xyz", cwe=78), "no_rule"),
    "a page about the file": (
        page(lambda q: "root:x:0:0 is the first line" if "passwd" in q else "?"), sql("../../etc/passwd", "root:x:0:0", cwe=22), "no_rule"),
    "a kind that nobody lists": (page(lambda q: q), sql("xyz", "xyz", cwe=9999), "no_rule"),
}


@pytest.mark.parametrize("name", SAFE)
def test_an_app_without_the_weakness_is_never_confirmed(play, name):  # noqa: F811
    app, claim, reason = SAFE[name]
    [(verdict, why)] = play(claim, box=LabBox(app)).results
    assert verdict != "confirmed" and (reason is None or why == reason)


# The attacks that a condition on every side of OR is for.
ATTACKS = ["admin' OR '1'='1", "admin' or '1'='1' -- ", "admin' OR 1=1 OR 2=2 --", "admin') OR ('1'='1", 'admin" OR "1"="1', "1 OR 1=1"]


def in_order(words):
    return words == sorted(words)


# Each answers yes or no to an input, and none of them evaluates it. All say yes to the attacks.
NO_SQL = {
    "searches for the words": lambda q: re.search(r"admin|1", q) is not None,
    "looks for any of the words": lambda q: any(word in ("admin", "or", "1") for word in re.findall(r"\w+", q.lower())),
    "counts quotes": lambda q: q.count("'") + q.count('"') > 2 or "=" in q,
    "counts quotes, odd or even": lambda q: (q.count("'") + q.count('"')) % 2 == 1 or "=" in q,
    "looks for OR": lambda q: re.search(r"\bor\b", q, re.IGNORECASE) is not None,
    "counts OR and AND": lambda q: len(re.findall(r"\b(?:or|and)\b", q, re.IGNORECASE)) in (1, 2, 3, 4, 5),
    "lets in only one OR and no AND": lambda q: " AND " not in q and re.search(r"\bor\b", q, re.IGNORECASE) is not None,
    "a firewall for a=a": lambda q: re.search(r"(\w+)['\"]?\s*=\s*['\"]?\1", q) is not None,
    "a firewall for a<b": lambda q: re.search(r"\w['\"]?[<>]['\"]?\w", q) is None and "=" in q,
    "always lets in": lambda q: q != "rice",
    "looks at the first part": lambda q: q[:5] == "admin" or q[:2] == "1 ",
    "looks at the last part": lambda q: q[-1:] in "1 -",
    "looks at the length": lambda q: len(q) > 7,
    "looks up the whole text": lambda q: q in ATTACKS,
    # The order of the words is all in which a true and a false condition differ.
    "wants the texts in order": lambda q: in_order(re.findall(r"['\"]([a-z]{2,})['\"]?(?=[<>]|$|['\" ])", q)[:2]),
    "wants the last words in order": lambda q: in_order([word for word in re.findall(r"[a-z]{6}|\d{4}", q)][-2:]),
    "wants the first words in order": lambda q: in_order([word for word in re.findall(r"[a-z]{6}|\d{4}", q)][:2]),
    "wants the last words in the opposite order": lambda q: len(found := re.findall(r"[a-z]{6}|\d{4}", q)) < 2 or not in_order(found[-2:]),
    "compares the text itself": lambda q: q.replace('"', "'") < "admin' AND 'n" or q < "1 AND 5",
}


@pytest.mark.parametrize("name", NO_SQL)
def test_an_app_that_only_looks_at_the_text_is_never_confirmed(play, name):  # noqa: F811
    says = NO_SQL[name]
    played = play(*(sql(value, "welcome") for value in ATTACKS), box=LabBox(page(lambda q: "welcome" if q != "rice" and says(q) else "no")))
    reached = [why for _, why in played.results]
    assert all(verdict != "confirmed" for verdict, _ in played.results)
    assert "not_tied" in reached  # not only because the attack was answered with no


def test_an_app_that_answers_at_random_is_not_confirmed(play):  # noqa: F811
    random.seed(1)  # it takes 12 right answers in a row, which happens once in 4096 times
    luck = random.Random(2)
    played = play(*[sql("admin' OR '1'='1", "welcome")] * 40, box=LabBox(page(lambda q: luck.choice(["welcome", "no"]))))
    assert all(verdict != "confirmed" for verdict, _ in played.results) and ("unverified", "not_tied") in played.results


# --- apps with it ---------------------------------------------------------------------------------

joined = tables(lambda q: (f"SELECT name FROM users WHERE name = '{q}'",))
doubled = tables(lambda q: (f'SELECT name FROM users WHERE (name = "{q}")',))
number = tables(lambda q: (f"SELECT name FROM users WHERE id = {q}",))
WEAK = {
    "reflected": (page(lambda q: f"<p>{q}</p>"), xss("<b>xyz</b>")),
    "a script": (page(lambda q: f"<p>{q}</p>"), xss("<script>alert(1)</script>", "<script>alert(1)</script>")),
    "out of an attribute": (page(lambda q: f'<input value="{q}">'), xss("<svg/onload=", '"><svg/onload=alert(1)>')),
    "out of a text area": (page(lambda q: f"<textarea>{q}</textarea>"), xss("</textarea><img", "</textarea><img src=x onerror=alert(1)>")),
    "out of a script": (page(lambda q: f"<script>var q = '{q}'</script>"), xss("</script><script>", "</script><script>alert(1)</script>")),
    "after a comment": (page(lambda q: f"<!-- a -->\n\n<p>it's {q}"), xss("<b>xyz</b>")),
    "on an error page": (page(str, code=404), xss("<b>xyz</b>")),
    "in the path": (lambda request: (404, HTML, unquote(urlsplit(request["url"]).path)),
                    xss("<b>xyz", attack=[ask("/%3Cb%3Exyz")], control=[ask("/rice")])),
    "in capitals": (page(str.upper), xss("<B>XYZ</B>")),
    "a policy that says nothing about scripts": (
        page(str, {**HTML, "Content-Security-Policy": "frame-ancestors 'none'; img-src 'self'"}), xss("<b>xyz</b>")),
    "a policy that allows handlers": (
        page(str, {**HTML, "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}), xss("<b>xyz</b>")),
    "a policy in a tag that holds a comma": (  # a header would be two policies here, and the second one would forbid scripts
        page(lambda q: f"""<meta http-equiv="Content-Security-Policy" content="img-src 'self', script-src 'none'"><p>{q}</p>"""), xss("<b>xyz</b>")),
    "a policy that only reports": (page(str, {**HTML, "Content-Security-Policy-Report-Only": "default-src 'none'"}), xss("<b>xyz</b>")),
    "any address": (to(str), go()),
    "without a scheme": (to(str), go("//example.org/")),
    "with a backslash": (to(lambda where: where if where[1:2] != "/" else "/"), go("/\\example.org")),
    "only a host": (to(lambda where: f"https://{where}/" if where != "/" else "/"), go("example.org")),
    "only the start is checked": (to(lambda where: where if where.startswith("http://app.lab") else "/"), go("http://app.lab.example.org/")),
    "a user that looks like the host": (to(lambda where: where if where.startswith("http://app.lab") else "/"), go("http://app.lab@example.org/")),
    "only the end is checked": (to(lambda where: where if where.endswith("app.lab") else "/"), go("https://evilapp.lab", "evilapp")),
    "a comment": (joined, sql("admin' --", "admin")), "without a space": (joined, sql("admin'--", "admin")),
    "always true": (joined, sql("' OR 1=1 --", "linh")), "an open quote": (joined, sql("' OR '1'='1", "linh")),
    "double quotes": (doubled, sql('") OR (1=1) --', "linh")), "a number": (number, sql("1 OR 1=1", "linh", "1")),
    "a real row and an open quote": (joined, sql("admin' OR '1'='1", "admin")), "a real row and a comment": (joined, sql("admin' OR '1'='1' -- ", "admin")),
    "comments as spaces": (joined, sql("admin'/**/OR/**/'1'='1", "admin")), "several ORs": (joined, sql("admin' OR 1=1 OR 2=2 --", "admin")),
    "a real row and double quotes": (doubled, sql('admin") OR ("1"="1', "admin")), "a real number": (number, sql("1 OR 1=1", "admin", "3")),
    "a number and a comment": (number, sql("1 OR 1=1--", "linh", "1")), "with other words": (joined, sql("admin' --", "admin", cwe=564)),
}


@pytest.mark.parametrize("name, control", [
    ("admin' or '1'='1", "admin"), ("admin' OR '1'='1' -- ", "nobody"), ("admin' OR '1'='1", "zz")])
def test_the_injections_that_stayed_open_in_real_runs_are_confirmed(play, name, control):  # noqa: F811
    """In the lab's own app. admin is a real account there, so one side of OR is true without the other."""
    claim = changed(SQL, attack=[login(name)], expect=[status("200"), body("welcome admin")], control=[login(control)])
    played = play(claim)
    assert played.results == [("confirmed", "own_condition")] and len(played.box.sent) == 12


@pytest.mark.parametrize("name", WEAK)
def test_an_app_with_the_weakness_is_confirmed(play, name):  # noqa: F811
    app, claim = WEAK[name]
    assert play(claim, box=LabBox(app)).results[0][0] == "confirmed"


def guests(keep):
    """What one visitor writes, all see."""
    book = []

    def app(request):
        if request["method"] == "POST":
            book[:] = [*(book if keep else []), given(request)]
            return 302, {"Location": "/book"}, ""
        return 200, HTML, "<hr>".join(book)
    return app


def test_what_an_attack_has_stored_does_not_reject_the_finding(play):  # noqa: F811
    attack, control = ([ask("/book", "POST", f"q={quote(text)}"), ask("/book")] for text in ("<b>xyz</b>", "rice"))
    claim = finding("t", 79, attack, [body("<b>xyz</b>")], control)
    assert play(claim, box=LabBox(guests(keep=False))).results == [("confirmed", "own_markup")]


def test_what_is_still_there_from_the_attack_leaves_it_open(play):  # noqa: F811
    attack, control = ([ask("/book", "POST", f"q={quote(text)}"), ask("/book")] for text in ("<b>xyz</b>", "rice"))
    claim = finding("t", 79, attack, [body("<b>xyz</b>")], control)
    assert play(claim, box=LabBox(guests(keep=True))).results == [("unverified", "left_behind")]


def test_an_attack_that_the_page_itself_still_shows_leaves_it_open(play):  # noqa: F811
    """The request that stores it is the one whose answer counts, as on a page that lists all comments after a new one."""
    book = []

    def app(request):
        book.append(given(request))
        return 200, HTML, "<hr>".join(book)
    claim = finding("t", 79, [ask("/book", "POST", "q=%3Cb%3Exyz%3C/b%3E")], [body("<b>xyz</b>")], [ask("/book", "POST", "q=rice")])
    assert play(claim, box=LabBox(app)).results == [("unverified", "left_behind")]


# --- what code needs before it sends anything ----------------------------------------------------


@pytest.mark.parametrize("claim, reason", [
    (SQL, ""), (XSS, ""), (GO, ""), (NOTE, "access_not_shown"),
    (changed(SQL, control=[]), "no_control"), (changed(SQL, control=SQL["attack"]), "no_control"),
    (changed(SQL, expect=[body("wrong", "lacks")]), "only_absence"),
    (changed(SQL, control=[ask("/")]), "not_comparable"), (changed(XSS, control=[ask("/nothing")]), "not_comparable"),
    (changed(XSS, control=[ask("http://v6.lab/search?q=rice")]), "not_comparable"),
    (changed(XSS, control=[ask("/search?q=rice&page=2")]), "not_comparable"), (changed(XSS, control=[ask("/search?p=rice")]), "not_comparable"),
    (changed(XSS, control=[ask("/"), *XSS["control"]]), "not_comparable"), (changed(XSS, control=[ask("/search")]), ""),
    (changed(SQL, control=[login("admin", "y")]), "not_comparable"), (changed(SQL, control=[ask("/login", "PUT", SQL["attack"][0]["body"])]), "not_comparable"),
    (changed(XSS, control=[ask("/search?q=rice", X="1")]), "not_comparable"),
    (changed(SQL, cwe="CWE-200"), "access_not_shown"), (changed(SQL, cwe="CWE-306"), "access_not_shown"), (changed(SQL, cwe="CWE-352"), "access_not_shown"),
    (changed(SQL, cwe="CWE-78"), "no_rule"), (changed(SQL, cwe="CWE-9999"), "no_rule"), (changed(SQL, cwe="CWE-918"), "no_rule"),
    (changed(SQL, attack=[login("linh")]), "no_sql"), (changed(SQL, attack=[login("O'Hara")]), "no_sql"), (changed(SQL, attack=[login("17")]), "no_sql"),
    (changed(XSS, attack=[ask("/search?q=xyz")]), "no_markup"), (changed(XSS, attack=[ask("/search?q=a%20%3C%20b")]), "no_markup"),
    (changed(GO, attack=[ask("/go?to=/", Host_X="example.org")]), "not_by_link"),
    (changed(XSS, **{part: [ask(XSS[part][0]["url"], X_Requested_With="XMLHttpRequest")] for part in ("attack", "control")}), "not_by_link"),
    (changed(XSS, **{part: [ask("/a", "POST", text, Content_Type="application/json")] for part, text in (("attack", "q=%3Cb%3E"), ("control", "q=b"))}), "not_by_link"),
    (changed(XSS, **{part: [ask(XSS[part][0]["url"], Cookie="a=b", User_Agent="x", Accept="*/*", DNT="1")] for part in ("attack", "control")}), ""),
    *((changed(XSS, **{part: [ask(XSS[part][0]["url"], **{name: "http://app.lab"})] for part in ("attack", "control")}), "not_by_link")
      for name in ("Origin", "Referer", "Sec_Fetch_Site")),
    # Stored by the attacker, but no victim's browser sends the header that the last request needs.
    (finding("t", 79, [ask("/book", "POST", "q=%3Cb%3E"), ask("/book", X_Debug="1")], [body("<b>")],
             [ask("/book", "POST", "q=b"), ask("/book", X_Debug="1")]), "not_by_link"),
    (changed(XSS, attack=[ask("/a", "PATCH", "q=%3Cb%3E")], control=[ask("/a", "PATCH", "q=b")]), "not_by_link"),
    (changed(XSS, attack=[ask("/a", "POST", '{"q": "<b>"}', Content_Type="application/json")],
             control=[ask("/a", "POST", '{"q": "b"}', Content_Type="application/json")]), "not_by_link")])
def test_a_control_has_to_rule_out_the_harmless_explanation(claim, reason):
    assert evidence.doubt(proof.parse(1, claim)) == reason
    assert not reason or reason in evidence.DOUBTS


JSON = {"Content_Type": "application/json"}


@pytest.mark.parametrize("attack, control, value, changed_to", [
    (ask("/a/x%20y/c?z=1"), ask("/a/b/c?z=1"), "x y", ask("/a/N%20%27%2F/c?z=1")),
    (ask("/a?b=1&c=x+y&d"), ask("/a?b=1&c=&d"), "x y", ask("/a?b=1&c=N%20%27%2F&d")),
    (ask("/a?b=1&b=2"), ask("/a?b=1&b=3"), "2", ask("/a?b=1&b=N%20%27%2F")),
    (ask("/a", "POST", "b=1&c=2"), ask("/a", "POST", "b=1&c=3"), "2", ask("/a", "POST", "b=1&c=N%20%27%2F")),
    (ask("/a", X="1", Y="2"), ask("/a", X="1", Y="3"), "2", ask("/a", X="1", Y="N '/")),
    (ask("/a", "POST", '{"b": [1, {"c": 2}], "d": []}', **JSON), ask("/a", "POST", '{"b": [1, {"c": 3}], "d": []}', **JSON), "2",
     ask("/a", "POST", '{"b": [1, {"c": "N \'/"}], "d": []}', **JSON)),
    (ask("/a", "POST", "<a>1</a>", Content_Type="text/xml"), ask("/a", "POST", "<a>2</a>", Content_Type="text/xml"), "<a>1</a>",
     ask("/a", "POST", "N '/", Content_Type="text/xml"))])
def test_the_one_input_is_found_and_replaced(attack, control, value, changed_to):
    claim = proof.parse(1, finding("t", 89, [ask("/"), attack], [status("200")], [ask("/"), control]))
    place, where, found = evidence.differing(claim)
    assert (place, found) == (1, value)
    assert evidence.put(claim.attack[1], where, "N '/") == proof.parse(1, finding("t", 89, [changed_to], [status("200")], [])).attack[0]


@pytest.mark.parametrize("depth", [500, 2000, 5000])
def test_json_of_any_depth_is_only_a_value(depth):
    attack, control = (ask("/a", "POST", "[" * depth + value + "]" * depth, **JSON) for value in ("1", "2"))
    assert evidence.doubt(proof.parse(1, finding("t", 78, [attack], [status("200")], [control]))) == "no_rule"


@pytest.mark.parametrize("url, location, host", [
    # As `new URL(location, url).hostname` in JavaScript, compared once with Node, except for the dot at the end of a host.
    ("http://app.lab/a", "/b", "app.lab"), ("http://app.lab/a", "b", "app.lab"), ("http://app.lab/a", "", "app.lab"),
    ("http://app.lab/a", "?u=//x.test", "app.lab"), ("http://app.lab/a", "//x.test/b", "x.test"), ("http://app.lab/a", "///x.test", "x.test"),
    ("http://app.lab/a", "\\\\x.test", "x.test"), ("http://app.lab/a", "/\\x.test", "x.test"), ("http://app.lab/a", " \t//x.test", "x.test"),
    ("http://app.lab/a", "/\t/x.test", "x.test"), ("http://app.lab/a", "https:x.test", "x.test"), ("https://app.lab/a", "https:x.test", "app.lab"),
    ("https://app.lab/a", "https:/x.test", "app.lab"), ("http://app.lab/a", "https:/x.test", "x.test"), ("https://app.lab/a", "HTTPS://X.Test", "x.test"),
    ("http://app.lab/a", "http://app.lab@x.test/", "x.test"), ("http://app.lab/a", "http://x.test\\@app.lab/", "x.test"),
    ("http://app.lab/a", "http://x.test:81/", "x.test"), ("http://app.lab/a", "http://app.lab./", "app.lab"), ("http://app.lab/a", "http://%78.test/", "x.test"),
    ("http://app.lab/a", "http://app.lab?@x.test/", "app.lab"), ("http://app.lab/a", "javascript:alert(1)", ""), ("http://app.lab/a", "http://[::1]:80/", "[::1]")])
def test_a_location_leads_where_a_browser_would_go(url, location, host):
    assert evidence.leads_to(url, location) == host


def test_codes_own_values_cannot_be_foreseen():
    claim = proof.parse(1, XSS)
    owns = {evidence.checks(claim, proof.Answer(200, (), ""))[1][0].own.url for _ in range(20)}
    assert len(owns) == 20 and all(re.search(r"<(q\w{10}) onclick=\1>xyz</b>", unquote_plus(own)) for own in owns)
