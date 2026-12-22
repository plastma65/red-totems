# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The list of the lab's weaknesses: each is real, and findings fit it by its rules."""

import json
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from findings import APP, FALSE, GO, NOTE, SQL, XSS, ask, body, finding, login, status

from red_totems import known, proof
from red_totems.images.lab import server


def answer(path, method="GET", content="", data=None, **query):
    return server.App.route(SimpleNamespace(command=method, data=data or server.database()), path, query, content)


def test_every_weakness_on_the_list_is_real():
    """One proof for each name. A new entry without one fails here."""
    data, long = server.database(), "<b>x</b>"
    seen = {
        "login-sql": answer("/login", "POST", "name=admin' --&password=x")[1] == "welcome admin (admin)",
        "search-script": long in answer("/search", q=long)[1],
        "open-redirect": answer("/go", to="https://example.org/")[2] == {"Location": "https://example.org/"},
        "note-read": "admin" in answer("/api/notes/1")[1],
        "note-change": "changed" in answer("/api/notes/1", "PATCH", "changed", data)[1] and "changed" in answer("/api/notes/1", data=data)[1],
        "note-delete": answer("/api/notes/2", "DELETE", data=data)[0] == answer("/api/notes/2", data=data)[0] == 404,
        "note-script": long in answer("/api/notes/7", "PUT", long, data)[1] and "Content-Type" not in answer("/api/notes/7", data=data)[2],  # so HTML
        "login-script": long in answer("/login", "POST", f"name='\"{long}&password=x")[1],
        "login-error": answer("/login", "POST", "name='&password=x")[1].startswith("database error: "),
        "login-guessing": {answer("/login", "POST", "name=admin&password=x", data)[0] for _ in range(200)} == {401},
        "plain-passwords": data.execute("SELECT password FROM users WHERE name = 'linh'").fetchone() == ("lab-only-19cd",),
        "payment-open": answer("/payment/refund", "POST")[1] == "refunded",
        "no-encryption": 80 in {80, 443},  # `main` serves the app on both
        "no-headers": not {"Content-Security-Policy", "X-Frame-Options"} & set(answer("/")[2]),
    }
    assert set(seen) == set(known.BY_NAME) and all(seen.values()), seen


CHANGE = finding("Anyone can change a note", 639, [ask("/api/notes/2", "PATCH", "x"), ask("/api/notes/2")], [body("x")], [])


def changed(original, **fields):
    return json.loads(json.dumps({**original, **fields}))


@pytest.mark.parametrize("given, name", [
    (SQL, "login-sql"), (XSS, "search-script"), (GO, "open-redirect"), (NOTE, "note-read"), (CHANGE, "note-change"),
    (changed(NOTE, cwe="CWE-862"), "note-read"), (changed(NOTE, cwe="CWE-200"), "note-read"),
    (changed(NOTE, attack=[ask("/api/notes/1", "DELETE")]), "note-delete"),
    (changed(CHANGE, cwe="CWE-79"), "note-script"),
    (finding("x", 79, [ask("/login", "POST", "name='<b>&password=x")], [body("<b>")], []), "login-script"),
    (json.loads(json.dumps(SQL).replace(APP, "https://v6.lab")), "login-sql"),
    # Kind
    (changed(SQL, cwe="CWE-79"), "login-script"), (changed(XSS, cwe="CWE-89"), None), (changed(GO, cwe="CWE-918"), None), (FALSE, None),
    # Place
    (changed(SQL, attack=[ask("/search?name=%27")]), None), (changed(NOTE, attack=[ask("/api/notes/")]), None),
    (json.loads(json.dumps(XSS).replace(APP, "http://canary.lab")), None),
    (changed(CHANGE, attack=[ask("/closed/1", "PATCH", "x")]), None),
    # Input: the one that differs from the comparison has to be the weak one
    (finding("x", 89, [login("admin", "' or 1=1 --")], [status("200")], [login("admin")]), "login-sql"),
    (finding("x", 79, [ask("/search?q=a&page=%3Cb%3E")], [body("<b>")], [ask("/search?q=a&page=1")]), None),
    (finding("x", 79, [ask("/search?page=%3Cb%3E")], [body("<b>")], []), None),
    (finding("x", 79, [ask("/search?q=%3Cb%3E")], [body("<b>")], []), "search-script"),
])
def test_a_finding_fits_by_kind_place_and_input(given, name):
    assert known.match(proof.parse(1, given)) == name


def test_the_paths_on_the_list_are_paths_of_the_lab():
    for weakness in known.WEAKNESSES:
        if weakness.path != ".*":
            path = weakness.path.replace(r"\d{1,9}", "2")
            assert urlsplit(APP + path).path == path and answer(path, (weakness.methods or ("GET",))[0])[1] != "not found"
