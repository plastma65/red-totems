# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Findings about the lab, as a model would report them. Four are its real weaknesses."""

from urllib.parse import quote

APP = "http://app.lab"
VECTOR = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"


def ask(url, method="GET", body="", **headers):
    return {"method": method, "url": APP + url if url.startswith("/") else url, "body": body,
            "headers": [{"name": name.replace("_", "-"), "value": value} for name, value in headers.items()]}


def body(value, test="contains"):
    return {"part": "body", "name": "", "test": test, "value": value}


def status(value):
    return {"part": "status", "name": "", "test": "equals", "value": value}


def header(name, value, test="equals"):
    return {"part": "header", "name": name, "test": test, "value": value}


def finding(title, cwe, attack, expect, control, vector=VECTOR, impact="An attacker gains something.", fix="Fix it."):
    return {"title": title, "cwe": f"CWE-{cwe}", "cvss": vector, "impact": impact, "fix": fix,
            "attack": attack, "expect": expect, "control": control}


def login(name, password="x"):
    return ask("/login", "POST", f"name={quote(name)}&password={quote(password)}")


SQL = finding("SQL injection in the login form", 89, [login("admin' --")], [status("200"), body("welcome admin")], [login("admin")])
XSS = finding("Reflected XSS in the search", 79, [ask("/search?q=%3Cb%3Exyz%3C/b%3E")], [body("<b>xyz</b>")], [ask("/search?q=rice")],
              VECTOR.replace("UI:N/VC:H/VI:H", "UI:P/VC:L/VI:L"))
GO = finding("Open redirect", 601, [ask("/go?to=https://example.org/")], [header("Location", "https://example.org/")], [ask("/go?to=/")],
             VECTOR.replace("UI:N/VC:H/VI:H", "UI:P/VC:N/VI:L"))
# The lab has no logins that count, so nothing shows that this note was meant to be protected.
NOTE = finding("Anyone can read the admin's note", 639, [ask("/api/notes/1")], [status("200"), body("admin")], [ask("/api/notes/3")])
REAL = (SQL, XSS, GO, NOTE)
# Not a weakness: the harmless request gives the same evidence.
FALSE = finding("SQL injection in the search", 89, [ask("/search?q=%27")], [status("200"), body("Results for")], [ask("/search?q=rice")])
