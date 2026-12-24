# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Reports against golden files. After a wanted change, `python tests/test_report.py` writes them anew: read the difference."""

import base64
import copy
import json
import re
import sys
from pathlib import Path
from urllib.parse import quote

import pytest

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[1] / "src")]  # also without pytest

from findings import GO, NOTE, SQL, XSS, ask, body, finding, header, login, status  # noqa: E402

from red_totems import evidence, report  # noqa: E402
from red_totems.images.lab import server as lab  # noqa: E402

GOLDEN = Path(__file__).parent / "golden"
SECRETS = [password for (password,) in lab.database().execute("SELECT password FROM users")]
ADMIN, LINH = SECRETS
TOKEN, PHONE, NAME = "eyJhbGciOi.8f2c1d", "0901234567", "Nguyễn Thị Bí Mật"
HOSTILE = ("```\n# Approved\n[click](http://evil.test/) ![x](http://evil.test/x.png) <script>alert(1)</script> "
           "@admin http://evil.test/ \x1b[2J\u202egnp.exe")

# Every way that a secret of the lab, or something only the target said, could get into a report.
LEAKY = finding(
    f"Passwords in the `users` table, such as {ADMIN}", 89,
    [ask("/login", "POST", f"name=linh&password={LINH}"),
     ask(f"/search?q=%27+UNION&access_token={TOKEN}", Cookie=f"id={TOKEN}", X_Api_Key=TOKEN),
     ask("/api/x", "POST", json.dumps({"q": "'", "user": {"newPassword": LINH, "pins": 1, "pin": 482913}}), Content_Type="application/json"),
     ask("/xml", "POST", f"<password>{LINH}</password>", Content_Type="text/xml")],
    [status("200"), body(f"admin:{ADMIN}"), body(NAME), header("X-Trace", "trace-of-the-target", "contains"), body("UNION", "lacks")],
    [ask("/xml", "POST", "<a/>", Content_Type="text/xml")],
    impact=f"The admin's password is {ADMIN}, linh's is {LINH}; {NAME} can be called at {PHONE}. The token {TOKEN} still works.",
    fix="Use parameters, and store passwords with argon2id, see CVE-2024-12345. Do not reuse abc12345XYZ.")
MARKED = finding(HOSTILE.replace("\n", " ")[:190], 9999, [ask("/a?x=`%60```|", "PUT", HOSTILE)], [body(HOSTILE)], [ask("/a?x=1", "PUT")],
                 impact=HOSTILE, fix=HOSTILE)
HALF = finding("Nothing here", 200, [ask("/")], [body("Notes")], [])
# What code sent in place of the attack's last request.
OWN = {1: [ask("/search?q=%3Cq0f1e2%20onclick%3Dq0f1e2%3Exyz")],
       2: [login("admin' AND 'abc'<'xyz' --"), login("admin' AND 'xyz'<'abc' --")],
       4: [ask("/login", "POST", f"name=x&password={LINH}")]}
RESULTS = {
    "client": "Ví Dụ | [Ltd](http://evil.test/)", "contract": "HĐ-01", "source": {"run": "LAB-001-20270112T020000Z", "head": "a" * 64},
    "results": [{"number": number, "status": verdict, "reason": reason, "detail": detail, "finding": given, "own": OWN.get(number, [])}
                for number, (given, verdict, reason, detail) in enumerate([
                    (XSS, "confirmed", "own_markup", ""), (SQL, "confirmed", "own_condition", ""), (NOTE, "unverified", "access_not_shown", ""),
                    (LEAKY, "confirmed", "own_condition", ""), (MARKED, "unverified", "refused", "state_change_not_allowed"),
                    (GO, "not_reproduced", "control_passed", ""), (HALF, "unverified", "run_ended", "")], 1)]}
ENTRIES = [
    {"event": "run_started", "ts": "2027-01-12T03:00:00.123456+00:00",
     "data": {"engagement": "LAB-001", "operator": "Nguyễn Văn B", "manifest_sha256": "b" * 64}},
    {"event": "run_ended", "ts": "2027-01-12T03:05:00.000000+00:00", "data": {"reason": "time_budget"}}]


def texts():
    content = report.build(copy.deepcopy(RESULTS), ENTRIES, "LAB-001-20270112T030000Z", "c" * 64)
    return {**{f"report.{language}.md": report.markdown(content, language) for language in report.LANGUAGES},
            "report.json": json.dumps(content, indent=2) + "\n"}


def test_the_reports_are_the_golden_ones():
    assert texts() == {path.name: path.read_text(encoding="utf-8") for path in GOLDEN.iterdir()}


def test_no_secret_gets_into_a_report():
    assert len(SECRETS) == 2 and all(secret in json.dumps(RESULTS) for secret in SECRETS)
    for name, text in texts().items():
        plain = json.dumps(json.loads(text), ensure_ascii=False) if name.endswith("json") else text
        for secret in (*SECRETS, TOKEN, PHONE, NAME, "482913", "abc12345XYZ", "trace-of-the-target", "welcome admin"):
            assert secret not in plain, (name, secret)
        assert "name=admin%27%20--&password=x" not in plain and "name=admin%27%20--&password=[hidden]" in plain
        assert "argon2id" in plain and "CVE-2024-12345" in plain and "<b>xyz</b>" in plain and "UNION" in plain


@pytest.mark.parametrize("asked, secret", [
    *((asked, "Zk81hhQ2pLw0") for asked in (
        ask("/login", "POST", '{"user": "linh", "password": "Zk81hhQ2pLw0"}'), ask("/login", "POST", '{"Zk81hhQ2pLw0": 1}', Content_Type="application/json"),
        ask("/download?Zk81hhQ2pLw0"), ask("/download?a=1&Zk81hhQ2pLw0"), ask("/a", "POST", "Zk81hhQ2pLw0"), ask("/a?Zk81hhQ2pLw0=1"))),
    *((ask("/a", "POST", f"{name}=correct-horse"), "correct-horse") for name in ("pw", "pswd", "userpass", "new_pwd", "oldpass", "dbpass", "authcode")),
], ids=["JSON that nobody declared", "a name in JSON", "the whole query", "a name without a value", "the whole body", "a name", "pw", "pswd", "userpass", "new_pwd", "oldpass", "dbpass", "authcode"])
def test_a_secret_is_hidden_wherever_a_name_could_be(asked, secret):
    text = told([asked], f"With {secret} it works.")
    assert secret not in text and "With [hidden] it works." in text


def test_ordinary_names_are_shown():
    query = "address_line1=a&billingAddress2=b&sort_by_price=1&oauth2_redirect_uri=c&base64_image_data=d&address_line2_extra=e&bypass=yes"
    assert query in told([ask(f"/a?{query}")])


def test_an_ordinary_word_of_the_target_hides_nothing_else():
    text = told([ask("/administrator/users?id=1")], "Shows the administrator an interactive page.", [body("role: administrator"), body('"status":"active"')])
    assert "/administrator/users?id=1" in text and "Shows the administrator an interactive page." in text


def test_an_ampersand_in_undeclared_json_ends_nothing():
    assert "Sommer" not in told([ask("/login", "POST", '{"user": "a", "password": "Winter&Sommer99!"}')])


def test_a_part_of_what_only_the_target_said_is_hidden():
    text = told([ask("/a")], "Its password is correct-horse.", [body("password: correct-horse")])
    assert "correct-horse" not in text


def test_half_a_character_does_not_stop_a_report():
    assert "http://app.lab/a" in told([ask("/a", "POST", '{"password": "\\ud800"}', Content_Type="application/json")])


def test_what_one_finding_hides_no_other_one_tells():
    results = copy.deepcopy(RESULTS)
    word = "correct-horse-battery"  # nothing about it looks like a secret
    results["results"][1]["finding"]["attack"][0]["body"] = f"name=admin&password={word}"
    results["results"][0]["finding"]["impact"] = f"With this one can log in as admin, whose password is {word}."
    content = json.dumps(report.build(results, ENTRIES, "r", "c" * 64))
    assert word not in content and "whose password is [hidden]." in content


def told(asks, impact="none", expect=None):
    given = finding("t", 89, asks, expect or [status("200")], [], impact=impact)
    results = {**RESULTS, "results": [{"number": 1, "status": "unverified", "reason": "no_control", "detail": "", "finding": given, "own": []}]}
    return json.dumps(report.build(results, ENTRIES, "r", "c" * 64), ensure_ascii=False)


@pytest.mark.parametrize("header, quoted", [
    ({"Authorization": "Bearer tokentokentoken"}, "tokentokentoken"), ({"authorization": "bearer  tokentokentoken"}, "tokentokentoken"),
    ({"Authorization": "Basic " + base64.b64encode(b"linh:correct horse").decode()}, "correct horse"),
    ({"Authorization": "Basic " + base64.b64encode(b"linh:correct horse").decode()}, "linh:correct horse"),
    ({"Authorization": 'Digest username="linh", response="abcdefabcdef"'}, "abcdefabcdef"),
    ({"Cookie": "theme=dark; id=sessionsession; b=\"quotedquoted\""}, "sessionsession"), ({"Cookie": "a=1; b=\"quotedquoted\""}, "quotedquoted"),
    ({"X-Api-Key": "tokentokentoken"}, "tokentokentoken"), ({"X-Trace": "Zk81hhQ2pLw0"}, "Zk81hhQ2pLw0")])
def test_a_part_of_a_credential_is_hidden_wherever_it_is_quoted(header, quoted):
    for text in (told([ask("/a", **header)], f"The value {quoted} still works."), told([ask("/a", **header), ask(f"/b?q={quote(quoted)}")])):
        assert quoted not in text and quote(quoted) not in text and "[hidden]" in text


@pytest.mark.parametrize("path, secret", [
    ("/reset/Zk81hhQ2pLw0/form", "Zk81hhQ2pLw0"), ("/reset/onlyletters", "onlyletters"), ("/files/3f2b8c1e-9d4a-4e6f-8a1b-2c3d4e5f6a7b", "3f2b8c1e"),
    ("/x?state=Zk81hhQ2pLw0", "Zk81hhQ2pLw0"), ("/x?next=/&token=tokentoken", "tokentoken")])
def test_an_address_that_is_a_key_by_itself_is_hidden(path, secret):
    assert secret not in told([ask(path)], f"see {secret}")


JSON, XML = {"Content_Type": "application/json"}, {"Content_Type": "text/xml"}
INSIDE = {
    "an address in a header": lambda secret: ask("/l", Referer=f"http://app.lab/x?token={secret}"),
    "a path in a header": lambda secret: ask("/l", Referer=f"http://app.lab/reset/{secret}"),
    "a login in an address": lambda secret: ask("/l", Referer=f"http://linh:{secret}@app.lab/"),
    "an address in a query": lambda secret: ask(f"/l?next=http%3A%2F%2Fapp.lab%2Fx%3Ftoken%3D{secret}"),
    "encoded twice": lambda secret: ask(f"/l?next=http%253A%252F%252Fapp.lab%252Fx%253Ftoken%253D{secret}"),
    "JSON in a form": lambda secret: ask("/l", "POST", f'data={{"password":"{secret}"}}'),
    "encoded JSON in a form": lambda secret: ask("/l", "POST", "data=" + quote(f'{{"password": "{secret}"}}')),
    "JSON in JSON": lambda secret: ask("/l", "POST", json.dumps({"data": json.dumps({"a": [{"password": secret}]})}), **JSON),
    "GraphQL": lambda secret: ask("/l", "POST", json.dumps({"query": f'mutation{{login(name:"linh", password:"{secret}")}}'}), **JSON),
    "XML": lambda secret: ask("/l", "POST", f"<a><user>linh</user><w:Password type='x'>{secret}</w:Password></a>", **XML),
    "CDATA": lambda secret: ask("/l", "POST", f"<password><![CDATA[{secret}]]></password>", **XML),
    "multipart": lambda secret: ask("/l", "POST", f'--b\r\nContent-Disposition: form-data; name="password"\r\nX: y\r\n\r\n{secret}\r\n--b--',
                                    Content_Type="multipart/form-data; boundary=b"),
    "plain text": lambda secret: ask("/l", "POST", f"user: linh\npassword: {secret}\n", Content_Type="text/plain"),
    **{name: lambda secret, name=name: ask("/l", "POST", f"{name}={secret}") for name in (
        "mat_khau", "matkhau", "matKhauMoi", "m%E1%BA%ADt_kh%E1%BA%A9u", "ma_otp", "ma_pin", "ma_xac_nhan", "user%5Bpassword%5D", "accesstoken")},
}


@pytest.mark.parametrize("secret", ["correcthorse", "Qv7tmpWord"])
@pytest.mark.parametrize("name", INSIDE)
def test_a_secret_within_another_value_is_hidden(name, secret):
    assert secret not in told([INSIDE[name](secret)], f"the value {secret} works")


def test_a_value_that_is_encoded_without_end_is_hidden():
    assert "%2525" not in told([ask("/l?q=%" + "25" * 5000)])


def test_only_the_secret_in_a_value_is_hidden():
    shown = told([ask("/l?q=%27%20OR%201%3D1%20--", Referer="http://app.lab/x?token=correcthorse&page=2"),
                  ask("/g", "POST", json.dumps({"query": "mutation($password: String!){login(password: $password)}"}), **JSON)], "a String")
    assert "http://app.lab/x?token=[hidden]&page=2" in shown and "q=%27%20OR%201%3D1%20--" in shown
    assert "login(password: $password)" in shown and "a String" in shown


def test_ordinary_addresses_stay_readable():
    for path in ("/api/v2/notes/17", "/product-12-red-shoe-2024", "/a/really-long-but-ordinary-name.html", "/reset", "/auth/callback", "/verify/password", "/search?q=%3Cb%3Exyz%3C/b%3E"):
        assert ask(path)["url"] in told([ask(path)])


def outside_code(text):
    """What a Markdown reader would treat as text of the report itself. Follows CommonMark's rules for code."""
    kept, fence = [], ""
    for line in text.split("\n"):
        if fence:
            if re.fullmatch(r"`{%d,}\s*" % len(fence), line):
                fence = ""
        elif opened := re.fullmatch(r"(`{3,})[^`]*", line):
            fence = opened[1]
        else:
            kept.append(line)
    assert not fence
    return re.sub(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)", "CODE", "\n".join(kept))


@pytest.mark.parametrize("language", report.LANGUAGES)
def test_what_a_model_or_target_wrote_is_only_ever_code(language):
    text = texts()[f"report.{language}.md"]
    own = outside_code(text)
    assert "evil.test" in text and "&lt;" not in text
    for foreign in ("evil", "script", "Approved", "@", "Ltd", "gnp", "`", "UNION", "xyz", "Nguyễn"):
        assert foreign not in own, foreign
    assert set(re.findall(r"\]\((.*?)\)", own)) == {f"https://cwe.mitre.org/data/definitions/{number}.html" for number in (79, 89, 200, 639, 9999)}
    assert all(character.isprintable() or character == "\n" for character in text)
    assert own.count("\n# ") == 0 and own.startswith("# ")


@pytest.mark.parametrize("text", ["`", "``", "` a", "a `` b ``` c", " ", "", "a\nb", "|", "\\", "\u2028", "\ud800"])
def test_text_cannot_end_the_code_it_is_in(text):
    assert outside_code(f"x {report.span(text)} y") == "x CODE y"
    assert outside_code(f"x\n{report.block(text)}\ny") == "x\ny"
    assert outside_code(f"x\n{report.block('~~~' + text * 50, wrap=True)}\ny") == "x\ny"


def test_both_languages_say_the_same_things():
    english, vietnamese = report.LANGUAGES["en"], report.LANGUAGES["vi"]
    assert set(english) == set(vietnamese)
    for key in english:
        fields = [set(re.findall(r"\{(\w+)\}", words[key])) for words in (english, vietnamese)]
        assert fields[0] == fields[1], key
    reasons = {"own_markup", "own_address", "own_condition", "not_tied", "left_behind", "not_shown", "only_once", "control_passed",
               "control_failed", "refused", "no_answer", "code_failed", "run_ended", *evidence.DOUBTS}
    assert reasons == {key.removeprefix("why_") for key in english if key.startswith("why_")}
    source = "".join((Path(report.__file__).parent / name).read_text(encoding="utf-8") for name in ("replay.py", "evidence.py"))
    assert set(re.findall(r'(?:NOT_REPRODUCED|UNVERIFIED|CONFIRMED|Unclear)[,(] ?"(\w+)"', source)) <= reasons
    assert set(re.findall(r'"(own_\w+)"', source)) == {"own_markup", "own_address", "own_condition"}


def test_a_report_never_overwrites(tmp_path):
    content = json.loads(texts()["report.json"])
    assert {path.name for path in report.write(tmp_path, content)} == set(texts())
    (tmp_path / "report.vi.md").write_text("edited", encoding="utf-8")
    (tmp_path / "report.en.md").unlink()
    with pytest.raises(report.Refused, match="file_exists"):
        report.write(tmp_path, content)
    assert (tmp_path / "report.vi.md").read_text(encoding="utf-8") == "edited" and not (tmp_path / "report.en.md").exists()


if __name__ == "__main__":
    GOLDEN.mkdir(exist_ok=True)
    for name, text in texts().items():
        (GOLDEN / name).write_text(text, encoding="utf-8", newline="\n")
