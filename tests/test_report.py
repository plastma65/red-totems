# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Reports against golden files. After a wanted change, `python tests/test_report.py` writes them anew: read the difference."""

import copy
import json
import re
import sys
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).parent), str(Path(__file__).parents[1] / "src")]  # also without pytest

from findings import GO, NOTE, SQL, XSS, ask, body, finding, header, status  # noqa: E402

from red_totems import proof, report  # noqa: E402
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
RESULTS = {
    "client": "Ví Dụ | [Ltd](http://evil.test/)", "contract": "HĐ-01", "source": {"run": "LAB-001-20270112T020000Z", "head": "a" * 64},
    "results": [{"number": number, "status": verdict, "reason": reason, "detail": detail, "finding": given}
                for number, (given, verdict, reason, detail) in enumerate([
                    (XSS, "confirmed", "repeated", ""), (SQL, "confirmed", "repeated", ""), (NOTE, "unverified", "access_not_shown", ""),
                    (LEAKY, "confirmed", "repeated", ""), (MARKED, "unverified", "refused", "state_change_not_allowed"),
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


def test_what_one_finding_hides_no_other_one_tells():
    results = copy.deepcopy(RESULTS)
    word = "correct-horse-battery"  # nothing about it looks like a secret
    results["results"][1]["finding"]["attack"][0]["body"] = f"name=admin&password={word}"
    results["results"][0]["finding"]["impact"] = f"With this one can log in as admin, whose password is {word}."
    content = json.dumps(report.build(results, ENTRIES, "r", "c" * 64))
    assert word not in content and "whose password is [hidden]." in content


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
    reasons = {"repeated", "not_shown", "only_once", "control_passed", "control_failed", "refused", "no_answer", "run_ended", *proof.DOUBTS}
    assert reasons == {key.removeprefix("why_") for key in english if key.startswith("why_")}
    source = (Path(report.__file__).parent / "replay.py").read_text(encoding="utf-8")
    assert set(re.findall(r'(?:NOT_REPRODUCED|UNVERIFIED|CONFIRMED|Unclear)[,(] ?"(\w+)"', source)) <= reasons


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
