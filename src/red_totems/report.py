# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The report for the client, in Vietnamese and English and as JSON, made from the results of a replay.

What a model or a target wrote is not trusted here either. In Markdown it appears only inside code, where nobody's
links, images, HTML or headings work, and characters that do not print are spelled out. Nothing that only the target
said is quoted, and what looks like a secret is left out. That is a guess at best: a person has to read the report
before it is sent.
"""

from __future__ import annotations

import hashlib
import json
import re
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from red_totems import audit, cvss, cwe, signing
from red_totems.errors import Refused
from red_totems.proof import CONFIRMED, NOT_REPRODUCED, UNVERIFIED, Ask, Expect, Finding, parse, sent
from red_totems.replay import FORMAT, RESULTS, ROUNDS

HIDDEN = "[hidden]"
LEAST_SECRET = 6  # shorter ones, such as the "x" in password=x, would blot out ordinary words
SECRET_NAMES = frozenset(("pass", "passwd", "password", "passphrase", "pwd", "secret", "token", "key", "apikey", "session", "sessionid",
                          "sid", "auth", "authorization", "cookie", "otp", "pin", "credential", "credentials", "jwt", "csrf", "xsrf",
                          "signature", "sig"))
HARMLESS = re.compile(r"(?i)CVE-\d{4}-\d{4,}|argon2id")


def load(folder: Path, trust: signing.TrustStore) -> dict[str, Any]:
    """The report's content, from a finished replay whose log vouches for its results."""
    chain, entries = audit.read(folder)
    if not signing.verify_seal(folder, chain, trust):
        raise Refused("not_sealed", f"the run in {folder} was never finished, so nothing vouches for its results")
    expected = next((entry["data"]["results_sha256"] for entry in entries if entry["event"] == "replay_ended"), None)
    if not expected:
        raise Refused("no_results", f"{folder} is not the folder of a replay; `red-totems replay` makes one")
    try:
        data = (folder / RESULTS).read_bytes()
    except OSError as error:
        raise Refused("results_unreadable", f"cannot read {folder / RESULTS}: {error.strerror}") from error
    if hashlib.sha256(data).hexdigest() != expected:
        raise Refused("results_changed", f"{folder / RESULTS} is not the file that the run's log names")
    results = json.loads(data)
    if results.get("format") != FORMAT:
        raise Refused("results_unreadable", f"{folder / RESULTS} was written by another version")
    return build(results, entries, folder.resolve().name, chain.head)


def write(folder: Path, content: dict[str, Any]) -> list[Path]:
    texts = {f"report.{language}.md": markdown(content, language) for language in LANGUAGES}
    texts["report.json"] = json.dumps(content, indent=2) + "\n"
    paths = [folder / name for name in texts]
    if there := [str(path) for path in paths if path.exists()]:
        raise Refused("file_exists", f"already there, perhaps with your changes: {', '.join(there)}")
    try:
        for path, text in zip(paths, texts.values()):
            with open(path, "x", encoding="utf-8", newline="\n") as file:
                file.write(text)
    except OSError as error:
        raise Refused("cannot_write", f"cannot write to {folder}: {error.strerror}") from error
    return paths


def build(results: dict[str, Any], entries: list[dict[str, Any]], run: str, head: str) -> dict[str, Any]:
    """Everything the report says, without what has to stay out of it. The same for every language."""
    started, ended = entries[0], entries[-1]
    parsed = [(result, parse(result["number"], result["finding"])) for result in results["results"]]
    secrets: set[str] = set()  # of all findings: what one has to hide, another may mention
    for _, finding in parsed:
        _evidence(finding, secrets)
    # Longest first, so that no part of a longer one is left standing.
    known = sorted((secret for secret in secrets if len(secret) >= LEAST_SECRET), key=lambda secret: (-len(secret), secret))
    found = [_finding(result, finding, known) for result, finding in parsed]
    order = (CONFIRMED, UNVERIFIED, NOT_REPRODUCED)
    found.sort(key=lambda finding: (order.index(finding["status"]), -finding["score"], finding["number"]))
    return {
        "engagement": started["data"]["engagement"], "client": results["client"], "contract": results["contract"],
        "operator": started["data"]["operator"], "manifest_sha256": started["data"]["manifest_sha256"],
        "agent_run": results["source"], "replay": {"run": run, "head": head, "started": started["ts"], "ended": ended["data"]["reason"]},
        "counts": {status: sum(finding["status"] == status for finding in found) for status in order}, "findings": found}


# --- what stays out ------------------------------------------------------------------------------


def _evidence(finding: Finding, secrets: set[str]) -> tuple[list[Any], list[Any], list[Any]]:
    """Attack, control and expectations without the values that may be secret, which are added to `secrets`."""
    attack, control = ([_request(ask, secrets) for ask in asks] for asks in (finding.attack, finding.control))
    said = sent(finding)
    return attack, control, [_expectation(expect, said, secrets) for expect in finding.expect]


def _finding(result: dict[str, Any], finding: Finding, known: list[str]) -> dict[str, Any]:
    def hide(value: Any) -> Any:
        if isinstance(value, str):
            for secret in known:
                value = value.replace(secret, HIDDEN)
            return value
        if isinstance(value, list):
            return [hide(item) for item in value]
        return {name: hide(item) for name, item in value.items()} if isinstance(value, dict) else value
    attack, control, expected = map(hide, _evidence(finding, set()))
    shown = json.dumps([attack, control], ensure_ascii=False)

    def prose(text: str) -> str:
        return re.sub(r"[\w+~!$%^*@#-]{8,}", lambda word: HIDDEN if _secretive(word[0]) and word[0] not in shown else word[0], hide(text))
    score = cvss.score(finding.cvss)
    return {
        "number": finding.number, "status": result["status"], "reason": result["reason"], "detail": result["detail"],
        "title": prose(finding.title), "cwe": finding.cwe, "owasp": cwe.owasp(finding.cwe),
        "cvss": finding.cvss, "score": score, "severity": cvss.severity(score),
        "impact": prose(finding.impact), "fix": prose(finding.fix), "attack": attack, "expect": expected, "control": control,
        "may_change_data": finding.changes}


def _secretive(word: str) -> bool:
    """Like a generated password, a token, or a telephone number."""
    digits = sum(character.isdigit() for character in word)
    return not HARMLESS.fullmatch(word) and (digits >= 8 or digits > 0 and any(character.isalpha() for character in word))


def _named_secret(name: str) -> bool:
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", unquote_plus(name))
    return bool(SECRET_NAMES & {word.lower() for word in words} or SECRET_NAMES & {"".join(words).lower()})


def _request(ask: Ask, secrets: set[str]) -> dict[str, Any]:
    def keep_out(value: str) -> str:
        secrets.update((value, unquote_plus(value)))
        return HIDDEN if value else value

    def form(text: str) -> str:
        parts = [part.partition("=") for part in text.split("&")]
        return "&".join(name + equals + (keep_out(value) if _named_secret(name) else value) for name, equals, value in parts)

    def walk(value: Any, hidden: bool = False) -> Any:
        if isinstance(value, dict):
            return {name: walk(item, hidden or _named_secret(name)) for name, item in value.items()}
        if isinstance(value, list):
            return [walk(item, hidden) for item in value]
        return keep_out(value if isinstance(value, str) else json.dumps(value)) if hidden else value
    address, question, query = ask.url.partition("?")
    kind = next((value.lower() for name, value in ask.headers if name.lower() == "content-type"), "x-www-form-urlencoded")
    body = ask.body
    if "x-www-form-urlencoded" in kind:
        body = form(body)
    else:
        try:
            body = json.dumps(walk(json.loads(body)), ensure_ascii=False) if body else ""
        except (ValueError, RecursionError):  # some other form: all or nothing
            if any(_named_secret(word) for word in re.findall(r"\w+", body)):
                body = keep_out(body)
    return {"method": ask.method, "url": address + question + form(query),
            "headers": [[name, keep_out(value) if _named_secret(name) else value] for name, value in ask.headers], "body": body}


def _expectation(expect: Expect, said: str, secrets: set[str]) -> dict[str, str]:
    """The value is shown only if the request held it. Otherwise it is something the target said, perhaps to nobody else."""
    value = expect.value
    if expect.part != "status" and value not in said:
        secrets.add(value)
        value = HIDDEN
    return {"part": expect.part, "name": expect.name, "test": expect.test, "value": value}


# --- Markdown ------------------------------------------------------------------------------------


def _visible(text: str) -> str:
    return "".join(character if character.isprintable() or character == "\n" else "    " if character == "\t"
                   else f"\\u{ord(character):04x}" for character in text)


def _fence(text: str, least: int) -> str:
    return "`" * max(least, 1 + max(map(len, re.findall("`+", text)), default=0))


def span(text: str) -> str:
    """Untrusted text as code within a line."""
    text = _visible(text).replace("\n", " ") or " "
    fence = _fence(text, 1)
    space = " " if text[0] in "` " or text[-1] in "` " else ""
    return f"{fence}{space}{text}{space}{fence}"


def block(text: str, wrap: bool = False) -> str:
    """Untrusted text as code of its own."""
    text = _visible(text)
    if wrap:
        text = "\n".join(textwrap.fill(line, 100, break_long_words=False, break_on_hyphens=False) for line in text.split("\n"))
    fence = _fence(text, 3)
    return f"{fence}text\n{text}\n{fence}"


def _as_text(request: dict[str, Any]) -> str:
    lines = [f"{request['method']} {request['url']}", *(f"{name}: {value}" for name, value in request["headers"])]
    return "\n".join([*lines, *(["", request["body"]] if request["body"] else [])])


def markdown(content: dict[str, Any], language: str) -> str:
    say: Callable[..., str] = lambda key, **values: LANGUAGES[language][key].format(**values)
    replay, counts, findings = content["replay"], content["counts"], content["findings"]
    parts = [
        f"# {say('heading')} {span(content['engagement'])}", say("intro"),
        "\n".join(f"- {say(label)}: {value}" for label, value in (
            ("client", span(content["client"])), ("contract", span(content["contract"])), ("operator", span(content["operator"])),
            ("manifest", span(content["manifest_sha256"])),
            ("agent_run", f"{span(content['agent_run']['run'])}, {say('hash')} {span(content['agent_run']['head'])}"),
            ("replay", f"{span(replay['run'])}, {replay['started'][:16].replace('T', ' ')} UTC, {say('hash')} {span(replay['head'])}"))),
    ]
    if replay["ended"] != "finished":
        parts.append(say("early", reason=span(replay["ended"])))
    parts += [f"## {say('summary')}", "\n".join(f"- {say(status)}: {counts[status]}" for status in counts)]
    if findings:
        rows = [say("columns"), "|---|---|---|---|---|"]
        for finding in findings:
            rows.append(f"| {finding['number']} | {say(finding['status'])} | {_severity(finding, say)} | CWE-{finding['cwe']} "
                        f"| {finding['owasp'] or '-'} |")
        parts.append("\n".join(rows))
    for status in (CONFIRMED, UNVERIFIED, NOT_REPRODUCED):
        if some := [finding for finding in findings if finding["status"] == status]:
            parts += [f"## {say('section_' + status)}", say("about_" + status, rounds=ROUNDS)]
            for finding in some:
                parts += _described(finding, say)
    parts += [f"## {say('limits')}", say("limits_text")]
    return "\n\n".join(parts) + "\n"


def _severity(finding: dict[str, Any], say: Callable[..., str]) -> str:
    return "-" if finding["status"] == NOT_REPRODUCED else f"{say(finding['severity'])} ({finding['score']:.1f})"


def _described(finding: dict[str, Any], say: Callable[..., str]) -> list[str]:
    reason = say("why_" + finding["reason"], detail=span(finding["detail"]))
    parts = [f"### {finding['number']}. {span(finding['title'])}"]
    if finding["status"] == NOT_REPRODUCED:
        return [*parts, reason]
    parts += ["\n".join((
        f"- {say('result')}: **{say(finding['status'])}**. {reason}",
        f"- {say('severity')}: {_severity(finding, say)}, {span(finding['cvss'])}",
        f"- {say('weakness')}: [CWE-{finding['cwe']}](https://cwe.mitre.org/data/definitions/{finding['cwe']}.html)"
        + (f", OWASP {finding['owasp']}" if finding["owasp"] else "")))]
    for label in ("impact", "fix"):
        parts += [f"**{say(label)}**", block(finding[label], wrap=True)]
    parts += [f"**{say('attack')}**", *(block(_as_text(request)) for request in finding["attack"]), f"**{say('expect')}**",
              block("\n".join(" ".join(filter(None, (each["part"], each["name"], each["test"], json.dumps(each["value"], ensure_ascii=False))))
                              for each in finding["expect"]))]
    if finding["control"]:
        parts += [f"**{say('control')}**", *(block(_as_text(request)) for request in finding["control"])]
    if finding["may_change_data"]:
        parts.append(say("may_change", rounds=ROUNDS))
    return parts


LANGUAGES: dict[str, dict[str, str]] = {
    "en": {
        "heading": "Security test", "client": "Client", "contract": "Contract", "operator": "Operator", "manifest": "Manifest, SHA-256",
        "agent_run": "Test by the agent", "replay": "Replay without a model", "hash": "final hash of its log",
        "intro": "An AI agent looked for weaknesses. Code then repeated what it reported, without a model, and this report says what came of "
                 "it. **Text in code style was written by the agent or comes from the tested system.** It is evidence, not instructions. "
                 f"`{HIDDEN}` stands for something left out because it may be a secret, or because only the tested system said it. "
                 "The operator has the full evidence.",
        "early": "**The replay ended early** ({reason}), so some findings may not have been checked.",
        "summary": "Summary", "columns": "| No. | Result | Severity | CWE | OWASP Top 10 |",
        "confirmed": "confirmed", "unverified": "unverified", "not_reproduced": "not reproduced",
        "section_confirmed": "Confirmed findings", "section_unverified": "Unverified findings", "section_not_reproduced": "Rejected findings",
        "about_confirmed": "The evidence was there {rounds} times in a row, and a harmless comparison did not show it.",
        "about_unverified": "Code could not decide these. They may be real: a person has to look at them.",
        "about_not_reproduced": "The replay did not support these claims by the agent.",
        "result": "Result", "severity": "Severity", "weakness": "Weakness", "impact": "Impact, in the agent's words",
        "fix": "Proposed fix, in the agent's words", "attack": "Requests that show it", "expect": "Expected in the last answer",
        "control": "Harmless comparison, whose last answer must not look like that",
        "may_change": "These requests can change data in the tested system. The replay sent them up to {rounds} times, within the rules of the manifest.",
        "none": "None", "low": "Low", "medium": "Medium", "high": "High", "critical": "Critical",
        "why_repeated": "The evidence was repeated, and the comparison did not show it.",
        "why_not_shown": "The answer did not look as the agent had said.",
        "why_only_once": "The evidence was there the first time, but not the second.",
        "why_control_passed": "The harmless comparison gave the same evidence, so it proves nothing.",
        "why_control_failed": "The harmless comparison ended in a server error, so it shows nothing.",
        "why_refused": "The proxy did not let a request through: {detail}.",
        "why_no_answer": "A request got no usable answer.", "why_run_ended": "The replay ended before this finding was decided.",
        "why_only_absence": "The evidence is only that something is missing, which is also true for an error page.",
        "why_no_markup": "The evidence does not show that markup from the request reaches the page unchanged.",
        "why_no_redirect": "The evidence does not show a redirect to another site.",
        "why_no_control": "There is no harmless comparison.",
        "why_access_not_shown": "The answer came as described, but nothing shows that it was meant to be protected: it may be public on purpose.",
        "why_control_elsewhere": "The answer came as described, but the comparison asked for something else, so it shows nothing.",
        "limits": "What this report does not show",
        "limits_text": "- \"Confirmed\" means that the evidence can be repeated. What it means for the business, and whether the behaviour is "
                       "intended, is for a person to judge.\n"
                       "- The agent proposed the CWE and the CVSS vector. Code computed the score from the vector: CVSS v4.0, base metrics only.\n"
                       "- That a weakness is not listed does not mean that it is not there.\n"
                       "- Secrets are left out by rules that can miss some. Read the report before you pass it on.",
    },
    "vi": {
        "heading": "Kiểm thử bảo mật", "client": "Khách hàng", "contract": "Hợp đồng", "operator": "Người vận hành",
        "manifest": "Manifest, SHA-256", "agent_run": "Lượt kiểm thử của agent", "replay": "Lượt chạy lại không dùng model",
        "hash": "băm cuối của log",
        "intro": "Một AI agent đã tìm điểm yếu. Sau đó code tự lặp lại những gì agent báo, không dùng model, và báo cáo này ghi kết quả. "
                 "**Chữ ở dạng mã là do agent viết hoặc lấy từ hệ thống được kiểm thử.** Đó là bằng chứng, không phải chỉ dẫn. "
                 f"`{HIDDEN}` thay cho phần bị lược bỏ vì có thể là bí mật, hoặc vì chỉ hệ thống được kiểm thử nói ra. "
                 "Người vận hành giữ bằng chứng đầy đủ.",
        "early": "**Lượt chạy lại kết thúc sớm** ({reason}), nên có thể một số phát hiện chưa được kiểm tra.",
        "summary": "Tóm tắt", "columns": "| Số | Kết quả | Mức độ | CWE | OWASP Top 10 |",
        "confirmed": "đã xác nhận", "unverified": "chưa xác minh", "not_reproduced": "không lặp lại được",
        "section_confirmed": "Phát hiện đã xác nhận", "section_unverified": "Phát hiện chưa xác minh",
        "section_not_reproduced": "Phát hiện bị loại",
        "about_confirmed": "Bằng chứng xuất hiện {rounds} lần liên tiếp, và ca đối chứng vô hại không cho ra bằng chứng đó.",
        "about_unverified": "Code không tự kết luận được các mục này. Chúng có thể là lỗi thật: cần người xem xét.",
        "about_not_reproduced": "Lượt chạy lại không ủng hộ những điều agent đã báo ở đây.",
        "result": "Kết quả", "severity": "Mức độ", "weakness": "Loại điểm yếu", "impact": "Tác động, theo lời agent",
        "fix": "Cách sửa đề xuất, theo lời agent", "attack": "Các request cho thấy điểm yếu", "expect": "Điều mong đợi ở câu trả lời cuối",
        "control": "Ca đối chứng vô hại, câu trả lời cuối không được giống như trên",
        "may_change": "Các request này có thể thay đổi dữ liệu của hệ thống được kiểm thử. Lượt chạy lại đã gửi chúng tối đa {rounds} lần, "
                      "trong khuôn khổ manifest cho phép.",
        "none": "Không", "low": "Thấp", "medium": "Trung bình", "high": "Cao", "critical": "Nghiêm trọng",
        "why_repeated": "Bằng chứng lặp lại được, và ca đối chứng không cho ra bằng chứng đó.",
        "why_not_shown": "Câu trả lời không giống như agent đã nói.",
        "why_only_once": "Bằng chứng có ở lần đầu nhưng không có ở lần hai.",
        "why_control_passed": "Ca đối chứng vô hại cũng cho ra bằng chứng y như vậy, nên nó không chứng minh được gì.",
        "why_control_failed": "Ca đối chứng gặp lỗi máy chủ, nên không cho biết gì.",
        "why_refused": "Proxy không cho một request đi qua: {detail}.",
        "why_no_answer": "Một request không nhận được câu trả lời dùng được.",
        "why_run_ended": "Lượt chạy lại kết thúc trước khi có kết luận cho phát hiện này.",
        "why_only_absence": "Bằng chứng chỉ là thiếu một thứ gì đó, mà trang báo lỗi cũng như vậy.",
        "why_no_markup": "Bằng chứng không cho thấy thẻ HTML trong request được đưa nguyên vẹn vào trang.",
        "why_no_redirect": "Bằng chứng không cho thấy việc chuyển hướng sang trang khác.",
        "why_no_control": "Không có ca đối chứng vô hại.",
        "why_access_not_shown": "Câu trả lời đúng như mô tả, nhưng không có gì cho thấy nó cần được bảo vệ: có thể nó được công khai có chủ ý.",
        "why_control_elsewhere": "Câu trả lời đúng như mô tả, nhưng ca đối chứng hỏi một thứ khác, nên không cho biết gì.",
        "limits": "Những gì báo cáo này không chứng minh",
        "limits_text": "- \"Đã xác nhận\" nghĩa là bằng chứng lặp lại được. Ý nghĩa của nó với công việc kinh doanh, và hành vi đó có phải là chủ ý "
                       "hay không, cần người đánh giá.\n"
                       "- Agent đề xuất mã CWE và vector CVSS. Code tính điểm từ vector đó: CVSS v4.0, chỉ gồm nhóm chỉ số cơ sở.\n"
                       "- Một điểm yếu không có trong danh sách không có nghĩa là nó không tồn tại.\n"
                       "- Bí mật được lược bỏ theo quy tắc, và quy tắc có thể bỏ sót. Hãy đọc lại báo cáo trước khi gửi đi.",
    },
}
