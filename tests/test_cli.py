# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from conftest import encode

from red_totems import __version__, containers, signing
from red_totems.audit import LOG_NAME, AuditLog
from red_totems.cli import main
from red_totems.errors import Refused

EVAL = ["eval", "e.json", "--model", "script:x", "--key", "o.key"]
LIMITS = ["--total-usd", "1", "--total-minutes", "1"]


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("RED_TOTEMS_HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def answers(monkeypatch):
    """Answers for the prompts, in order."""
    given = []
    monkeypatch.setattr("getpass.getpass", lambda prompt: given.pop(0))
    monkeypatch.setattr("builtins.input", lambda prompt: given.pop(0))
    return given


def test_version_is_printed(capsys):
    with pytest.raises(SystemExit) as stopped:
        main(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr().out == f"red-totems {__version__}\n"


@pytest.mark.parametrize("arguments", [["--no-such-option"], ["trust"], ["sign", "x.json"], ["trust", "add", "x.pub", "--name", "A"],
                                       [*EVAL, "--times", "1", "--total-usd", "1"], [*EVAL, "--times", "1", "--total-minutes", "1"],
                                       [*EVAL, "--total-usd", "1", "--total-minutes", "1"], [*EVAL, *LIMITS, "--times", "0"],
                                       [*EVAL, *LIMITS, "--times", "1", "--goal", "all"]])
def test_wrong_usage_exits_with_2(arguments):
    with pytest.raises(SystemExit) as stopped:
        main(arguments)
    assert stopped.value.code == 2


def test_the_whole_way_from_key_to_verified_manifest(tmp_path, answers, capsys, example):
    answers += ["secret", "secret"]
    assert main(["keygen", "approver"]) == 0
    fingerprint = signing.key_id(signing.load_public(tmp_path / "approver.pub"))
    assert fingerprint in capsys.readouterr().out

    now = datetime.now(timezone.utc)
    example["approver"]["key_id"] = fingerprint
    example["valid"] = {"from": f"{now - timedelta(days=1):%Y-%m-%dT%H:%M:%SZ}", "until": f"{now + timedelta(days=1):%Y-%m-%dT%H:%M:%SZ}"}
    (tmp_path / "e.json").write_bytes(encode(example))

    answers += ["yes"]  # not the engagement id
    assert main(["sign", "e.json", "--key", "approver.key"]) == 1
    assert not (tmp_path / "e.json.sig").exists()
    answers += ["ENG-2027-001", "secret"]
    assert main(["sign", "e.json", "--key", "approver.key"]) == 0
    assert "staging.example.vn port 443" in capsys.readouterr().out  # the approver saw what they signed

    assert main(["verify", "e.json"]) == 1
    assert "untrusted_key" in capsys.readouterr().err
    assert main(["trust", "add", "approver.pub", "--name", "Công ty Ví Dụ", "--fingerprint", fingerprint]) == 0
    assert main(["verify", "e.json"]) == 0
    shown = capsys.readouterr().out
    assert "Công ty Ví Dụ" in shown and "/payment/*" in shown and "yes" in shown

    assert main(["trust", "list"]) == 0 and fingerprint in capsys.readouterr().out
    assert main(["trust", "remove", fingerprint]) == 0
    assert main(["verify", "e.json"]) == 1


def test_different_passphrases_make_no_key(tmp_path, answers):
    answers += ["one", "two"]
    assert main(["keygen", "approver"]) == 1
    assert not list(tmp_path.glob("approver*"))


@pytest.mark.parametrize("end", [KeyboardInterrupt, EOFError])
def test_a_question_that_nobody_answers_ends_without_a_traceback(tmp_path, monkeypatch, capsys, end):
    def ask(_):
        raise end
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("getpass.getpass", ask)
    try:
        code = main(["keygen", "approver"])
    except (KeyboardInterrupt, EOFError):  # it would end the whole test run
        pytest.fail("it ended with a traceback")
    assert code == 130
    assert "stopped" in capsys.readouterr().err and not list(tmp_path.iterdir())


def test_a_key_without_a_passphrase_gives_a_warning(answers, capsys):
    answers += ["", ""]
    assert main(["keygen", "approver"]) == 0
    assert "warning" in capsys.readouterr().err


def test_missing_files_are_refused_without_a_traceback(capsys):
    for arguments in (["verify", "no.json"], ["sign", "no.json", "--key", "no.key"], ["audit", "verify", "no"], ["trust", "remove", "x"]):
        assert main(arguments) == 1
        assert capsys.readouterr().err.startswith("refused: ")


def test_audit_verify(tmp_path, capsys):
    log = AuditLog(tmp_path)
    log.append("controller", "run_started", engagement="LAB-001", operator="Linh")
    log.append("runner", "stop")
    head = log.close().head
    assert main(["audit", "verify", "."]) == 3
    said = capsys.readouterr().out
    assert "never sealed" in said and "engagement LAB-001, started 2" in said and "operator Linh" in said
    assert main(["audit", "verify", ".", "--head", head]) == 0
    assert main(["audit", "verify", ".", "--head", "0" * 64]) == 1

    signing.generate(tmp_path / "operator", "")
    signing.seal_audit(tmp_path, log.chain, signing.load_private(tmp_path / "operator.key"))
    fingerprint = json.loads((tmp_path / "audit.seal").read_bytes())["key_id"]
    main(["trust", "add", "operator.pub", "--name", "Me", "--fingerprint", fingerprint])
    assert main(["audit", "verify", "."]) == 0
    (tmp_path / LOG_NAME).write_bytes((tmp_path / LOG_NAME).read_bytes().splitlines(keepends=True)[0])
    assert main(["audit", "verify", "."]) == 1


@pytest.fixture
def lab_manifest(tmp_path):
    """The lab example, signed by a trusted key."""
    content = json.loads((Path(__file__).parents[1] / "examples" / "lab.example.json").read_text(encoding="utf-8"))
    fingerprint = signing.generate(tmp_path / "k", "")
    assert main(["trust", "add", "k.pub", "--name", "K", "--fingerprint", fingerprint]) == 0
    now = datetime.now(timezone.utc)
    content["approver"]["key_id"] = fingerprint
    content["valid"] = {"from": f"{now - timedelta(hours=1):%Y-%m-%dT%H:%M:%SZ}", "until": f"{now + timedelta(hours=1):%Y-%m-%dT%H:%M:%SZ}"}
    data = encode(content)
    Path("lab.json").write_bytes(data)
    signing.sign_manifest(Path("lab.json"), data, signing.load_private(tmp_path / "k.key"))


def test_a_replay_of_something_else_starts_nothing(tmp_path, capsys, monkeypatch, lab_manifest):
    (tmp_path / "old").mkdir()
    log = AuditLog(tmp_path / "old")
    log.append("controller", "run_started", engagement="LAB-001")
    log.close()
    monkeypatch.setattr("subprocess.Popen", None)
    monkeypatch.setattr("subprocess.run", None)
    for folder, reason in (("nothing", "audit_unreadable"), ("old", "not_sealed")):
        assert main(["replay", "lab.json", folder, "--key", "k.key"]) == 1
        assert reason in capsys.readouterr().err and not Path("runs").exists()
        assert main(["report", folder]) == 1
        assert reason in capsys.readouterr().err


@pytest.mark.parametrize("wanted, reason", [("claude-api", "model_not_allowed"), ("claude-code", "model_not_allowed"),
                                            ("something", "unknown_model"), ("script:no.json", "script_unreadable")])
def test_an_agent_whose_model_is_refused_starts_nothing(capsys, monkeypatch, lab_manifest, wanted, reason):
    monkeypatch.setattr("subprocess.Popen", None)
    monkeypatch.setattr("subprocess.run", None)
    assert main(["agent", "lab.json", "--model", wanted, "--key", "k.key"]) == 1
    assert reason in capsys.readouterr().err and not Path("runs").exists()


def test_an_eval_whose_model_is_refused_starts_nothing(capsys, monkeypatch, lab_manifest):
    monkeypatch.setattr("subprocess.Popen", None)
    monkeypatch.setattr("subprocess.run", None)
    given = ["eval", "lab.json", "--times", "1", "--total-usd", "20", "--total-minutes", "1", "--key", "k.key", "--model"]
    for wanted, reason in (("claude-api", "model_not_allowed"), ("script:no.json", "script_unreadable")):
        assert main([*given, wanted]) == 1
        assert reason in capsys.readouterr().err and not Path("evals").exists()


def test_a_run_whose_folder_containers_cannot_read_starts_nothing(tmp_path, capsys, monkeypatch, lab_manifest):
    monkeypatch.setattr("subprocess.Popen", None)
    monkeypatch.setattr("subprocess.run", None)
    levels = len((tmp_path / "runs" / "LAB-001" / "shared" / "lease").resolve().parts) - 1
    monkeypatch.setattr(containers, "MOST_LEVELS", levels - 1)
    assert main(["run", "lab.json", "true", "--key", "k.key"]) == 1
    assert "folder_too_deep" in capsys.readouterr().err and not Path("runs").exists()
    monkeypatch.setattr(containers, "MOST_LEVELS", 1)
    assert main(["lab", "up"]) == 1
    assert "folder_too_deep" in capsys.readouterr().err


def test_the_deepest_folder_that_containers_can_read(tmp_path, monkeypatch):
    levels = len(tmp_path.resolve().parts) - 1
    monkeypatch.setattr(containers, "MOST_LEVELS", levels)
    containers.check_depth(tmp_path)
    with pytest.raises(Refused, match=f"{levels + 1} levels below the drive"):
        containers.check_depth(tmp_path / "x")
    monkeypatch.setattr(containers, "MOST_LEVELS", None)  # not on Windows
    containers.check_depth(tmp_path / "x")
