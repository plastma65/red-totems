# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
import hashlib
import json
import threading

import pytest

from red_totems import signing
from red_totems.audit import LOG_NAME, AuditError, AuditLog, _canonical, read_chain
from red_totems.errors import Refused
from red_totems.signing import SEAL_NAME, TrustStore


@pytest.fixture
def run(tmp_path):
    """A finished, sealed run of five entries."""
    folder = tmp_path / "run"
    folder.mkdir()
    log = AuditLog(folder)
    for number in range(5):
        log.append("proxy", "request", path=f"/tìm/{number}", allowed=True, extra={2: "b", 10: 1.5})
    chain = log.close()
    fingerprint = signing.generate(tmp_path / "operator", "")
    signing.seal_audit(folder, chain, signing.load_private(tmp_path / "operator.key"))
    trust = TrustStore(tmp_path / "trust")
    trust.add(signing.load_public(tmp_path / "operator.pub"), "Operator", fingerprint)
    return folder, trust


def verify(folder, trust):
    chain = read_chain(folder)
    return chain, signing.verify_seal(folder, chain, trust)


def lines(folder):
    return (folder / LOG_NAME).read_bytes().splitlines(keepends=True)


def test_an_untouched_log_verifies(run):
    chain, signer = verify(*run)
    assert chain.entries == 5 and signer.name == "Operator"


def swap(entries, first, second):
    entries[first], entries[second] = entries[second], entries[first]
    return entries


@pytest.mark.parametrize("tamper", [
    lambda e: [e[0].replace(b"true", b"false"), *e[1:]],
    lambda e: [*e[:4], e[4].replace(b"true", b"false")],
    lambda e: [e[0].replace(b":", b": ", 1), *e[1:]],
    lambda e: [e[0].replace(b"{", b'{"actor":"x",', 1), *e[1:]],
    lambda e: e[1:],
    lambda e: e[:2] + e[3:],
    lambda e: swap(e, 1, 2),
    lambda e: [e[0], *e],
    lambda e: e[:4],
    lambda e: e[:1],
    lambda e: [],
    lambda e: [*e[:4], e[4][:-10]],
    lambda e: [*e[:4], e[4].rstrip(b"\n")],
    lambda e: [*e, b"\n"],
    lambda e: [*e, b"[]\n"],
], ids=["edit first", "edit last", "spacing", "repeated field", "delete first", "delete middle", "reorder", "duplicate",
        "cut last", "cut to one", "empty", "cut inside a line", "cut line end", "blank line", "not an entry"])
def test_tampering_is_detected(run, tamper):
    folder, trust = run
    (folder / LOG_NAME).write_bytes(b"".join(tamper(lines(folder))))
    with pytest.raises(Refused, match="audit_broken"):
        verify(folder, trust)


def forge(line, **changes):
    """An entry with other values and a hash that fits them, as a careful forger would write it."""
    entry = json.loads(line) | changes
    del entry["hash"]
    entry["hash"] = hashlib.sha256(_canonical(entry)).hexdigest()
    return _canonical(entry) + b"\n"


@pytest.mark.parametrize("changes", [{"prev": "0" * 64}, {"seq": 7}, {"seq": 3}])
def test_the_chain_alone_catches_an_entry_that_does_not_belong(run, changes):
    folder, _ = run
    entries = lines(folder)
    (folder / LOG_NAME).write_bytes(b"".join([*entries[:4], forge(entries[4], **changes)]))
    with pytest.raises(Refused, match="line 5: does not follow"):
        read_chain(folder)


def test_an_empty_log_is_not_an_intact_one(run):
    folder, _ = run
    (folder / LOG_NAME).write_bytes(b"")
    with pytest.raises(Refused, match="empty"):
        read_chain(folder)


def test_a_log_rewritten_from_scratch_does_not_match_the_seal(run, tmp_path):
    folder, trust = run
    (folder / LOG_NAME).unlink()
    log = AuditLog(folder)
    for _ in range(5):
        log.append("proxy", "request", path="/harmless")
    log.close()
    assert read_chain(folder).entries == 5  # the chain alone cannot tell
    with pytest.raises(Refused, match="not the one that was sealed"):
        verify(folder, trust)


@pytest.mark.parametrize("change", [{"entries": 4}, {"head": "0" * 64}, {"signature": "AAAA"}, {"entries": "x"}])
def test_a_changed_seal_is_refused(run, change):
    folder, trust = run
    seal = json.loads((folder / SEAL_NAME).read_bytes())
    (folder / SEAL_NAME).write_text(json.dumps(seal | change))
    with pytest.raises(Refused, match="seal_invalid|bad_signature"):
        verify(folder, trust)


def test_a_seal_by_an_unknown_key_is_refused(run):
    folder, trust = run
    trust.remove(trust.all()[0].id)
    with pytest.raises(Refused, match="untrusted_key"):
        verify(folder, trust)


def test_a_missing_seal_is_not_reported_as_sealed(run):
    folder, trust = run
    (folder / SEAL_NAME).unlink()
    assert verify(folder, trust)[1] is None


def test_an_existing_log_is_never_reopened(run):
    with pytest.raises(AuditError):
        AuditLog(run[0])


def test_a_failed_write_stops_the_log_for_good(tmp_path, monkeypatch):
    log = AuditLog(tmp_path)
    log.append("runner", "start")

    def full(descriptor):
        raise OSError("disk full")

    with monkeypatch.context() as patched:
        patched.setattr("red_totems.audit.os.fsync", full)
        with pytest.raises(AuditError, match="disk full"):
            log.append("proxy", "request")
    with pytest.raises(AuditError, match="failed earlier"):
        log.append("proxy", "request")


@pytest.mark.parametrize("value", [float("nan"), b"bytes", object()])
def test_a_value_that_cannot_be_written_stops_the_log(tmp_path, value):
    log = AuditLog(tmp_path)
    with pytest.raises(AuditError):
        log.append("proxy", "request", value=value)
    with pytest.raises(AuditError):
        log.append("proxy", "request")


def test_threads_can_share_a_log(tmp_path):
    log = AuditLog(tmp_path)
    threads = [threading.Thread(target=lambda: [log.append("proxy", "request") for _ in range(20)]) for _ in range(5)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert read_chain(tmp_path) == log.close() and log.chain.entries == 100
