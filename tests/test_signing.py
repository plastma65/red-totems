# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
import base64
import os
import shutil
from datetime import timedelta

import pytest
from conftest import WORKING_HOURS, encode

from harness import signing
from harness.errors import Refused
from harness.signing import TrustStore


@pytest.fixture
def signed(tmp_path, example):
    """(manifest path, trust list) for a manifest signed by a trusted approver."""
    fingerprint = signing.generate(tmp_path / "approver", "")
    example["approver"]["key_id"] = fingerprint
    path = tmp_path / "engagement.json"
    path.write_bytes(encode(example))
    signing.sign_manifest(path, path.read_bytes(), signing.load_private(tmp_path / "approver.key"))
    trust = TrustStore(tmp_path / "trust")
    trust.add(signing.load_public(tmp_path / "approver.pub"), "Công ty Ví Dụ", fingerprint)
    return path, trust


def reason(path, trust, now=WORKING_HOURS):
    with pytest.raises(Refused) as refused:
        signing.verify_manifest(path, trust, now)
    return refused.value.reason


def test_a_signed_manifest_from_a_trusted_key_is_accepted(signed):
    path, trust = signed
    engagement = signing.verify_manifest(path, trust, WORKING_HOURS)
    assert engagement.manifest.id == "ENG-2027-001" and engagement.signer.name == "Công ty Ví Dụ"


def test_any_changed_byte_is_refused(signed):
    path, trust = signed
    original = path.read_bytes()
    for changed in (original + b"\n", original.replace(b'"minutes": 120', b'"minutes": 121'),
                    original.replace(b"/payment/*", b"/payment/x"), original.replace(b": ", b":  ", 1)):
        assert changed != original
        path.write_bytes(changed)
        assert reason(path, trust) == "bad_signature"


def test_a_key_that_is_not_trusted_is_refused(signed, tmp_path):
    path, trust = signed
    trust.remove(trust.all()[0].id)
    assert reason(path, trust) == "untrusted_key"


def test_signing_with_your_own_key_does_not_help(signed, tmp_path, example):
    path, trust = signed
    example["approver"]["key_id"] = signing.generate(tmp_path / "mallory", "")
    forged = tmp_path / "forged.json"
    forged.write_bytes(encode(example))
    signing.sign_manifest(forged, forged.read_bytes(), signing.load_private(tmp_path / "mallory.key"))
    assert reason(forged, trust) == "untrusted_key"
    # Naming the trusted key while signing with another one.
    forged.write_bytes(path.read_bytes())
    assert reason(forged, trust) == "bad_signature"


@pytest.mark.parametrize("moment, expected", [
    (WORKING_HOURS - timedelta(days=30), "not_yet_valid"), (WORKING_HOURS + timedelta(days=30), "expired"),
])
def test_dates_are_checked(signed, moment, expected):
    assert reason(*signed, moment) == expected


@pytest.mark.parametrize("signature", [b"", b"???", base64.b64encode(b"short"), base64.b64encode(bytes(64)), b"\xff\xfe"])
def test_a_damaged_signature_is_refused(signed, signature):
    path, trust = signed
    signing.signature_path(path).write_bytes(signature)
    assert reason(path, trust) == "bad_signature"


def test_missing_files_are_refused(signed):
    path, trust = signed
    signing.signature_path(path).unlink()
    assert reason(path, trust) == "signature_missing"
    path.unlink()
    assert reason(path, trust) == "manifest_unreadable"


def test_a_signature_is_only_good_for_its_purpose(signed, tmp_path):
    path, trust = signed
    key = signing.load_private(tmp_path / "approver.key")
    signing.signature_path(path).write_bytes(base64.b64encode(key.sign(path.read_bytes())))  # without the context
    assert reason(path, trust) == "bad_signature"


def test_the_approver_signs_only_manifests_that_name_their_key(signed, tmp_path, example):
    path = tmp_path / "other.json"
    path.write_bytes(encode(example | {"approver": {**example["approver"], "key_id": "sha256:" + "0" * 64}}))
    with pytest.raises(Refused, match="wrong_key"):
        signing.sign_manifest(path, path.read_bytes(), signing.load_private(tmp_path / "approver.key"))


# --- keys and trust ---

def test_keys_are_protected_and_never_overwritten(tmp_path):
    signing.generate(tmp_path / "k", "correct horse")
    assert signing.is_encrypted(tmp_path / "k.key")
    signing.load_private(tmp_path / "k.key", "correct horse")
    for wrong in ("", "wrong"):
        with pytest.raises(Refused, match="key_unreadable"):
            signing.load_private(tmp_path / "k.key", wrong)
    before = (tmp_path / "k.key").read_bytes()
    with pytest.raises(Refused, match="file_exists"):
        signing.generate(tmp_path / "k", "")
    (tmp_path / "k.pub").unlink()  # the private key alone is protected too
    with pytest.raises(Refused, match="file_exists"):
        signing.generate(tmp_path / "k", "")
    assert (tmp_path / "k.key").read_bytes() == before


@pytest.mark.skipif(os.name == "nt", reason="Windows has no POSIX file modes")
def test_a_private_key_is_readable_only_by_its_owner(tmp_path):
    signing.generate(tmp_path / "k", "")
    assert (tmp_path / "k.key").stat().st_mode & 0o077 == 0


def test_a_key_is_trusted_only_with_its_own_fingerprint(tmp_path):
    fingerprint = signing.generate(tmp_path / "a", "")
    other = signing.generate(tmp_path / "b", "")
    trust, key = TrustStore(tmp_path / "trust"), signing.load_public(tmp_path / "a.pub")
    for given, expected in ((other, "fingerprint_mismatch"), ("", "fingerprint_invalid"), ("../../x", "fingerprint_invalid")):
        with pytest.raises(Refused) as refused:
            trust.add(key, "A", given)
        assert refused.value.reason == expected
    assert trust.all() == []
    trust.add(key, "A", fingerprint)
    assert [entry.name for entry in trust.all()] == ["A"]


def test_a_trust_file_put_under_another_name_is_refused(tmp_path):
    fingerprints = [signing.generate(tmp_path / name, "") for name in "ab"]
    trust = TrustStore(tmp_path / "trust")
    trust.add(signing.load_public(tmp_path / "a.pub"), "A", fingerprints[0])
    source = tmp_path / "trust" / f"{fingerprints[0][7:]}.json"
    shutil.copy(source, source.with_name(f"{fingerprints[1][7:]}.json"))
    with pytest.raises(Refused, match="trust_unreadable"):
        trust.get(fingerprints[1])
