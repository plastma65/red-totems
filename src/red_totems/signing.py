# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Ed25519 keys, the list of trusted keys, manifest signatures and audit seals.

A manifest names the key that should have signed it, but that proves nothing by itself: anyone can make a key.
A key counts only after the operator added it to the trust list, giving a fingerprint that the approver sent
through another channel.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from red_totems import audit
from red_totems.errors import Refused
from red_totems.manifest import KEY_ID, MAX_BYTES, SCHEMA, Manifest, parse
from red_totems.policy import check_validity

SEAL_NAME = "audit.seal"
# What is signed starts with its purpose, so a signature for one thing is never valid for another.
MANIFEST_CONTEXT = f"{SCHEMA}\n".encode()
SEAL_CONTEXT = b"audit-seal/1\n"


# --- keys ---------------------------------------------------------------------------------------


def raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(key: Ed25519PublicKey) -> str:
    return "sha256:" + hashlib.sha256(raw_public(key)).hexdigest()


def _create(path: Path, data: bytes, mode: int = 0o644) -> None:
    """Write a new file; never replace one."""
    try:
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), mode), "wb") as file:
            file.write(data)
    except FileExistsError as error:
        raise Refused("file_exists", f"{path} already exists") from error
    except OSError as error:
        raise Refused("cannot_write", f"cannot write {path}: {error.strerror}") from error


def _read(path: Path, reason: str) -> bytes:
    try:
        with open(path, "rb") as file:
            return file.read(MAX_BYTES + 1)
    except OSError as error:
        raise Refused(reason, f"cannot read {path}: {error.strerror}") from error


def generate(base: Path, passphrase: str) -> str:
    """Write `<base>.key` (private) and `<base>.pub`, and return the key's fingerprint."""
    key = Ed25519PrivateKey.generate()
    protection = (serialization.BestAvailableEncryption(passphrase.encode()) if passphrase
                  else serialization.NoEncryption())
    public = base.with_name(base.name + ".pub")
    if public.exists():
        raise Refused("file_exists", f"{public} already exists")
    _create(base.with_name(base.name + ".key"), key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, protection), 0o600)
    _create(public, key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return key_id(key.public_key())


def is_encrypted(path: Path) -> bool:
    return b"BEGIN ENCRYPTED PRIVATE KEY" in _read(path, "key_unreadable")


def load_private(path: Path, passphrase: str = "") -> Ed25519PrivateKey:
    try:
        key = serialization.load_pem_private_key(_read(path, "key_unreadable"), passphrase.encode() or None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise Refused("key_unreadable", f"{path} is not a private key, or the passphrase is wrong") from error
    if not isinstance(key, Ed25519PrivateKey):
        raise Refused("key_unreadable", f"{path} is not an Ed25519 key")
    return key


def load_public(path: Path) -> Ed25519PublicKey:
    return read_public(_read(path, "key_unreadable"), str(path))


def read_public(data: bytes, what: str = "this") -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(data)
    except (ValueError, UnsupportedAlgorithm) as error:
        raise Refused("key_unreadable", f"{what} is not a public key") from error
    if not isinstance(key, Ed25519PublicKey):
        raise Refused("key_unreadable", f"{what} is not an Ed25519 key")
    return key


# --- trust list ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class TrustedKey:
    id: str
    name: str
    key: Ed25519PublicKey


class TrustStore:
    """One small file per trusted key, named after its fingerprint."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def _path(self, identifier: str) -> Path:
        if not KEY_ID.fullmatch(identifier):
            raise Refused("fingerprint_invalid", "a fingerprint is sha256: and 64 hexadecimal digits")
        return self.folder / f"{identifier.removeprefix('sha256:')}.json"

    def add(self, key: Ed25519PublicKey, name: str, fingerprint: str) -> None:
        path = self._path(fingerprint)
        if key_id(key) != fingerprint:
            raise Refused("fingerprint_mismatch", f"this key's fingerprint is {key_id(key)}")
        if not name.strip() or not name.isprintable():
            raise Refused("name_invalid", "give the name of the person or company that holds the key")
        self.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        entry = {"name": name, "public_key": base64.b64encode(raw_public(key)).decode()}
        _create(path, json.dumps(entry, ensure_ascii=False, indent=2).encode() + b"\n", 0o600)

    def get(self, identifier: str) -> TrustedKey:
        path = self._path(identifier)
        if not path.exists():
            raise Refused("untrusted_key", f"{identifier} is not on the trust list")
        try:
            entry = json.loads(_read(path, "trust_unreadable"))
            key = Ed25519PublicKey.from_public_bytes(base64.b64decode(entry["public_key"], validate=True))
            found = TrustedKey(key_id(key), str(entry["name"]), key)
        except (ValueError, KeyError, TypeError) as error:
            raise Refused("trust_unreadable", f"{path} is damaged") from error
        if found.id != identifier:
            raise Refused("trust_unreadable", f"{path} holds a different key")
        return found

    def remove(self, identifier: str) -> None:
        path = self._path(identifier)
        if not path.exists():
            raise Refused("untrusted_key", f"{identifier} is not on the trust list")
        path.unlink()

    def all(self) -> list[TrustedKey]:
        return [self.get(f"sha256:{path.stem}") for path in sorted(self.folder.glob("*.json"))]


# --- manifests ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class Engagement:
    """A manifest whose signature was checked. `data` is the exact bytes that were signed, `sha256` their hash."""

    manifest: Manifest
    signer: TrustedKey
    sha256: str
    data: bytes


def signature_path(manifest: Path) -> Path:
    return manifest.with_name(manifest.name + ".sig")


def read_manifest(path: Path) -> bytes:
    return _read(path, "manifest_unreadable")


def sign_manifest(path: Path, data: bytes, key: Ed25519PrivateKey) -> Path:
    """Sign `data`, which is what the approver was shown, not whatever `path` holds by now."""
    manifest = parse(data)
    if manifest.key_id != key_id(key.public_key()):
        raise Refused("wrong_key", f"approver.key_id should be {key_id(key.public_key())} for this key")
    target = signature_path(path)
    _create(target, base64.b64encode(key.sign(MANIFEST_CONTEXT + data)) + b"\n")
    return target


def verify_manifest(path: Path, trust: TrustStore, now: datetime) -> Engagement:
    data = read_manifest(path)  # read once: what is checked is what is used
    signature = _signature(_read(signature_path(path), "signature_missing"))
    manifest = parse(data)
    signer = trust.get(manifest.key_id)
    try:
        signer.key.verify(signature, MANIFEST_CONTEXT + data)
    except InvalidSignature as error:
        raise Refused("bad_signature", "the manifest is not what the approver signed") from error
    if refusal := check_validity(manifest.policy, now):
        raise Refused(refusal.reason.value, refusal.detail)
    return Engagement(manifest, signer, hashlib.sha256(data).hexdigest(), data)


def _signature(text: bytes | str) -> bytes:
    try:
        signature = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError) as error:
        raise Refused("bad_signature", "the signature is not valid base64") from error
    if len(signature) != 64:
        raise Refused("bad_signature", "the signature has the wrong length")
    return signature


# --- audit seals --------------------------------------------------------------------------------


def _seal_message(chain: audit.Chain) -> bytes:
    return SEAL_CONTEXT + f"{chain.entries}\n{chain.head}\n".encode()


def seal_audit(folder: Path, chain: audit.Chain, key: Ed25519PrivateKey) -> None:
    """Sign the finished log's length and final hash, so that cutting its end shows."""
    seal = {"entries": chain.entries, "head": chain.head, "key_id": key_id(key.public_key()),
            "signature": base64.b64encode(key.sign(_seal_message(chain))).decode()}
    _create(folder / SEAL_NAME, json.dumps(seal, indent=2).encode() + b"\n")


def verify_seal(folder: Path, chain: audit.Chain, trust: TrustStore) -> TrustedKey | None:
    """The key that sealed this log, or None when it was never sealed."""
    if not (folder / SEAL_NAME).exists():
        return None
    try:
        seal = json.loads(_read(folder / SEAL_NAME, "seal_invalid"))
        sealed = audit.Chain(int(seal["entries"]), str(seal["head"]))
        identifier, signature = str(seal["key_id"]), str(seal["signature"])
    except (ValueError, KeyError, TypeError) as error:
        raise Refused("seal_invalid", "the seal is damaged") from error
    signer = trust.get(identifier)
    try:
        signer.key.verify(_signature(signature), _seal_message(sealed))
    except InvalidSignature as error:
        raise Refused("seal_invalid", "the seal's signature is wrong") from error
    if sealed != chain:
        raise Refused("audit_broken", f"the log has {chain.entries} entries, but {sealed.entries} were sealed"
                      if sealed.entries != chain.entries else "the log is not the one that was sealed")
    return signer
