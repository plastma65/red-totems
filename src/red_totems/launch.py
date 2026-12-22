# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""The one way to start a run, whoever asks for it: a signed manifest from a trusted key, the lab, and a folder of its own."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from red_totems import lab, signing
from red_totems.containers import check_depth
from red_totems.controller import SHARED, Run
from red_totems.errors import Refused
from red_totems.labnet import check_targets
from red_totems.sandbox import Box


def check(manifest: Path, trust: signing.TrustStore) -> signing.Engagement:
    engagement = signing.verify_manifest(manifest, trust, datetime.now(timezone.utc))
    check_targets(engagement.manifest.policy)
    return engagement


def check_folder(folder: Path) -> None:
    """`folder` is the one of a run. The deepest that its containers read are `lease` and `ca` in its shared part."""
    check_depth(folder / SHARED / "lease")


def prepare(engagement: signing.Engagement, folder: Path, laboratory: Path) -> Run:
    check_folder(folder)
    box = Box(folder / SHARED, engagement.data, lab.authority(laboratory), engagement.manifest.limits.minutes * 60)
    box.prepare()
    try:
        folder.mkdir(parents=True, mode=0o700)
    except OSError as error:
        raise Refused("cannot_write", f"cannot create {folder}: {error.strerror}") from error
    return Run(engagement, folder, box)
