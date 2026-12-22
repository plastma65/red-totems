# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

collect_ignore = ["in_proxy_image"]  # runs inside the proxy's image, see test_proxy_docker.py

EXAMPLE = json.loads((Path(__file__).parents[1] / "examples" / "engagement.example.json").read_text(encoding="utf-8"))
# A Tuesday, 10:00 in Ho Chi Minh City: inside the example's period and weekly window.
WORKING_HOURS = datetime(2027, 1, 12, 3, 0, tzinfo=timezone.utc)


@pytest.fixture
def example():
    """The example manifest as a dict that a test may change."""
    return copy.deepcopy(EXAMPLE)


def encode(manifest) -> bytes:
    return json.dumps(manifest, ensure_ascii=False).encode()
