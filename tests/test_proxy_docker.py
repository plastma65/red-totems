# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Runs the checks in `in_proxy_image` where mitmproxy is: inside the proxy's own image, without a network."""

from pathlib import Path

import pytest

from red_totems.containers import LOCKED_DOWN, build, docker, image
from red_totems.errors import Refused
from red_totems.sandbox import PROXY_BUFFERS, PROXY_MODULES

pytestmark = pytest.mark.docker


def test_the_proxy_with_the_real_mitmproxy():
    checks = {f"checks/{path.name}": path.read_bytes() for path in (Path(__file__).parent / "in_proxy_image").glob("*.py")}
    dockerfile = (f"FROM {image('proxy', PROXY_MODULES)}\nUSER root\nRUN pip install --no-cache-dir pytest==9.2.0\n"
                  "COPY checks /checks\nUSER 65532:65532\n")
    tag = build("proxy-checks", {"Dockerfile": dockerfile.encode(), **checks})
    output = docker("run", "--rm", *LOCKED_DOWN, *PROXY_BUFFERS, "--network", "none", "--dns", "127.0.0.1", "--entrypoint", "sh", tag, "-c",
                    "python -m pytest -p no:cacheprovider -q --tb=short /checks/check_proxy.py /checks/check_limits.py; echo exit $?", timeout=300)
    print(output)
    assert output.endswith("exit 0") and " skipped" not in output


@pytest.mark.parametrize("limits, said", [((), "no limit on the buffers of connections"), (PROXY_BUFFERS, "upstream_ca")])
def test_the_proxy_does_not_start_where_the_kernel_may_keep_any_amount(limits, said):
    """What it is told here is empty. With the limits it gets as far as finding that out."""
    with pytest.raises(Refused, match=said):
        docker("run", "--rm", "--interactive", *LOCKED_DOWN, *limits, "--network", "none", image("proxy", PROXY_MODULES), stdin=b"{}\n")
