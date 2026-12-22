# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
"""The `harness` command."""

import argparse
from collections.abc import Sequence

from harness import __version__


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="harness", description="Authorized pentests with scope enforced outside the model.")
    parser.add_argument("--version", action="version", version=f"harness {__version__}")
    parser.parse_args(argv)
    parser.print_help()
    return 0
