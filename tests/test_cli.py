# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
import pytest

from harness import __version__
from harness.cli import main


def test_version_is_printed(capsys):
    with pytest.raises(SystemExit) as stopped:
        main(["--version"])
    assert stopped.value.code == 0
    assert capsys.readouterr().out == f"harness {__version__}\n"


def test_an_unknown_option_is_an_error():
    with pytest.raises(SystemExit) as stopped:
        main(["--no-such-option"])
    assert stopped.value.code == 2
