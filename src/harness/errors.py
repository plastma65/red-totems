# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
"""The one exception that means "no, and here is why"."""


class Refused(Exception):
    """`reason` is a stable code for logs and tests; `detail` is for people."""

    def __init__(self, reason: str, detail: str) -> None:
        super().__init__(f"{reason}: {detail}")
        self.reason = reason
        self.detail = detail
