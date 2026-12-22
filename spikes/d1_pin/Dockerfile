# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
# Only for the D1 spike. The network is used while building; the tests run with --network none.
FROM python:3.12-slim
RUN pip install --no-cache-dir mitmproxy==12.3.2 pytest==9.* tzdata
WORKDIR /work
