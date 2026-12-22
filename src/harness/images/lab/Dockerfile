# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
COPY harness /usr/local/lib/python3.12/site-packages/harness
COPY server.py /
USER 65532:65532
ENTRYPOINT ["python", "-u", "/server.py"]
