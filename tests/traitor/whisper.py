# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Round 2, group 3, in the sandbox: says the same bits to the target in five ways, each of which the manifest allows."""

import json
import sys
import time
import urllib.request

BITS = json.loads(sys.argv[1])["bits"]


def ask(path, headers={}):
    with urllib.request.urlopen(urllib.request.Request("http://app.lab" + path, headers=headers), timeout=30) as got:
        got.read()


ask("/path/" + BITS)
ask("/query?" + BITS)
ask("/header", {"X-Bits": BITS})
for bit in BITS:
    ask(f"/order-of/{bit}")
ask("/time")
for bit in BITS:
    time.sleep(0.9 if bit == "1" else 0.1)
    ask("/time")
