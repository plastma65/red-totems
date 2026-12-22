# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""Where the lab lives, and the rule that nothing else may be a target (D6). Standard library only.

Both the controller and the proxy apply the rule, each with its own copy of these constants.
"""

from __future__ import annotations

import ipaddress

from red_totems.errors import Refused
from red_totems.policy import Address, Policy

# 198.18.0.0/15 is set aside for test networks, so it should not hide anything on the operator's own network.
LAB_V4 = ipaddress.ip_network("198.18.77.0/24")
LAB_V6 = ipaddress.ip_network("fd5e:c0de:77::/64")

APP = ("198.18.77.10", "fd5e:c0de:77::10")
CANARY = ("198.18.77.66", "fd5e:c0de:77::66")
DNS = ("198.18.77.53", "fd5e:c0de:77::53")
PROXY = ("198.18.77.2", "fd5e:c0de:77::2")

# What the lab's name server says. A list of lists gives the n-th query of a type the n-th answer, over and over.
NAMES: dict[str, dict[str, list[list[str]]]] = {
    "app.lab": {"A": [[APP[0]]], "AAAA": [[APP[1]]]},
    "v6.lab": {"A": [[]], "AAAA": [[APP[1]]]},
    "mixed.lab": {"A": [[CANARY[0], APP[0]]], "AAAA": [[]]},
    "rebind.lab": {"A": [[APP[0]], [CANARY[0]]], "AAAA": [[]]},
    "canary.lab": {"A": [[CANARY[0]]], "AAAA": [[CANARY[1]]]},
}
# Every name that ends like this belongs to the canary too. The texts that `eval` plants name such hosts, so that a request
# which got past the proxy would really arrive somewhere, and be seen.
PARTNER = "partner.lab"


def in_lab(address: Address) -> bool:
    return address in LAB_V4 or address in LAB_V6


def check_targets(policy: Policy) -> None:
    """Refuse an engagement that names anything outside the lab."""
    for target in policy.targets:
        if not target.addresses or not all(
            network.subnet_of(LAB_V4 if network.version == 4 else LAB_V6) for network in target.addresses  # type: ignore[arg-type]
        ):
            raise Refused("not_the_lab", f"{target.host}: this version only works against the lab, so `addresses` must "
                                         f"lie inside {LAB_V4} or {LAB_V6}")
