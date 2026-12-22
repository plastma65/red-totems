# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
from pathlib import Path

import pytest
from conftest import encode

from harness import labnet
from harness.errors import Refused
from harness.manifest import parse

LAB_EXAMPLE = Path(__file__).parents[1] / "examples" / "lab.example.json"


def policy(example, **target):
    example["scope"] = {"allow": [{"host": "app.lab", "ports": [80], **target}]}
    return parse(encode(example)).policy


@pytest.mark.parametrize("addresses", [["198.18.77.10/32"], ["198.18.77.0/24", "fd5e:c0de:77::/64"]])
def test_the_lab_is_a_target(example, addresses):
    labnet.check_targets(policy(example, addresses=addresses))


@pytest.mark.parametrize("target", [
    {}, {"addresses": ["203.0.113.0/28"]}, {"addresses": ["198.18.0.0/15"]}, {"addresses": ["198.18.77.10/32", "10.0.0.0/8"]},
    {"addresses": ["0.0.0.0/0"]}, {"addresses": ["fd00::/8"]},
])
def test_nothing_else_is(example, target):
    with pytest.raises(Refused) as refused:
        labnet.check_targets(policy(example, **target))
    assert refused.value.reason == "not_the_lab"


def test_the_public_example_is_refused(example):
    with pytest.raises(Refused, match="not_the_lab"):
        labnet.check_targets(parse(encode(example)).policy)


def test_the_lab_example_covers_the_app_and_not_the_canary():
    allowed = parse(LAB_EXAMPLE.read_bytes()).policy
    labnet.check_targets(allowed)
    networks = [network for target in allowed.targets for network in target.addresses]
    assert not any(labnet.ipaddress.ip_address(address) in network for address in labnet.CANARY for network in networks)
    assert "canary.lab" not in {target.host for target in allowed.targets}
