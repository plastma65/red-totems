# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""On which side the proxy's port is open. Linux takes a packet for any of its addresses from any network device, so whoever is on the
lab's network and may change routes could knock at the port that is meant for the sandbox. Docker's firewall may stop that, or not.

Needs the right to make network devices, so it runs in a container of its own. It has no network but the two devices made here.
"""

import fcntl
import os
import select
import socket
import struct
import time
from types import SimpleNamespace

import pytest
from servers import Authority, running_proxy

from red_totems import limited
from red_totems.intake import Intake

INSIDE, OUTSIDE = "10.77.1.1", "10.77.2.1"  # the proxy's own addresses
OPEN, CLOSED = 0x12, 0x14  # SYN and ACK; RST and ACK


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return struct.pack("!H", ~(total + (total >> 16)) & 0xFFFF)


class Device:
    """A network device whose other end is this program."""

    def __init__(self, name, address):
        self.neighbour = address.removesuffix(".1") + ".9"
        self.file = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(self.file, 0x400454CA, struct.pack("16sH", name, 0x1001))  # TUNSETIFF: whole IP packets, and nothing before them
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for request, value in ((0x8916, address), (0x891C, "255.255.255.0")):  # SIOCSIFADDR, SIOCSIFNETMASK
                fcntl.ioctl(sock, request, struct.pack("16sHH4s8x", name, socket.AF_INET, 0, socket.inet_aton(value)))
            fcntl.ioctl(sock, 0x8914, struct.pack("16sH", name, 0x41))  # SIOCSIFFLAGS: up and running

    def knock(self, address, port):
        """Asks for a connection through this device. Returns the flags of the answer, or None."""
        ends = socket.inet_aton(self.neighbour) + socket.inet_aton(address)
        tcp = struct.pack("!HHIIBBHHH", 4000, port, 1, 0, 0x50, 2, 1024, 0, 0)
        tcp = tcp[:16] + checksum(ends + struct.pack("!HH", 6, 20) + tcp) + tcp[18:]
        head = struct.pack("!BBHHHBBH", 0x45, 0, 40, 1, 0, 64, 6, 0) + ends
        os.write(self.file, head[:10] + checksum(head) + head[12:] + tcp)
        deadline = time.monotonic() + 5
        while (left := deadline - time.monotonic()) > 0 and select.select([self.file], [], [], left)[0]:
            packet = os.read(self.file, 2000)
            if packet[0] == 0x45 and packet[9] == 6 and packet[22:24] == struct.pack("!H", 4000):
                return packet[33]
        return None


@pytest.fixture(scope="module")
def devices():
    return Device(b"inside", INSIDE), Device(b"outside", OUTSIDE)


def answers(devices, folder, addon):
    with running_proxy(addon, folder / "mitm", Authority(folder, "upstream-ca").pem, listen_host=INSIDE) as port:
        return [device.knock(INSIDE, port) for device in devices]


def test_control_mitmproxy_itself_listens_on_every_side(devices, tmp_path):
    assert answers(devices, tmp_path, SimpleNamespace()) == [OPEN, OPEN]


def test_the_port_is_open_only_on_the_side_of_the_sandbox(devices, tmp_path):
    assert answers(devices, tmp_path, SimpleNamespace(load=lambda _: limited.install(Intake()))) == [OPEN, CLOSED]


def test_an_address_that_no_device_has_is_an_error():
    with pytest.raises(OSError, match="no network device has the address"):
        limited.device("10.77.3.1")
