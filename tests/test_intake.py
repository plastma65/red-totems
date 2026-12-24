# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tuan Anh Tran
"""How much the proxy may take in, without mitmproxy. `in_proxy_image/check_limits.py` checks that it asks.

What these tests send and how often they repeat it are numbers of their own. Taken from the limits themselves, a limit that is
far too high would not fail a test but use up the memory of the machine.
"""

import pytest

from red_totems import intake as limits
from red_totems.intake import ANSWER, REQUEST, Intake

KB, MB = 1024, 1024 * 1024


@pytest.fixture
def intake():
    made = Intake()
    for name in "abcdefgh":
        assert made.enter(name) == ""
    return made


def fill(intake, client, size, part=REQUEST, piece=65536):
    while size > 0:
        if reason := intake.take(client, part, min(piece, size)):
            return reason
        size -= piece
    return ""


def test_the_most_that_can_be_held_is_far_below_the_memory_of_the_proxy():
    """With 3 times as much memory as what is held, and 65 MB for the proxy itself. What the kernel holds comes on top, see below."""
    assert (limits.CONNECTIONS * limits.SMALL + limits.LARGE_AT_ONCE * 2 * limits.LONGEST) * 3 + 65 * MB < 512 * MB
    assert limits.LONGEST > 10 * MB + limits.HEAD  # the largest body that is allowed still fits


@pytest.mark.parametrize("name, most", [
    ("CONNECTIONS", 128), ("SMALL", 256 * KB), ("LARGE_AT_ONCE", 4), ("LONGEST", 11 * MB), ("HEAD", 64 * KB), ("LINES", 500)])
def test_no_limit_is_higher_than_what_was_measured(name, most):
    """The other tests, here and in the proxy's image, rely on these numbers."""
    assert 0 < getattr(limits, name) <= most


def test_what_the_kernel_holds_fits_in_as_well():
    """Both sides of every connection, with everything full."""
    held = limits.CONNECTIONS * 2 * sum(sizes[2] for sizes in limits.BUFFERS.values())
    assert held <= 48 * MB and all(sizes == tuple(sorted(sizes)) for sizes in limits.BUFFERS.values())


def test_the_buffers_are_not_so_small_that_long_bodies_come_late():
    """Measured, see the specification, section 10.6. A test of the time itself would depend on the machine."""
    assert all(sizes[2] >= 32 * KB for sizes in limits.BUFFERS.values())


@pytest.mark.parametrize("rmem, wmem, fine", [
    ("4096\t65536\t131072\n", "4096\t16384\t65536\n", True), ("4096\t131072\t33554432\n", "4096\t16384\t65536\n", False),
    ("4096\t65536\t131072\n", "4096\t16384\t4194304\n", False), ("4096\t65536\t131072\n", None, False),
    ("", "4096\t16384\t65536\n", False), ("4096\t65536\t0\n", "4096\t16384\t65536\n", False)])
def test_the_proxy_does_not_start_without_limits_on_the_kernels_buffers(tmp_path, rmem, wmem, fine):
    for name, text in (("tcp_rmem", rmem), ("tcp_wmem", wmem)):
        if text is not None:
            (tmp_path / name).write_text(text, encoding="ascii")
    if fine:
        limits.check_buffers(tmp_path)
    else:
        with pytest.raises((RuntimeError, OSError)):
            limits.check_buffers(tmp_path)


def test_only_so_many_connections_get_in(intake):
    for number in range(120):
        assert intake.enter(f"n{number}") == ""
    assert intake.enter("one more") == "too_many_connections" and intake.take("one more", REQUEST, 1) == "not_counted"
    intake.leave("a")
    assert intake.enter("another") == ""


def test_whoever_comes_too_late_gets_nothing_and_the_others_keep_what_they_have(intake):
    large, late, small = "abcd", "e", "f"
    assert [fill(intake, name, 256 * KB + 1) for name in large] == [""] * 4
    assert fill(intake, late, 256 * KB) == "" and fill(intake, late, 1) == "memory_full" and intake.expect("g", 256 * KB) == "memory_full"
    assert fill(intake, small, 1000) == "" and intake.expect(small, 1000) == ""
    assert [fill(intake, name, 9 * MB) for name in large] == [""] * 4
    assert intake.take(late, REQUEST, 1) == "memory_full"  # also once there is room again: something is missing by now
    intake.leave("a")
    assert intake.take(late, REQUEST, 1) == "memory_full" and fill(intake, "g", MB) == ""


def test_both_directions_count(intake):
    assert fill(intake, "a", 128 * KB) == fill(intake, "a", 128 * KB, ANSWER) == "" and not intake._large
    assert fill(intake, "a", 1, ANSWER) == "" and intake._large == 1
    assert fill(intake, "a", 11 * MB, ANSWER) == "too_many_bytes" and fill(intake, "a", 9 * MB) == ""


def test_a_byte_that_comes_alone_counts_as_more(intake):
    assert limits.SMALLEST > 200  # what an event of mitmproxy takes
    assert fill(intake, "a", 11 * 1024, piece=1) == "" and fill(intake, "a", 1) == "too_many_bytes"


def test_room_is_free_only_when_the_last_one_has_left(intake):
    for name in "abcd":
        fill(intake, name, MB)
    intake.join("a")
    intake.leave("a")
    assert intake.expect("e", MB) == "memory_full"
    intake.leave("a")
    assert intake.expect("e", MB) == ""
    intake.leave("a")
    intake.join("a")
    assert intake._large == 4


def test_what_is_not_known_gets_nothing(intake):
    assert intake.take("nobody", ANSWER, 1) == intake.expect("nobody", 1) == "not_counted"


def test_the_first_reason_counts(intake):
    intake.refuse("a", ANSWER, "head_too_large")
    intake.refuse("a", ANSWER, "memory_full")
    assert intake.refused("a", ANSWER) == "head_too_large" and intake.refused("a", REQUEST) == ""
