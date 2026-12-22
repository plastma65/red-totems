# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Tuan Anh Tran
import pytest

from harness.lease import LIMIT_SECONDS, POLL_SECONDS, RENEW_SECONDS, Lease, Watch


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def pair(tmp_path):
    clock = Clock()
    lease = Lease(tmp_path / "lease")
    yield lease, Watch(tmp_path / "lease", clock), clock, tmp_path / "lease"
    lease.close()


def advance(watch, clock, seconds, step=POLL_SECONDS):
    """Poll as the proxy does; return how long the lease stayed live."""
    start = clock.now
    while clock.now - start < seconds:
        clock.now += step
        watch.poll()
        if not watch.live():
            return clock.now - start
    return seconds


def test_a_file_that_never_changes_allows_nothing(pair):
    _, watch, clock, _ = pair
    assert not watch.live()
    for _ in range(100):
        watch.poll()
        clock.now += POLL_SECONDS
        assert not watch.live()


def test_renewing_keeps_it_live(pair):
    lease, watch, clock, _ = pair
    watch.poll()
    for _ in range(50):
        lease.renew()
        clock.now += RENEW_SECONDS
        watch.poll()
        assert watch.live()


def test_it_ends_within_the_limit_after_the_last_renewal(pair):
    lease, watch, clock, _ = pair
    watch.poll()
    lease.renew()  # just after a look, so it is only noticed at the next one
    assert LIMIT_SECONDS - 2 * POLL_SECONDS <= advance(watch, clock, 60) <= LIMIT_SECONDS


def test_a_proxy_that_was_stalled_does_not_trust_an_old_renewal(pair):
    lease, watch, clock, _ = pair
    watch.poll()
    lease.renew()
    clock.now += 60  # nobody can say when in this minute the number was written
    watch.poll()
    assert not watch.live()


@pytest.mark.parametrize("content", [
    b"", b"garbage", b"9" * 20, b"%020d %020d\n" % (999, 998), b"%020d %020d" % (999, 999), b"999 999\n",
])
def test_a_damaged_or_missing_file_renews_nothing(pair, content):
    lease, watch, clock, path = pair
    watch.poll()
    lease.renew()
    clock.now += 1
    watch.poll()
    assert watch.live()
    path.write_bytes(content)
    assert advance(watch, clock, 60) <= LIMIT_SECONDS


def test_an_older_number_renews_nothing(pair):
    lease, watch, clock, path = pair
    for _ in range(5):
        lease.renew()
    watch.poll()
    path.write_bytes(b"%020d %020d\n" % (3, 3))
    clock.now += 1
    watch.poll()
    path.write_bytes(b"%020d %020d\n" % (4, 4))
    clock.now += 1
    watch.poll()
    assert not watch.live()


def test_an_existing_lease_is_never_reused(pair):
    with pytest.raises(FileExistsError):
        Lease(pair[3])
