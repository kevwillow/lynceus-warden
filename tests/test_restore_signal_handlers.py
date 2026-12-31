"""The ``restore_signal_handlers`` fixture puts both handlers back."""

from __future__ import annotations

import signal

import pytest

SIGNALS = (signal.SIGTERM, signal.SIGINT)


@pytest.fixture
def checked_after_the_restore():
    # Set up before the fixture under test, so torn down after it.
    before = [signal.getsignal(s) for s in SIGNALS]
    yield
    assert [signal.getsignal(s) for s in SIGNALS] == before


def test_both_handlers_are_put_back(checked_after_the_restore, restore_signal_handlers):
    for signum in SIGNALS:
        signal.signal(signum, signal.SIG_IGN)
