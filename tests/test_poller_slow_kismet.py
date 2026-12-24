"""A device reply that passes its total time is told to the operator, once per outage."""

from __future__ import annotations

import pytest

from lynceus import kismet
from lynceus import poller as poller_mod
from lynceus.kismet import KismetClient
from tests.test_kismet_request_limits import _head, _server
from tests.test_poller_small_fixes import DOWN, _poller

pytestmark = pytest.mark.usefixtures("restore_signal_handlers")

TOO_SLOW = "Lynceus: Kismet reply too slow"


def _kismet_that_is_slow_for(ticks_slow):
    """Status answers at once; the device list trickles on the ticks named."""
    polls = []

    def reply(conn, stop):
        request = polls[-1]
        if request:
            conn.sendall(_head())
            while not stop.wait(0.05):
                conn.sendall(b" ")
        else:
            conn.sendall(_head("200 OK", "Content-Length: 2") + b"[]")

    return polls, reply


@pytest.mark.parametrize(
    ("slow", "notices"),
    [([True, True, True], 1), ([True, True, False, True, True], 2), ([False, False], 0)],
    ids=["one-outage", "two-outages", "control"],
)
def test_a_passed_deadline_is_told_once_per_outage(tmp_path, monkeypatch, slow, notices):
    monkeypatch.setattr(kismet, "KISMET_DEVICE_DEADLINE_SECONDS", 0.6)
    polls, reply = _kismet_that_is_slow_for(slow)
    with _server(reply) as (url, _):
        poller, ntfy = _poller(tmp_path)
        poller.client = KismetClient(url, timeout=0.1)
        real_poll = poller_mod.poll_once
        ticks = iter(slow)

        def poll_once(*args, **kwargs):
            polls.append(next(ticks))
            return real_poll(*args, **kwargs)

        def sleep(_):
            if len(polls) == len(slow):
                poller._stop_flag = True

        monkeypatch.setattr(poller_mod, "poll_once", poll_once)
        monkeypatch.setattr(poller, "_interruptible_sleep", sleep)
        poller.run_forever()

    assert [title for title in ntfy.titles() if title == TOO_SLOW] == [TOO_SLOW] * notices
    assert len(ntfy.titles()) == notices
    for _, _title, message in ntfy.calls:
        assert "within 0.6 seconds" in message
        assert "only for the time since shortly before the last such poll" in message
        assert "kismet_timeout_seconds higher than 0.1 " in message


def test_the_default_deadline_names_thirty(tmp_path):
    poller, ntfy = _poller(tmp_path)
    poller._note_kismet_poll_result(poll_failed=True, reply_deadline=180.0)
    ((_, title, message),) = ntfy.calls
    assert title == TOO_SLOW
    assert "kismet_timeout_seconds higher than 30 (up to 120)" in message


def test_at_the_highest_timeout_no_higher_number_is_advised(tmp_path):
    poller, ntfy = _poller(tmp_path)
    poller._note_kismet_poll_result(poll_failed=True, reply_deadline=720.0)
    ((_, _title, message),) = ntfy.calls
    assert "higher than" not in message
    assert "until a poll works: restart Kismet. The Bluetooth bridge" in message
    assert "clear its device list" not in message


def _slow(poller, n=1):
    for _ in range(n):
        poller._note_kismet_poll_result(poll_failed=True, reply_deadline=180.0)


@pytest.mark.parametrize("mode", ["down", "raise"])
def test_the_notice_is_tried_again_while_ntfy_is_down(tmp_path, mode):
    poller, ntfy = _poller(tmp_path, mode)
    _slow(poller)
    assert ntfy.count(TOO_SLOW) == 1
    ntfy.mode = "ok"
    _slow(poller, 3)
    assert ntfy.count(TOO_SLOW) == 2  # the failed try and the one that got through


def test_slow_polls_do_not_restart_the_count_of_failed_polls(tmp_path):
    poller, ntfy = _poller(tmp_path)
    for _ in range(100):
        _slow(poller)
        for _ in range(2):
            poller._note_kismet_poll_result(poll_failed=True)
    assert ntfy.titles() == [TOO_SLOW, DOWN]
