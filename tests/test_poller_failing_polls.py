"""Polls that keep failing while Kismet answers its status request are told."""

from __future__ import annotations

import sqlite3

import pytest
import requests

from lynceus import poller as poller_mod
from lynceus.kismet import KismetClient, KismetReadTimeout
from lynceus.poller import (
    NOTIFY_MAX_ATTEMPTS,
    OVERSIZE_POLLS_BEFORE_SKIP,
    RUNTIME_KISMET_LOSS_THRESHOLD,
    STATE_KEY_LAST_POLL,
)
from tests.test_kismet_request_limits import _head, _server
from tests.test_poller_small_fixes import BACK, DOWN, TOO_LARGE, _big, _poller

pytestmark = pytest.mark.usefixtures("restore_signal_handlers")

STUCK_KISMET = "Lynceus: Kismet polls keep failing"
STUCK_OTHER = "Lynceus: polls keep failing"
WORKS = "Lynceus: polls work again"
TOO_SLOW = "Lynceus: Kismet reply too slow"

SECRET = "http://user:hunter2@10.9.8.7:2501"


def _setup(tmp_path, mode="ok"):
    p, n = _poller(tmp_path, mode)
    kismet = {"up": True, "asked": 0}

    def health_check():
        kismet["asked"] += 1
        return {"reachable": kismet["up"], "error": None if kismet["up"] else "refused"}

    p.client.health_check = health_check
    return p, n, kismet


def _http_error(status):
    response = requests.Response()
    response.status_code = status
    error = requests.HTTPError(f"{status} for url: {SECRET}", response=response)
    error.from_kismet = True
    return error


def _fail(p, n=1, error=None):
    for _ in range(n):
        p._note_kismet_poll_result(True, error=error or _http_error(500))


def _good(p, n=1):
    for _ in range(n):
        p._note_kismet_poll_result(False)


@pytest.mark.parametrize("status", [500, 401])
def test_a_failing_device_request_is_told_once_then_that_it_works(tmp_path, status):
    p, n, kismet = _setup(tmp_path)
    _fail(p, RUNTIME_KISMET_LOSS_THRESHOLD - 1, _http_error(status))
    assert n.titles() == [] and kismet["asked"] == 0
    _fail(p, 100, _http_error(status))
    assert n.titles() == [STUCK_KISMET]
    assert kismet["asked"] == 100
    message = n.calls[0][2]
    assert "Kismet answers its status request" in message
    assert f"(HTTPError, HTTP {status})" in message
    assert "nothing from Kismet is recorded" in message
    assert "hunter2" not in message and "10.9.8.7" not in message
    _good(p, 10)
    assert n.titles() == [STUCK_KISMET, WORKS]
    assert n.priority_overrides == [4, 4]
    _fail(p, 5)
    assert n.titles() == [STUCK_KISMET, WORKS, STUCK_KISMET]


def test_a_database_error_does_not_read_as_a_kismet_problem(tmp_path, monkeypatch):
    p, n, _ = _setup(tmp_path)
    ticks = []

    def poll_once(*args, **kwargs):
        ticks.append(1)
        raise sqlite3.OperationalError(f"database is locked {SECRET}")

    def sleep(_):
        p._stop_flag = len(ticks) >= 5

    monkeypatch.setattr(poller_mod, "poll_once", poll_once)
    monkeypatch.setattr(p, "_interruptible_sleep", sleep)
    p.run_forever()
    ((_, title, message),) = n.calls
    assert title == STUCK_OTHER
    assert "(OperationalError) is inside Lynceus, not in the request to Kismet" in message
    assert "may not be recorded" in message  # devices before the error can be
    assert "hunter2" not in message


@pytest.mark.parametrize(
    ("status", "body", "said"),
    [
        ("500 Internal Server Error", b"", "(HTTPError, HTTP 500)"),
        ("200 OK", b"<html>", "(JSONDecodeError)"),
        ("200 OK", b"{}", "(ValueError)"),
    ],
    ids=["500", "not-json", "not-a-list"],
)
def test_run_forever_names_kismet_for_its_own_errors(tmp_path, monkeypatch, status, body, said):
    ticks = []

    def reply(conn, stop):
        conn.sendall(_head(status, f"Content-Length: {len(body)}") + body)

    with _server(reply) as (url, _):
        p, n, _kismet = _setup(tmp_path)
        health_check = p.client.health_check
        p.client = KismetClient(url, timeout=2.0)
        p.client.health_check = health_check

        def sleep(_):
            ticks.append(1)
            p._stop_flag = len(ticks) >= 4

        monkeypatch.setattr(p, "_interruptible_sleep", sleep)
        p.run_forever()
    ((_, title, message),) = n.calls
    assert title == STUCK_KISMET
    assert said in message


@pytest.mark.parametrize("mode", ["down", "raise"])
def test_the_notice_is_bounded_and_nothing_pairs_with_it_undelivered(tmp_path, mode):
    p, n, _ = _setup(tmp_path, mode)
    for tick in range(1, 21):
        _fail(p)
        sent = max(0, min(tick - RUNTIME_KISMET_LOSS_THRESHOLD + 1, NOTIFY_MAX_ATTEMPTS))
        assert n.count(STUCK_KISMET) == sent
    n.mode = "ok"
    _good(p, 5)
    assert n.count(WORKS) == 0


def test_an_undelivered_works_again_waits_and_is_bounded(tmp_path):
    p, n, _ = _setup(tmp_path)
    _fail(p, 3)
    n.mode = "down"
    _good(p, 20)
    assert n.count(WORKS) == NOTIFY_MAX_ATTEMPTS


def test_a_waiting_works_again_is_still_owed_after_a_new_notice_fails(tmp_path):
    p, n, _ = _setup(tmp_path)
    _fail(p, 3)
    n.mode = "down"
    _good(p)
    _fail(p, 20)
    n.mode = "ok"
    _good(p, 3)
    assert n.count(WORKS) == 2


def test_failing_then_unreachable(tmp_path):
    p, n, kismet = _setup(tmp_path)
    _fail(p, 3)
    kismet["up"] = False
    _fail(p, RUNTIME_KISMET_LOSS_THRESHOLD - 1)
    assert n.titles() == [STUCK_KISMET]
    _fail(p, 30)
    assert n.titles() == [STUCK_KISMET, DOWN]
    _good(p, 5)
    assert n.titles() == [STUCK_KISMET, DOWN, BACK]


def test_unreachable_then_failing(tmp_path):
    p, n, kismet = _setup(tmp_path)
    kismet["up"] = False
    _fail(p, 3)
    kismet["up"] = True
    _fail(p, RUNTIME_KISMET_LOSS_THRESHOLD - 1)
    assert n.titles() == [DOWN]
    _fail(p, 30)
    assert n.titles() == [DOWN, STUCK_KISMET]
    kismet["up"] = False
    _fail(p, 30)
    assert n.titles() == [DOWN, STUCK_KISMET]
    asked = kismet["asked"]
    _fail(p, 10)
    assert kismet["asked"] == asked  # nothing left to tell
    _good(p, 5)
    assert n.titles() == [DOWN, STUCK_KISMET, BACK]


@pytest.mark.parametrize(("up", "first"), [(True, STUCK_KISMET), (False, DOWN)])
def test_a_hiccup_in_a_long_failure_does_not_send_the_other_notice(tmp_path, up, first):
    p, n, kismet = _setup(tmp_path)
    for _ in range(5):
        kismet["up"] = up
        _fail(p, 10)
        kismet["up"] = not up
        _fail(p, RUNTIME_KISMET_LOSS_THRESHOLD - 1)
        assert n.titles() == [first]
    _fail(p)
    assert len(n.titles()) == 2


def test_the_two_notices_are_each_once_until_a_poll_works(tmp_path):
    p, n, kismet = _setup(tmp_path)
    for up in [True, False] * 20:
        kismet["up"] = up
        _fail(p, 4)
    assert n.titles() == [STUCK_KISMET, DOWN]


@pytest.mark.parametrize("fails", [3, 4, 6, 7])
def test_a_flapping_kismet_stays_under_one_notice_per_two_polls(tmp_path, fails):
    p, n, kismet = _setup(tmp_path)
    for _ in range(100):
        for i in range(fails):
            kismet["up"] = i < 3
            _fail(p)
        _good(p)
    assert len(n.calls) / (100 * (fails + 1)) <= 0.5


def test_beside_the_too_large_notice(tmp_path):
    p, n, _ = _setup(tmp_path)
    _big(p, 2)
    _fail(p, 3)
    _big(p, 2)
    assert n.titles() == [TOO_LARGE, STUCK_KISMET]
    _good(p)
    assert n.titles() == [TOO_LARGE, STUCK_KISMET, WORKS]


def _silent_devices(recovers_after):
    """Status answers; the device list gets no byte for the first polls."""
    state = {"devices": False, "polls": 0}

    def reply(conn, stop):
        if state["devices"] and state["polls"] <= recovers_after:
            stop.wait(10)
            return
        conn.sendall(_head("200 OK", "Content-Length: 2") + b"[]")

    return state, reply


@pytest.mark.parametrize("status_answers", [True, False])
def test_no_byte_counts_towards_the_shorter_window(tmp_path, monkeypatch, status_answers):
    state, reply = _silent_devices(recovers_after=3)
    asked, errors = [], []
    with _server(reply) as (url, _):
        p, n, kismet = _setup(tmp_path)
        kismet["up"] = status_answers
        health_check = p.client.health_check
        p.client = KismetClient(url, timeout=0.2)
        p.client.health_check = health_check
        real = p.client.get_devices_since
        p.db.set_state(STATE_KEY_LAST_POLL, "1000")

        def get(since, **kwargs):
            asked.append(since)
            state.update(devices=True, polls=len(asked))
            try:
                return real(since, **kwargs)
            except Exception as e:
                errors.append(e)
                raise

        def sleep(_):
            state["devices"] = False
            p._stop_flag = len(asked) >= OVERSIZE_POLLS_BEFORE_SKIP + 1

        monkeypatch.setattr(p.client, "get_devices_since", get)
        monkeypatch.setattr(p, "_interruptible_sleep", sleep)
        p.run_forever()

    assert [type(e) for e in errors] == [KismetReadTimeout] * 3
    assert asked[:3] == [1000] * 3
    if status_answers:
        assert asked[3] > 1000
        assert n.titles()[0] == STUCK_KISMET
        assert "After 3 polls with no answer" in n.calls[0][2]
        assert WORKS in n.titles()
    else:
        assert asked[3] == 1000
        assert n.titles() == [DOWN, BACK]
    assert TOO_SLOW not in n.titles()
