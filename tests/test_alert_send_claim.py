"""One push per alert while two threads of one process can send it.

A sender counts the attempt, sends (up to 10 seconds) and only then stamps
``notified_at``. In between, the row reads like one whose send failed, so the
other thread took it and sent it again. Every overlap here is made with events.
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import textwrap
import threading
from types import SimpleNamespace

import pytest

from lynceus import poller
from lynceus.allowlist import Allowlist
from lynceus.config import Config
from lynceus.db import Database
from lynceus.kismet import DeviceObservation
from lynceus.notify import Notifier, RecordingNotifier
from lynceus.poller import (
    NOTIFY_MAX_ATTEMPTS,
    RACE_INTERCEPT_LOG_PREFIX,
    _deliver_watchful_escalation,
    _retry_watchful_escalation,
    process_observation,
    retry_undelivered_alerts,
    send_undelivered_summary,
)
from lynceus.rules import Rule, Ruleset

MAC = "ac:de:48:11:22:33"
T0 = 1_700_000_000
RULESET = Ruleset(
    rules=[Rule(name="watchlisted mac", rule_type="watchlist_mac", severity="high")]
)


class Ntfy(Notifier):
    """Counts the sends. With ``hold`` set, the first one waits for ``release``."""

    def __init__(self, *, ok: bool = True, hold: bool = False, raises=None) -> None:
        self.ok = ok
        self.hold = hold
        self.raises = raises
        self.sent: list[str] = []
        self.started = threading.Event()
        self.release = threading.Event()

    def send(self, severity, title, message, priority_override=None) -> bool:
        self.sent.append(title)
        if self.hold and len(self.sent) == 1:
            self.started.set()
            assert self.release.wait(10), "the test never released the send"
        if self.raises is not None:
            raise self.raises
        return self.ok


@pytest.fixture
def path(tmp_path):
    p = str(tmp_path / "t.db")
    db = Database(p)
    db.add_watchlist(pattern=MAC, pattern_type="mac", severity="high", description="x")
    db.ensure_location("home", "Home")
    db.upsert_device(mac=MAC, device_type="wifi", oui_vendor=None, is_randomized=0, now_ts=T0)
    db.close()
    return p


@pytest.fixture
def db(path):
    d = Database(path)
    yield d
    d.close()


def _observe(db, notifier, ts=T0):
    obs = DeviceObservation(
        mac=MAC, device_type="wifi", first_seen=ts, last_seen=ts, rssi=-40,
        ssid=None, oui_vendor=None, is_randomized=False,
    )
    process_observation(
        obs, db, Config(db_path=db._path), ts,
        effective_location_id="home", effective_location_label="Home",
        ensured_locations=set(), processed_counter=[0], admitted_counter=[0],
        ruleset=RULESET, clock_trusted=True, allowlist=Allowlist(), notifier=notifier,
    )


def _sweep(db, notifier, ts=T0 + 60):
    retry_undelivered_alerts(db, notifier, now_ts=ts)


def _rows(db):
    return [
        (r["notified_at"] is not None, r["notify_attempts"])
        for r in db._conn.execute("SELECT * FROM alerts ORDER BY id")
    ]


def _failed_alert(db, *, ts=T0, attempts=1) -> int:
    aid = db.add_alert(
        ts=ts, rule_name="watchlisted mac", mac=MAC, message="m", severity="high",
        rule_type="watchlist_mac",
    )
    for _ in range(attempts):
        db.record_alert_notify_attempt(aid)
    return aid


def _escalation(db, *, ts=T0, attempts=0) -> int:
    aid = db.add_alert(
        ts=ts, rule_name="watchful_recurrence", mac=MAC, message="m", severity="high",
        rule_type="watchful_recurrence",
    )
    for _ in range(attempts):
        db.record_alert_notify_attempt(aid)
    return aid


def _deliver(db, notifier, aid, expected, ts=T0):
    return _deliver_watchful_escalation(
        db, notifier, alert_id=aid, mac=MAC, body="m", now_ts=ts, expected_attempts=expected
    )


class _Sending:
    """Run ``work(db, notifier)`` on its own thread and connection, stopped in the send."""

    def __init__(self, path, work, notifier) -> None:
        self.notifier = notifier
        self.errors: list[BaseException] = []

        def run():
            own = Database(path)
            try:
                work(own, notifier)
            except BaseException as exc:  # noqa: BLE001 - reported on exit
                self.errors.append(exc)
            finally:
                own.close()

        self.thread = threading.Thread(target=run)

    def __enter__(self):
        self.thread.start()
        assert self.notifier.started.wait(10), f"no send started: {self.errors}"
        return self

    def __exit__(self, *exc):
        self.finish()

    def finish(self):
        self.notifier.release.set()
        self.thread.join(10)
        assert not self.thread.is_alive()
        assert not self.errors, self.errors


# --- who finds it taken does not send ----------------------------------------


@pytest.mark.parametrize("second", [_observe, _sweep], ids=["observe", "sweep"])
@pytest.mark.parametrize("first", [_observe, _sweep], ids=["observe", "sweep"])
def test_an_alert_being_sent_is_not_sent_again(path, db, first, second, caplog):
    _failed_alert(db)
    mine, other = Ntfy(hold=True), Ntfy()

    with caplog.at_level(logging.INFO), _Sending(path, first, mine):
        second(db, other)
        assert other.sent == []
        assert _rows(db) == [(False, 2)], "the second thread used up an attempt"

    assert len(mine.sent) == 1
    assert _rows(db) == [(True, 2)]
    lines = [r.getMessage() for r in caplog.records]
    assert any(RACE_INTERCEPT_LOG_PREFIX in m and "claim" in m for m in lines)


def test_a_fresh_alert_being_sent_is_not_sent_again(path, db):
    """The first send of a new row, the common case with the bridge on."""
    mine, other = Ntfy(hold=True), Ntfy()
    with _Sending(path, _observe, mine):
        _observe(db, other, T0 + 1)
        assert other.sent == []
    assert _rows(db) == [(True, 1)]


def test_a_watchful_escalation_being_sent_is_not_sent_again(path, db):
    aid = _escalation(db)
    mine, other = Ntfy(hold=True), Ntfy()
    with _Sending(path, lambda d, n: _deliver(d, n, aid, 0), mine):
        assert _deliver(db, other, aid, 1) is False
        assert other.sent == []
        assert _rows(db) == [(False, 1)]
    assert _rows(db) == [(True, 1)]


@pytest.mark.parametrize("site", ["sweep", "escalation"])
def test_a_row_read_before_the_other_thread_finished_is_not_sent_again(
    path, db, monkeypatch, site
):
    """The alert is free again by then, so only the attempt counter stops it."""
    if site == "sweep":
        _failed_alert(db)
        read, work = "list_retryable_alerts", _sweep
    else:
        _escalation(db, attempts=1)
        read = "get_recent_alert_for_rule_and_mac"
        entry = SimpleNamespace(escalated_at=T0, mac=MAC)

        def work(d, n):
            _retry_watchful_escalation(d, n, entry, T0 + 7200)

    mine, other = Ntfy(hold=True), Ntfy()
    mine.release.set()  # the first thread does not wait, it only reports its send
    real = getattr(db, read)

    def read_then_let_the_other_thread_finish(*args, **kwargs):
        found = real(*args, **kwargs)
        with _Sending(path, work, mine):
            pass
        return found

    monkeypatch.setattr(db, read, read_then_let_the_other_thread_finish)
    work(db, other)
    assert (len(mine.sent), len(other.sent)) == (1, 0)
    assert _rows(db) == [(True, 2)]


def test_who_finds_it_taken_leaves_it_taken_and_goes_on_to_the_next_row(path, db):
    _failed_alert(db)
    _failed_alert(db)
    mine, second, third = Ntfy(hold=True), Ntfy(), Ntfy()
    with _Sending(path, _sweep, mine):
        _sweep(db, second)
        assert len(second.sent) == 1, "it stopped instead of going on to the next row"
        _sweep(db, third)
        assert third.sent == [], "the second thread gave back the first one's alert"


def test_who_finds_it_taken_goes_on_to_the_next_hit(path, db, monkeypatch):
    two = Ruleset(
        rules=[
            Rule(name=name, rule_type="watchlist_mac", severity="high")
            for name in ("watchlisted mac", "also watched")
        ]
    )
    monkeypatch.setitem(globals(), "RULESET", two)
    _failed_alert(db)
    mine, other = Ntfy(hold=True), Ntfy()
    with _Sending(path, _observe, mine):
        _observe(db, other, T0 + 1)
        assert len(other.sent) == 1


def test_an_alert_is_still_taken_while_it_is_being_marked(path, db, monkeypatch):
    mine, other = Ntfy(), Ntfy()
    real = db.mark_alert_notified

    def mark_after_the_other_thread_has_looked(*args, **kwargs):
        second = Database(path)
        try:
            _observe(second, other, T0 + 1)
        finally:
            second.close()
        real(*args, **kwargs)

    monkeypatch.setattr(db, "mark_alert_notified", mark_after_the_other_thread_has_looked)
    _observe(db, mine)
    assert (len(mine.sent), len(other.sent)) == (1, 0)


def test_a_send_that_fails_is_tried_again_as_before(path, db):
    """The same attempts, and 4 in all."""
    mine, other = Ntfy(ok=False, hold=True), Ntfy(ok=False)
    with _Sending(path, _observe, mine):
        _observe(db, other, T0 + 1)
    assert _rows(db) == [(False, 1)]
    for n in range(2, 8):
        _observe(db, other, T0 + n)
    assert _rows(db) == [(False, NOTIFY_MAX_ATTEMPTS)]
    assert len(mine.sent) + len(other.sent) == NOTIFY_MAX_ATTEMPTS


def test_another_database_file_with_the_same_alert_id_is_not_held_up(path, db, tmp_path):
    _failed_alert(db)
    other_db = Database(str(tmp_path / "other.db"))
    try:
        other_db.upsert_device(
            mac=MAC, device_type="wifi", oui_vendor=None, is_randomized=0, now_ts=T0
        )
        _failed_alert(other_db)
        mine, other = Ntfy(hold=True), Ntfy()
        with _Sending(path, _sweep, mine):
            _sweep(other_db, other)
        assert len(other.sent) == 1
    finally:
        other_db.close()


def test_two_spellings_of_one_file_are_one_database(path, db, tmp_path):
    _failed_alert(db)
    (tmp_path / "link.db").symlink_to(path)
    mine, other = Ntfy(hold=True), Ntfy()
    with _Sending(str(tmp_path / "link.db"), _sweep, mine):
        _sweep(db, other)
    assert other.sent == []


def test_a_working_folder_deleted_later_does_not_stop_a_send(path, tmp_path, monkeypatch):
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    relative = Database("../t.db")
    try:
        work.rmdir()
        n = Ntfy()
        _observe(relative, n)
        assert len(n.sent) == 1
    finally:
        relative.close()


# --- it is always given back ---------------------------------------------------


class _Abort(BaseException):
    """Passes every ``except Exception``."""


@pytest.mark.parametrize("raises", [RuntimeError("x"), _Abort()], ids=["error", "abort"])
@pytest.mark.parametrize("site", ["observe", "sweep", "escalation"])
def test_a_notifier_that_raises_leaves_nothing_taken(db, site, raises):
    if site == "escalation":
        aid = _escalation(db)
        work = lambda n: _deliver(db, n, aid, 0)  # noqa: E731
    else:
        if site == "sweep":
            _failed_alert(db)
        work = lambda n: (_observe if site == "observe" else _sweep)(db, n)  # noqa: E731
    bad = Ntfy(raises=raises)
    try:
        work(bad)
    except _Abort:
        pass  # raised on purpose, the asserts below check what is left
    assert len(bad.sent) == 1
    assert poller._SENDING == set()


@pytest.mark.parametrize("site", ["observe", "sweep", "escalation"])
def test_an_error_while_counting_leaves_nothing_taken(db, site, monkeypatch):
    aid = None
    if site == "escalation":
        aid = _escalation(db)
    elif site == "sweep":
        _failed_alert(db)

    def boom(*a, **k):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(db, "record_alert_notify_attempt", boom)
    n = Ntfy()
    if site == "escalation":
        _deliver(db, n, aid, 0)
    else:
        (_observe if site == "observe" else _sweep)(db, n)
    # The sweep does not send what it could not count; the other two do.
    assert len(n.sent) == (0 if site == "sweep" else 1)
    assert poller._SENDING == set()


# --- the summary of unsent alerts --------------------------------------------


def _summarise(db, notifier, now):
    send_undelivered_summary(
        db, Config(db_path=db._path), notifier, now_ts=now, clock_trusted=True
    )


def test_the_summary_waits_for_an_alert_that_is_being_sent(path, db):
    """An escalation is retried at any age, so it can be old and mid-send."""
    now = T0 + 7200
    aid = _escalation(db, attempts=1)
    db.set_state(poller.STATE_KEY_UNPUSHED_SUMMARY_AFTER_ID, "0")
    mine, ntfy = Ntfy(hold=True), RecordingNotifier()

    with _Sending(path, lambda d, n: _deliver(d, n, aid, 1, ts=now), mine):
        _summarise(db, ntfy, now)
        assert ntfy.calls == []

    _summarise(db, ntfy, now + 60)
    assert ntfy.calls == [], "the alert was delivered, there is nothing to report"


def test_the_summary_still_comes_after_the_send_has_failed(path, db):
    now = T0 + 7200
    aid = _escalation(db, attempts=1)
    db.set_state(poller.STATE_KEY_UNPUSHED_SUMMARY_AFTER_ID, "0")
    mine, ntfy = Ntfy(ok=False, hold=True), RecordingNotifier()

    with _Sending(path, lambda d, n: _deliver(d, n, aid, 1, ts=now), mine):
        _summarise(db, ntfy, now)
        assert ntfy.calls == []

    _summarise(db, ntfy, now + 60)
    assert len(ntfy.calls) == 1 and ntfy.calls[0][2].startswith("1 alert ")


def test_a_send_that_ends_during_the_summary_query_is_not_counted(path, db, monkeypatch):
    now = T0 + 7200
    aid = _escalation(db, attempts=1)
    db.set_state(poller.STATE_KEY_UNPUSHED_SUMMARY_AFTER_ID, "0")
    mine, ntfy = Ntfy(hold=True), RecordingNotifier()
    sending = _Sending(path, lambda d, n: _deliver(d, n, aid, 1, ts=now), mine)
    real = db.summarise_unpushed_alerts

    def query_then_let_the_send_end(**kwargs):
        found = real(**kwargs)
        mine.release.set()
        sending.thread.join(0.5)
        return found

    lock = poller._SENDING_LOCK

    class LetTheSendEndOnRelease:
        """When the summary lets go of the lock, the send ends before it goes on."""

        def __enter__(self):
            lock.acquire()

        def __exit__(self, *exc):
            lock.release()
            if threading.current_thread() is threading.main_thread():
                sending.thread.join(10)

    monkeypatch.setattr(db, "summarise_unpushed_alerts", query_then_let_the_send_end)
    monkeypatch.setattr(poller, "_SENDING_LOCK", LetTheSendEndOnRelease())
    with sending:
        _summarise(db, ntfy, now)
    assert ntfy.calls == []


def test_a_send_of_an_already_summarised_alert_does_not_hold_the_summary(path, db):
    now = T0 + 7200
    aid = _escalation(db, attempts=1)
    _failed_alert(db, attempts=NOTIFY_MAX_ATTEMPTS)
    db.set_state(poller.STATE_KEY_UNPUSHED_SUMMARY_AFTER_ID, str(aid))
    mine, ntfy = Ntfy(hold=True), RecordingNotifier()
    with _Sending(path, lambda d, n: _deliver(d, n, aid, 1, ts=now), mine):
        _summarise(db, ntfy, now)
        assert len(ntfy.calls) == 1


# --- a kill in the middle of a send --------------------------------------------


def test_a_process_killed_during_a_send_pushes_the_alert_after_the_next_start(path, db):
    child = textwrap.dedent(
        """
        import sys, time
        import test_alert_send_claim as t

        class Hang(t.Notifier):
            def send(self, *a, **k):
                print("sending", flush=True)
                time.sleep(60)

        t._observe(t.Database(sys.argv[1]), Hang())
        """
    )
    src = os.path.dirname(os.path.dirname(poller.__file__))
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([src, os.path.dirname(__file__)]))
    proc = subprocess.Popen(
        [sys.executable, "-c", child, path], stdout=subprocess.PIPE, text=True, env=env
    )
    try:
        assert proc.stdout.readline().strip() == "sending"
        proc.send_signal(signal.SIGKILL)
        proc.wait(10)
    finally:
        proc.kill()
    assert _rows(db) == [(False, 1)]

    db.mark_leftover_alerts()
    n = Ntfy()
    _sweep(db, n)
    assert len(n.sent) == 1
    assert _rows(db) == [(True, 2)]
