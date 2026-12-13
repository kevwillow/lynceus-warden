"""Undelivered alerts are retried by the tick, not only when the same hit recurs.

Before this, the only retry rode on the same (rule, mac) hit firing again. A
device seen once, or any first-seen rule, never fires again, so a failed ntfy
send for it was never retried. Blind review 2026-12-12 (codex, High).
"""

from __future__ import annotations

import pytest

from lynceus.db import Database
from lynceus.notify import Notifier, RecordingNotifier
from lynceus.poller import NOTIFY_MAX_ATTEMPTS, retry_undelivered_alerts

T0 = 1_700_000_000


class FailingNotifier(Notifier):
    def __init__(self) -> None:
        self.calls = 0

    def send(self, severity, title, message, priority_override=None) -> bool:
        self.calls += 1
        return False


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "t.db"))
    yield d
    d.close()


def _row(db, aid) -> dict:
    return dict(
        db._conn.execute(
            "SELECT notified_at, notify_attempts FROM alerts WHERE id = ?", (aid,)
        ).fetchone()
    )


def _failed_alert(db, *, ts=T0, attempts=1, rule_type="new_non_randomized_device") -> int:
    """An alert whose first send was claimed and failed, as process_observation leaves it."""
    aid = db.add_alert(
        ts=ts, rule_name="new_device_alert", mac=None, message="new device",
        severity="low", rule_type=rule_type,
    )
    for n in range(attempts):
        db.record_alert_notify_attempt(aid, expected_attempts=n)
    return aid


def test_a_failed_one_off_alert_is_delivered_on_a_later_tick(db):
    aid = _failed_alert(db)
    n = RecordingNotifier()

    assert retry_undelivered_alerts(db, n, now_ts=T0 + 60) == 1
    assert len(n.calls) == 1
    assert n.calls[0][2].startswith("new device")
    assert "delayed" in n.calls[0][2]
    assert _row(db, aid)["notified_at"] is not None


def test_a_delivered_alert_is_not_sent_again(db):
    aid = _failed_alert(db)
    n = RecordingNotifier()
    retry_undelivered_alerts(db, n, now_ts=T0 + 60)
    retry_undelivered_alerts(db, n, now_ts=T0 + 120)
    assert len(n.calls) == 1
    assert _row(db, aid)["notified_at"] is not None


@pytest.mark.parametrize(
    "case",
    ["acknowledged", "too_fresh", "too_old", "attempts_spent", "never_attempted", "watchful"],
)
def test_alerts_the_sweep_must_leave_alone(db, case):
    kwargs = {}
    now = T0 + 60
    if case == "too_fresh":
        now = T0 + 10  # the writer that created it may still be sending
    if case == "too_old":
        now = T0 + 3601
    if case == "attempts_spent":
        kwargs["attempts"] = NOTIFY_MAX_ATTEMPTS
    if case == "never_attempted":
        kwargs["attempts"] = 0  # a writer is about to claim it
    if case == "watchful":
        kwargs["rule_type"] = "watchful_recurrence"  # has its own retry path
    aid = _failed_alert(db, **kwargs)
    if case == "acknowledged":
        db.acknowledge_alert(aid, actor="test", ts=T0 + 30)
    n = RecordingNotifier()

    assert retry_undelivered_alerts(db, n, now_ts=now) == 0
    assert n.calls == []


def test_a_still_failing_notifier_stops_the_sweep_after_one_try(db):
    """ntfy still down: one bounded attempt per tick, not one timeout per row."""
    first = _failed_alert(db, ts=T0)
    _failed_alert(db, ts=T0 + 1)
    n = FailingNotifier()

    assert retry_undelivered_alerts(db, n, now_ts=T0 + 60) == 0
    assert n.calls == 1
    assert _row(db, first)["notify_attempts"] == 2
    assert _row(db, first)["notified_at"] is None


def test_a_notifier_that_raises_does_not_escape(db):
    class Raising(Notifier):
        def send(self, *a, **k):
            raise RuntimeError("boom")

    _failed_alert(db)
    assert retry_undelivered_alerts(db, Raising(), now_ts=T0 + 60) == 0
