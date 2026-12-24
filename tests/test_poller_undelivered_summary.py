"""Alerts that will never be pushed are reported in one summary.

The retry sweep leaves out alerts older than an hour and those whose attempts
are spent, so after a long ntfy outage nobody was told about them.
"""

from __future__ import annotations

import time

import pytest

from lynceus.config import Config
from lynceus.db import Database
from lynceus.kismet import FakeKismetClient
from lynceus.notify import Notifier, NullNotifier
from lynceus.poller import NOTIFY_MAX_ATTEMPTS, poll_once, send_undelivered_summary
from lynceus.rules import load_ruleset

T0 = 1_700_000_000
HOUR = 3600
DAY = 86400
TITLE = "lynceus: alerts not sent"


class Ntfy(Notifier):
    """An ntfy server that can be down."""

    def __init__(self) -> None:
        self.up = True
        self.sent: list[tuple[str, str]] = []
        self.tries: list[str] = []

    def send(self, severity, title, message, priority_override=None) -> bool:
        self.tries.append(title)
        if self.up:
            self.sent.append((title, message))
        return self.up

    @property
    def summaries(self) -> list[str]:
        return [m for t, m in self.sent if t == TITLE]


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "t.db"))
    yield d
    d.close()


def _config(tmp_path, **kwargs) -> Config:
    return Config(
        db_path=str(tmp_path / "t.db"), location_id="x", location_label="x", **kwargs
    )


def _alert(db, ts, *, attempts=NOTIFY_MAX_ATTEMPTS, rule_type="watchlist_mac") -> int:
    aid = db.add_alert(
        ts=ts, rule_name="r", mac=None, message="m", severity="low", rule_type=rule_type
    )
    for _ in range(attempts):
        db.record_alert_notify_attempt(aid)
    return aid


def _summarise(db, config, ntfy, now, **kwargs) -> None:
    send_undelivered_summary(db, config, ntfy, now_ts=now, **kwargs)


def _at(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))


# --- outages driven through poll_once -------------------------------------


def _run(
    tmp_path, ticks, seen_at, *, down, restart_before=(), step=60, every_tick=None, ntfy=None
):
    """Poll every ``step`` seconds. ``seen_at`` maps a tick to a new device number;
    ``down`` says whether ntfy is down at a tick."""
    config = _config(tmp_path)
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        "rules:\n  - {name: new, rule_type: watchlist_oui, severity: low,"
        ' patterns: ["02:11:22"]}\n'
    )
    ruleset = load_ruleset(str(rules))
    fixture = tmp_path / "kismet.json"
    fixture.write_text("[]")
    client = FakeKismetClient(str(fixture))
    ntfy = ntfy or Ntfy()
    database = Database(config.db_path)
    for tick in range(ticks):
        now = T0 + tick * step
        if tick in restart_before:
            database.close()
            database = Database(config.db_path)
            database.mark_leftover_alerts()
        devices = [seen_at[tick]] if tick in seen_at else []
        if every_tick is not None:
            devices.append(every_tick)
        client._fixture = [
            {
                "kismet.device.base.macaddr": f"02:11:22:33:44:{device:02x}",
                "kismet.device.base.type": "Wi-Fi AP",
                "kismet.device.base.first_time": now,
                "kismet.device.base.last_time": now,
            }
            for device in devices
        ]
        ntfy.up = not down(tick)
        poll_once(client, database, config, now, ruleset=ruleset, notifier=ntfy)
    undelivered = database.count_undelivered_alerts()
    database.close()
    return ntfy, undelivered


# 20 devices, one every 9 minutes, ntfy down for the first three hours.
TWENTY = {i * 9: i + 1 for i in range(20)}
LAST_SEEN = T0 + 19 * 9 * 60


def _summary_of_twenty() -> str:
    return (
        "20 alerts could not be sent while notifications were down, the last at "
        f"{_at(LAST_SEEN)}. See the alerts page."
    )


@pytest.mark.parametrize(
    "restarts",
    [(), (90,), (233,), (90, 233, 260)],
    ids=["no restart", "mid-outage", "right after the summary", "several"],
)
def test_a_long_outage_gives_one_summary(tmp_path, restarts):
    """The newest alert is at tick 171, so the summary is due at tick 232."""
    ntfy, undelivered = _run(
        tmp_path, 400, TWENTY, down=lambda t: t < 180, restart_before=restarts
    )
    assert ntfy.summaries == [_summary_of_twenty()]
    assert [t for t, _ in ntfy.sent] == [TITLE]
    assert undelivered == 20  # /settings and the heartbeat still count them


def test_the_summary_waits_for_the_hour_after_the_newest_alert(tmp_path):
    ntfy, _ = _run(tmp_path, 232, TWENTY, down=lambda t: t < 180)
    assert ntfy.summaries == []


def test_a_short_outage_gives_the_delayed_pushes_and_no_summary(tmp_path):
    ntfy, undelivered = _run(
        tmp_path, 40, {0: 1, 1: 2}, down=lambda t: t < 2, step=300
    )
    assert ntfy.summaries == []
    assert len([m for _, m in ntfy.sent if "delayed" in m]) == 2
    assert undelivered == 0


def test_an_alert_that_spends_its_attempts_in_a_short_outage_is_reported(tmp_path):
    """At one tick a minute, ten minutes of outage spends the oldest alert's four
    attempts. It will never be pushed, so it belongs in a summary."""
    ntfy, undelivered = _run(tmp_path, 90, {0: 1}, down=lambda t: t < 10)
    assert len(ntfy.summaries) == 1
    assert ntfy.summaries[0].startswith("1 alert could not be sent")
    assert undelivered == 1


def test_two_outages_give_two_summaries(tmp_path):
    ntfy, _ = _run(
        tmp_path, 300, {0: 1, 150: 2}, down=lambda t: t < 30 or 150 <= t < 180
    )
    assert len(ntfy.summaries) == 2
    assert all(m.startswith("1 alert ") for m in ntfy.summaries)


# --- what is counted ------------------------------------------------------


def test_only_alerts_nobody_will_push_are_counted(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    now = T0 + DAY
    _summarise(db, config, ntfy, T0)
    _alert(db, T0 + 1)
    _alert(db, T0 + 2, attempts=0)  # too old for the sweep
    _alert(db, T0 + 3, attempts=1, rule_type="watchful_recurrence")
    delivered = _alert(db, T0 + 4)
    db.mark_alert_notified(delivered, now_ts=T0 + 5)
    acknowledged = _alert(db, T0 + 6)
    db.acknowledge_alert(acknowledged, actor="test", ts=T0 + 7)
    abandoned = _alert(db, T0 + 8)
    db._conn.execute("UPDATE alerts SET notify_abandoned_at = 1 WHERE id = ?", (abandoned,))
    db._conn.commit()

    _summarise(db, config, ntfy, now)

    assert [m.split()[0] for m in ntfy.summaries] == ["3"]


def test_an_alert_written_with_no_ntfy_set_up_is_not_counted(db, tmp_path):
    _run(tmp_path, 1, {0: 1}, down=lambda t: False)
    config = _config(tmp_path)
    rules = load_ruleset(str(tmp_path / "rules.yaml"))
    client = FakeKismetClient(str(tmp_path / "kismet.json"))
    client._fixture[:] = [
        {
            "kismet.device.base.macaddr": "02:11:22:33:44:77",
            "kismet.device.base.type": "Wi-Fi AP",
            "kismet.device.base.first_time": T0 + 60,
            "kismet.device.base.last_time": T0 + 60,
        }
    ]
    poll_once(client, db, config, T0 + 60, ruleset=rules, notifier=NullNotifier())
    ntfy = Ntfy()
    _summarise(db, config, ntfy, T0 + DAY)
    assert ntfy.tries == []


def test_no_ntfy_set_up_stores_nothing(db, tmp_path):
    _alert(db, T0)
    _summarise(db, _config(tmp_path), NullNotifier(), T0 + DAY)
    ntfy = Ntfy()
    _summarise(db, _config(tmp_path), ntfy, T0 + 2 * HOUR)
    assert len(ntfy.summaries) == 1


def test_right_after_the_update_alerts_older_than_a_day_are_not_counted(db, tmp_path):
    now = T0 + 10 * DAY
    _alert(db, now - DAY - 1)
    _alert(db, now - DAY)
    _alert(db, now - 2 * HOUR)
    ntfy = Ntfy()

    _summarise(db, _config(tmp_path), ntfy, now)

    assert [m.split()[0] for m in ntfy.summaries] == ["2"]


@pytest.mark.parametrize(("window", "due"), [(3 * HOUR, 3 * HOUR), (30 * DAY, DAY - 1)])
def test_it_waits_while_a_repeat_of_the_hit_can_still_push(db, tmp_path, window, due):
    """With a dedup window over an hour, the same hit firing again retries the row."""
    config, ntfy = _config(tmp_path, alert_dedup_window_seconds=window), Ntfy()
    _summarise(db, config, ntfy, T0)
    _alert(db, T0, attempts=1)

    _summarise(db, config, ntfy, T0 + due)
    assert ntfy.summaries == []
    _summarise(db, config, ntfy, T0 + due + 1)
    assert len(ntfy.summaries) == 1


@pytest.mark.parametrize(
    ("attempts", "rule_type"),
    [(NOTIFY_MAX_ATTEMPTS, "watchlist_mac"), (1, "watchful_recurrence")],
    ids=["attempts spent", "watchful"],
)
def test_a_long_dedup_window_holds_back_only_what_a_repeat_can_retry(
    db, tmp_path, attempts, rule_type
):
    config, ntfy = _config(tmp_path, alert_dedup_window_seconds=12 * HOUR), Ntfy()
    _summarise(db, config, ntfy, T0)
    _alert(db, T0, attempts=attempts, rule_type=rule_type)

    _summarise(db, config, ntfy, T0 + HOUR + 1)

    assert len(ntfy.summaries) == 1


# --- sending --------------------------------------------------------------


def _due(db, config, ntfy) -> int:
    """One alert that is due for a summary; returns the first tick that tries."""
    _summarise(db, config, ntfy, T0)
    _alert(db, T0)
    return T0 + 2 * HOUR


def _ticks(db, config, ntfy, start, minutes) -> list[int]:
    """Tick once a minute; the minutes at which a summary was tried."""
    tried = []
    for n in range(minutes):
        before = len(ntfy.tries)
        _summarise(db, config, ntfy, start + n * 60)
        assert len(ntfy.tries) - before <= 1
        if len(ntfy.tries) > before:
            tried.append(n)
    return tried


def test_a_summary_that_keeps_failing_is_tried_four_times_then_hourly(db, tmp_path):
    """An ntfy that takes the message and answers too late shows every try."""
    config, ntfy = _config(tmp_path), Ntfy()
    start = _due(db, config, ntfy)
    ntfy.up = False

    assert _ticks(db, config, ntfy, start, 200) == [0, 1, 2, 3, 63, 123, 183]
    ntfy.up = True
    assert _ticks(db, config, ntfy, start + 200 * 60, 120) == [43]
    assert len(ntfy.summaries) == 1

    # A success starts the count again.
    ntfy.up = False
    later = start + 10 * HOUR
    _alert(db, later - 2 * HOUR)
    assert _ticks(db, config, ntfy, later, 10) == [0, 1, 2, 3]


def test_a_restart_gives_a_failing_summary_four_quick_tries_again(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    start = _due(db, config, ntfy)
    ntfy.up = False
    _ticks(db, config, ntfy, start, 10)
    restarted = Database(config.db_path)
    try:
        assert _ticks(restarted, config, ntfy, start + 600, 10) == [0, 1, 2, 3]
    finally:
        restarted.close()


def test_a_clock_set_back_does_not_stall_the_hourly_try(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    start = _due(db, config, ntfy) + 30 * DAY
    ntfy.up = False
    _ticks(db, config, ntfy, start, 10)

    assert _ticks(db, config, ntfy, start - DAY, 1) == [0]


# --- one alert that keeps failing, and a wrong clock ----------------------


def test_a_day_old_alert_is_sent_even_while_another_is_still_pending(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    _summarise(db, config, ntfy, T0)
    _alert(db, T0)
    _alert(db, T0 + DAY - 60, attempts=1)

    _summarise(db, config, ntfy, T0 + DAY - 1)
    assert ntfy.summaries == []
    _summarise(db, config, ntfy, T0 + DAY)
    assert [m.split()[0] for m in ntfy.summaries] == ["2"]

    _alert(db, T0 + DAY + 60)
    _summarise(db, config, ntfy, T0 + DAY + 3 * HOUR)
    assert [m.split()[0] for m in ntfy.summaries] == ["2", "1"]


class OneDeviceFails(Ntfy):
    """Every push gets through except those about one device."""

    def send(self, severity, title, message, priority_override=None) -> bool:
        if self.up and "02:11:22:33:44:99" in message:
            self.tries.append(title)
            return False
        return super().send(severity, title, message, priority_override)


def test_one_alert_that_always_fails_does_not_hold_the_summary_for_ever(tmp_path):
    ntfy, _ = _run(
        tmp_path,
        30 * 60,
        {0: 1, 1: 2},
        down=lambda t: t < 120,
        every_tick=0x99,
        ntfy=OneDeviceFails(),
    )
    assert len(ntfy.summaries) == 1


def test_first_run_on_a_clock_that_is_behind_waits(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    now = T0 + 10 * DAY
    _alert(db, now - 3 * DAY)
    _alert(db, now - 2 * HOUR)
    before = db._conn.execute("SELECT key, value FROM poller_state").fetchall()

    _summarise(db, config, ntfy, now - 5 * DAY)

    assert ntfy.tries == []
    assert db._conn.execute("SELECT key, value FROM poller_state").fetchall() == before
    _summarise(db, config, ntfy, now)
    assert [m.split()[0] for m in ntfy.summaries] == ["1"]


def test_one_old_alert_stamped_far_ahead_does_not_block_the_first_run(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    _alert(db, T0 + 900 * DAY)
    _alert(db, T0 - 2 * HOUR)

    _summarise(db, config, ntfy, T0)

    assert [m.split()[0] for m in ntfy.summaries] == ["2"]


@pytest.fixture
def kolkata(monkeypatch):
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_the_time_in_the_text_is_local_time(db, tmp_path, kolkata):
    config, ntfy = _config(tmp_path), Ntfy()
    _summarise(db, config, ntfy, T0)
    _alert(db, T0)

    _summarise(db, config, ntfy, T0 + 2 * HOUR)

    # T0 is 22:13:20 UTC; Kolkata is 5 h 30 min ahead.
    assert "the last at 2023-11-15 03:43." in ntfy.summaries[0]


# --- the send and its note ------------------------------------------------


def test_stopping_between_the_send_and_the_note_repeats_but_loses_nothing(
    db, tmp_path, monkeypatch
):
    config, ntfy = _config(tmp_path), Ntfy()
    _summarise(db, config, ntfy, T0)
    _alert(db, T0)

    def die(*args):
        raise RuntimeError("stopped")

    with monkeypatch.context() as m:
        m.setattr(db, "set_state", die)
        _summarise(db, config, ntfy, T0 + 2 * HOUR)
    _summarise(db, config, ntfy, T0 + 2 * HOUR + 60)
    _summarise(db, config, ntfy, T0 + 2 * HOUR + 120)
    assert len(ntfy.summaries) == 2


def test_an_untrusted_clock_sends_and_stores_nothing(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    _alert(db, T0)
    before = db._conn.execute("SELECT key, value FROM poller_state").fetchall()

    _summarise(db, config, ntfy, T0 + 100 * DAY, clock_trusted=False)

    assert ntfy.tries == []
    assert db._conn.execute("SELECT key, value FROM poller_state").fetchall() == before


def test_an_untrusted_poll_tick_sends_no_summary(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    _summarise(db, config, ntfy, T0)
    _alert(db, T0)
    fixture = tmp_path / "empty.json"
    fixture.write_text("[]")

    poll_once(
        FakeKismetClient(str(fixture)), db, config, T0 + DAY,
        notifier=ntfy, clock_trusted=False,
    )

    assert ntfy.tries == []


def test_a_clock_that_jumps_ahead_and_back_does_not_silence_it(db, tmp_path):
    config, ntfy = _config(tmp_path), Ntfy()
    ahead = T0 + 91 * DAY
    _alert(db, T0 - HOUR)
    _summarise(db, config, ntfy, ahead)  # first run, on the wrong clock
    _alert(db, ahead + 60)  # written on the wrong clock, never pushed
    _alert(db, T0 + 60)  # written after the correction

    _summarise(db, config, ntfy, T0 + 2 * HOUR)

    assert [m.split()[0] for m in ntfy.summaries] == ["2"]
    assert _at(T0 + 2 * HOUR) in ntfy.summaries[0]  # never a time in the future


def test_an_alert_stamped_just_after_this_tick_still_counts_as_recent(db, tmp_path):
    """A tick's time is taken before the Kismet request; the Bluetooth bridge can
    write a later one before the tick reaches the summary."""
    config, ntfy = _config(tmp_path), Ntfy()
    _summarise(db, config, ntfy, T0)
    _alert(db, T0)
    _alert(db, T0 + 2 * HOUR + 100, attempts=0)

    _summarise(db, config, ntfy, T0 + 2 * HOUR)

    assert ntfy.tries == []
