"""A Kismet device list that stays too large or too slow is skipped, and the gap is told."""

from __future__ import annotations

import datetime as dt
import json
import logging
import sqlite3
from types import SimpleNamespace

import pytest
import requests

from lynceus import kismet
from lynceus import poller as poller_mod
from lynceus.config import Config
from lynceus.kismet import KismetClient, KismetDeadlinePassed, KismetReplyTooLarge
from lynceus.poller import NOTIFY_MAX_ATTEMPTS, STATE_KEY_LAST_POLL, Poller
from tests.test_kismet_request_limits import _head, _server
from tests.test_poller_small_fixes import Ntfy

pytestmark = pytest.mark.usefixtures("restore_signal_handlers")

T0 = 1_800_000_000
INTERVAL = 60
GAP = "Lynceus: some Kismet devices were not recorded"
GAP_LOG = "skipped part of Kismet's device list"

OLD_MAC = "02:00:00:00:00:01"  # seen only before the gap ends
NEW_MAC = "02:00:00:00:00:02"  # seen now


def _when(ts):
    return dt.datetime.fromtimestamp(ts, dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


class Clock:
    def __init__(self):
        self.elapsed = 0.0
        self.jump = 0.0

    def time(self):
        return T0 + self.elapsed + self.jump

    def monotonic(self):
        return self.elapsed


@pytest.fixture
def clock(monkeypatch):
    c = Clock()
    monkeypatch.setattr(
        poller_mod, "time", SimpleNamespace(time=c.time, monotonic=c.monotonic, sleep=None)
    )
    return c


def _poller(tmp_path, watermark=None, **over):
    p = Poller(
        Config(
            db_path=str(tmp_path / "lynceus.db"),
            location_id="t",
            location_label="t",
            kismet_health_check_on_startup=False,
            poll_interval_seconds=INTERVAL,
            **over,
        )
    )
    p.notifier = Ntfy()
    if watermark is not None:
        p.db.set_state(STATE_KEY_LAST_POLL, str(watermark))
    return p


def _run(p, clock, monkeypatch, ticks, before=lambda n: None, after=lambda n: None):
    """``ticks`` polls of run_forever, one interval apart."""
    done = [0]

    def sleep(_):
        done[0] += 1
        after(done[0])
        clock.elapsed += INTERVAL
        if done[0] >= ticks:
            p._stop_flag = True
        else:
            before(done[0] + 1)

    monkeypatch.setattr(p, "_interruptible_sleep", sleep)
    before(1)
    p.run_forever()


def _macs(p):
    with sqlite3.connect(p.config.db_path) as conn:
        return {r[0] for r in conn.execute("SELECT mac FROM devices")}


def _watermark(p):
    with sqlite3.connect(p.config.db_path) as conn:
        row = conn.execute(
            "SELECT value FROM poller_state WHERE key=?", (STATE_KEY_LAST_POLL,)
        ).fetchone()
    return int(row[0]) if row else 0


def _record(mac, seen):
    return {
        "kismet.device.base.macaddr": mac,
        "kismet.device.base.type": "Wi-Fi Device",
        "kismet.device.base.first_time": seen,
        "kismet.device.base.last_time": seen,
    }


# --- against a real server ----------------------------------------------------


@pytest.mark.parametrize("kind", ["large", "slow"])
@pytest.mark.parametrize("watermark", [0, T0 - 3600], ids=["new-database", "old-watermark"])
def test_the_fourth_poll_stores_devices_again(
    tmp_path, clock, monkeypatch, caplog, kind, watermark
):
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_BYTES", 2000)
    monkeypatch.setattr(kismet, "KISMET_DEVICE_DEADLINE_SECONDS", 0.6)
    asked = []

    def reply(conn, stop):
        since = asked[-1]
        if since < clock.time() - 2 * INTERVAL:  # the whole history
            if kind == "large":
                conn.sendall(_head("200 OK", "Content-Length: 9000") + b" " * 9000)
                return
            conn.sendall(_head())
            while not stop.wait(0.05):
                conn.sendall(b" ")
        else:
            seen = {OLD_MAC: since, NEW_MAC: int(clock.time())}
            body = json.dumps([_record(m, t) for m, t in seen.items() if t > since]).encode()
            conn.sendall(_head("200 OK", f"Content-Length: {len(body)}") + body)

    with _server(reply) as (url, _):
        p = _poller(tmp_path, watermark)
        p.client = KismetClient(url, timeout=0.1)
        real = p.client.get_devices_since

        def get(since, **kwargs):
            asked.append(since)
            return real(since, **kwargs)

        monkeypatch.setattr(p.client, "get_devices_since", get)
        stored = {}
        _run(p, clock, monkeypatch, 5, after=lambda n: stored.update({n: _macs(p)}))

    third = T0 + 2 * INTERVAL
    end = third - INTERVAL
    assert asked == [watermark] * 3 + [end, T0 + 3 * INTERVAL]
    assert stored[3] == set() and stored[4] == {NEW_MAC}
    too = "Lynceus: Kismet reply too " + kind
    assert p.notifier.titles() == [too, GAP]
    message = p.notifier.calls[-1][2]
    span = f"between {_when(watermark)} and {_when(end)}" if watermark else f"before {_when(end)}"
    assert f"Devices that only Kismet saw, and only {span}, were not recorded." in message
    lines = [r for r in caplog.records if GAP_LOG in r.getMessage()]
    assert [r.levelno for r in lines] == [logging.ERROR]
    said = f"Devices that only Kismet saw, and only {span}, were not recorded"
    assert said in lines[0].getMessage()


def test_a_short_window_that_is_too_large_as_well(tmp_path, clock, monkeypatch, caplog):
    """Nothing crashes, one notice says what is happening, and the first good reply is stored."""
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_BYTES", 2000)
    requests_read = []

    def reply(conn, stop):
        requests_read.append(1)
        if len(requests_read) <= 6:
            conn.sendall(_head("200 OK", "Content-Length: 9000") + b" " * 9000)
        else:
            body = json.dumps([_record(NEW_MAC, int(clock.time()))]).encode()
            conn.sendall(_head("200 OK", f"Content-Length: {len(body)}") + body)

    with _server(reply) as (url, _):
        p = _poller(tmp_path, T0 - 3600)
        p.client = KismetClient(url, timeout=1.0)
        stored = {}
        _run(p, clock, monkeypatch, 7, after=lambda n: stored.update({n: _macs(p)}))

    assert stored[6] == set() and stored[7] == {NEW_MAC}
    assert p.notifier.titles() == ["Lynceus: Kismet reply too large", GAP]
    assert "If that fails too" in p.notifier.calls[0][2]
    assert caplog.text.count(GAP_LOG) == 1
    assert _watermark(p) == T0 + 6 * INTERVAL


# --- the count and the window -------------------------------------------------

LARGE = KismetReplyTooLarge(0)
SLOW = KismetDeadlinePassed(180.0)
DOWN = requests.ConnectionError("refused")
LOGIN = requests.HTTPError("401 Unauthorized")


class Scripted:
    """get_devices_since raises ``plan[n]`` on poll n; "ok" answers with nothing."""

    def __init__(self, plan):
        self.plan = list(plan)
        self.asked = []

    def get_devices_since(self, since, **_):
        self.asked.append(since)
        outcome = self.plan[len(self.asked) - 1]
        if outcome != "ok":
            raise outcome
        return []

    def health_check(self):
        return {"reachable": False, "error": "refused"}


def _scripted(tmp_path, clock, monkeypatch, plan, watermark=T0 - 3600, **kwargs):
    p = _poller(tmp_path, watermark)
    p.client = Scripted(plan)
    _run(p, clock, monkeypatch, len(plan), **kwargs)
    return p, p.client.asked


def _at(tick):
    """When poll ``tick`` (1 is the first) started."""
    return T0 + (tick - 1) * INTERVAL


OLD = T0 - 3600


def test_too_large_and_too_slow_count_together(tmp_path, clock, monkeypatch):
    _, asked = _scripted(tmp_path, clock, monkeypatch, [LARGE, SLOW, LARGE, "ok"])
    assert asked == [OLD, OLD, OLD, _at(3) - INTERVAL]


def test_the_short_window_follows_the_last_failure_until_a_poll_works(
    tmp_path, clock, monkeypatch, caplog
):
    plan = [LARGE] * 7 + ["ok", "ok"]
    p, asked = _scripted(tmp_path, clock, monkeypatch, plan)
    assert asked[:3] == [OLD] * 3
    assert asked[3:8] == [_at(n) - INTERVAL for n in range(3, 8)]
    assert asked[8] == _at(8)
    assert p.notifier.titles() == ["Lynceus: Kismet reply too large", GAP]
    end = _when(_at(7) - INTERVAL)
    assert f"between {_when(OLD)} and {end}," in p.notifier.calls[-1][2]
    assert caplog.text.count(GAP_LOG) == 1


@pytest.mark.parametrize("error", [DOWN, LOGIN, sqlite3.OperationalError("locked")])
def test_other_failures_skip_nothing(tmp_path, clock, monkeypatch, caplog, error):
    p, asked = _scripted(tmp_path, clock, monkeypatch, [error] * 5 + ["ok"])
    assert asked == [OLD] * 6
    assert GAP not in p.notifier.titles()
    assert GAP_LOG not in caplog.text


def test_other_failures_neither_count_nor_restart_the_count(tmp_path, clock, monkeypatch):
    plan = [LARGE, DOWN, DOWN, LARGE, DOWN, LARGE, "ok"]
    _, asked = _scripted(tmp_path, clock, monkeypatch, plan)
    assert asked == [OLD] * 6 + [_at(6) - INTERVAL]


def test_an_outage_does_not_move_the_short_window(tmp_path, clock, monkeypatch):
    plan = [LARGE] * 3 + [DOWN] * 30 + ["ok"]
    _, asked = _scripted(tmp_path, clock, monkeypatch, plan)
    assert asked[3:] == [_at(3) - INTERVAL] * 31


def test_a_working_poll_restarts_the_count(tmp_path, clock, monkeypatch):
    plan = [LARGE, LARGE, "ok", LARGE, LARGE, "ok"]
    p, asked = _scripted(tmp_path, clock, monkeypatch, plan)
    assert asked == [OLD] * 3 + [_at(3)] * 3
    assert GAP not in p.notifier.titles()


def test_each_outage_with_a_gap_is_told_once(tmp_path, clock, monkeypatch, caplog):
    plan = ([LARGE] * 3 + ["ok"]) * 2 + ["ok"] * 3
    p, _ = _scripted(tmp_path, clock, monkeypatch, plan)
    assert p.notifier.count(GAP) == 2
    assert caplog.text.count(GAP_LOG) == 2


def test_an_error_after_the_watermark_moved_still_tells_the_gap(
    tmp_path, clock, monkeypatch, caplog
):
    """A step after the watermark write can raise; the gap is final by then."""
    real = poller_mod.retry_undelivered_alerts

    def retry(*args, **kwargs):
        if len(p.client.asked) == 4:
            raise RuntimeError("after the watermark")
        return real(*args, **kwargs)

    monkeypatch.setattr(poller_mod, "retry_undelivered_alerts", retry)
    p = _poller(tmp_path, OLD)
    p.client = Scripted([LARGE] * 3 + ["ok", LARGE, "ok"])
    _run(p, clock, monkeypatch, 6)
    assert p.client.asked[4:] == [_at(4), _at(4)]  # and the count restarted
    assert caplog.text.count(GAP_LOG) == 1
    assert p.notifier.count(GAP) == 1


def test_an_error_before_the_watermark_moved_keeps_the_short_window(
    tmp_path, clock, monkeypatch, caplog
):
    real = poller_mod.Database.set_state
    p = _poller(tmp_path, OLD)
    p.client = Scripted([LARGE] * 3 + ["ok", "ok"])

    def set_state(db, key, value):
        if key == STATE_KEY_LAST_POLL and len(p.client.asked) == 4:
            raise sqlite3.OperationalError("locked")
        real(db, key, value)

    monkeypatch.setattr(poller_mod.Database, "set_state", set_state)
    _run(p, clock, monkeypatch, 5)
    assert p.client.asked[3:] == [_at(3) - INTERVAL] * 2
    assert caplog.text.count(GAP_LOG) == 1


@pytest.mark.parametrize("mode", ["down", "raise"])
def test_the_gap_notice_is_tried_again_after_a_failed_send(tmp_path, clock, monkeypatch, mode):
    plan = [LARGE] * 3 + ["ok", DOWN, "ok", "ok"]
    p = _poller(tmp_path, OLD)
    p.client = Scripted(plan)

    def before(n):
        p.notifier.mode = mode if n == 4 else "ok"

    _run(p, clock, monkeypatch, len(plan), before=before)
    assert p.notifier.count(GAP) == 2  # the failed try and the one that got through


def test_the_gap_notice_is_bounded(tmp_path, clock, monkeypatch):
    plan = [LARGE] * 3 + ["ok"] * 8
    p = _poller(tmp_path, OLD)
    p.client = Scripted(plan)
    p.notifier.mode = "down"
    _run(p, clock, monkeypatch, len(plan))
    assert p.notifier.count(GAP) == NOTIFY_MAX_ATTEMPTS


def test_the_window_with_slow_polls_another_interval_and_a_record_that_is_not_stored(
    tmp_path, clock, monkeypatch, caplog
):
    """The window is counted from the start of the failed poll, in this install's
    interval, and the gap is told in a poll that holds the watermark too."""
    p = _poller(tmp_path, OLD)
    p.config = p.config.model_copy(update={"poll_interval_seconds": 30})
    starts = []

    class Slow(Scripted):
        def get_devices_since(self, since, **kwargs):
            starts.append(int(clock.time()))
            clock.elapsed += 100  # the poll takes this long
            super().get_devices_since(since, **kwargs)
            return [kismet.parse_kismet_device(_record(NEW_MAC, starts[-1]))]

    def not_stored(*args, **kwargs):
        raise sqlite3.OperationalError("locked")

    p.client = Slow([LARGE] * 3 + ["ok"])
    monkeypatch.setattr(poller_mod, "process_observation", not_stored)
    _run(p, clock, monkeypatch, 4)
    assert p.client.asked[3] == starts[2] - 30
    assert _watermark(p) == starts[3] - 1  # held
    assert caplog.text.count(GAP_LOG) == 1


def test_a_retried_gap_notice_goes_on_the_next_polls_even_too_large_ones(
    tmp_path, clock, monkeypatch
):
    p = _poller(tmp_path, OLD)
    p.client = Scripted([LARGE] * 3 + ["ok", LARGE, LARGE, "ok"])
    tries = {}

    def before(n):
        p.notifier.mode = "down" if n in (4, 5) else "ok"

    _run(
        p, clock, monkeypatch, 7,
        before=before,
        after=lambda n: tries.update({n: p.notifier.count(GAP)}),
    )
    assert [tries[n] for n in (4, 5, 6, 7)] == [1, 2, 3, 3]


# --- the clock ----------------------------------------------------------------


@pytest.mark.parametrize("jump", [-86_400, 86_400], ids=["backwards", "forwards"])
def test_a_jumped_clock_skips_nothing(tmp_path, clock, monkeypatch, jump):
    """Polls 4 and 5 are untrusted and poll 6 accepts the new clock. None of
    them may use a window measured on the old one."""

    def before(n):
        if n == 4:
            clock.jump = jump

    plan = [LARGE] * 6 + ["ok"]
    old = T0 - 200_000  # older than the clock after the step back
    _, asked = _scripted(tmp_path, clock, monkeypatch, plan, watermark=old, before=before)
    assert asked[:6] == [old] * 6
    assert asked[6] == _at(6) + jump - INTERVAL


def test_a_small_step_back_does_not_put_the_window_in_the_future(tmp_path, clock, monkeypatch):
    def before(n):
        if n == 4:
            clock.jump = -200  # within the tolerance, so still trusted

    _, asked = _scripted(tmp_path, clock, monkeypatch, [LARGE] * 3 + ["ok"], before=before)
    assert asked[3] == _at(4) - 200 - INTERVAL


def test_no_gap_is_told_when_a_clock_step_back_left_nothing_to_skip(
    tmp_path, clock, monkeypatch, caplog
):
    def before(n):
        if n == 4:
            clock.jump = -86_400

    p, asked = _scripted(tmp_path, clock, monkeypatch, [LARGE] * 6 + ["ok"], before=before)
    assert asked == [OLD] * 7
    assert GAP not in p.notifier.titles()
    assert GAP_LOG not in caplog.text


def test_an_untrusted_tick_ignores_the_floor(tmp_path, clock):
    p = _poller(tmp_path, OLD)
    p.client = Scripted(["ok", "ok"])
    for trusted in (False, True):
        poller_mod.poll_once(
            p.client, p.db, p.config, T0, clock_trusted=trusted, not_before=T0 - INTERVAL
        )
    assert p.client.asked == [OLD, T0 - INTERVAL]


def test_the_floor_never_asks_again_for_an_answered_time(tmp_path, clock):
    p = _poller(tmp_path, T0 - 10)
    p.client = Scripted(["ok"])
    poller_mod.poll_once(p.client, p.db, p.config, T0, not_before=T0 - INTERVAL)
    assert p.client.asked == [T0 - 10]
