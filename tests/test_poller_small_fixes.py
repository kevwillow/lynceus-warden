"""Operator notices are delivered once, with bounded retries, and shadow counts add up."""

from __future__ import annotations

import logging
import multiprocessing
from pathlib import Path
from types import SimpleNamespace

import pytest

from lynceus import poller as poller_mod
from lynceus.config import Config
from lynceus.kismet import KismetReplyTooLarge
from lynceus.notify import NullNotifier, RecordingNotifier
from lynceus.poller import NOTIFY_MAX_ATTEMPTS, RUNTIME_KISMET_LOSS_THRESHOLD, Poller

pytestmark = pytest.mark.usefixtures("restore_signal_handlers")

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "kismet_devices.json"

DOWN = "Lynceus: Kismet unreachable"
BACK = "Lynceus: Kismet reachable again"
TOO_LARGE = "Lynceus: Kismet reply too large"
ALLOWLIST = "Lynceus: allowlist failed to load — suppression DISABLED"


class Ntfy(RecordingNotifier):
    """``mode`` is "ok", "down" (send returns False) or "raise"."""

    def __init__(self, mode: str = "ok"):
        super().__init__()
        self.mode = mode

    def send(self, severity, title, message, priority_override=None) -> bool:
        super().send(severity, title, message, priority_override=priority_override)
        if self.mode == "raise":
            raise RuntimeError("ntfy blew up")
        return self.mode == "ok"

    def titles(self) -> list[str]:
        return [c[1] for c in self.calls]

    def count(self, title: str) -> int:
        return self.titles().count(title)


def _config(tmp_path, **over):
    return Config(
        kismet_fixture_path=str(FIXTURE_PATH),
        db_path=str(tmp_path / "lynceus.db"),
        location_id="testloc",
        location_label="Test Location",
        **over,
    )


def _poller(tmp_path, mode="ok"):
    p = Poller(_config(tmp_path))
    p.notifier = Ntfy(mode)
    p.client = SimpleNamespace(
        health_check=lambda: {"reachable": False, "error": "connection refused"}
    )
    return p, p.notifier


def _good(p, n=1):
    for _ in range(n):
        p._note_kismet_poll_result(poll_failed=False)


def _fail(p, n=1):
    for _ in range(n):
        p._note_kismet_poll_result(poll_failed=True)


def _big(p, n=1):
    for _ in range(n):
        p._note_kismet_poll_result(poll_failed=True, reply_too_large=True)


def _outage(p):
    _fail(p, RUNTIME_KISMET_LOSS_THRESHOLD)


# --- "reachable again" -------------------------------------------------------


@pytest.mark.parametrize("mode", ["down", "raise"])
def test_recovery_gets_one_attempt_per_good_tick_and_four_in_all(tmp_path, mode, caplog):
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = mode
    caplog.set_level(logging.INFO, logger="lynceus.poller")
    for tick in range(1, 11):
        _good(p)
        assert n.count(BACK) == min(tick, NOTIFY_MAX_ATTEMPTS)
    assert "sent recovery notification" not in caplog.text
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1 and "may not have been told" in errors[0].getMessage()


def test_recovery_delivered_late_is_sent_once(tmp_path, caplog):
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = "down"
    _good(p, 2)
    n.mode = "ok"
    caplog.set_level(logging.INFO, logger="lynceus.poller")
    _good(p, 10)
    assert n.count(BACK) == 3
    assert caplog.text.count("sent recovery notification") == 1


def test_recovery_is_not_tried_on_a_failed_tick(tmp_path):
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = "down"
    _good(p)
    _fail(p, RUNTIME_KISMET_LOSS_THRESHOLD - 1)
    assert n.count(BACK) == 1
    n.mode = "ok"
    _good(p)  # one blip is not a new outage, so the notice still waits
    assert n.count(BACK) == 2


def test_new_outage_drops_the_waiting_recovery_and_raises_its_own_notice(tmp_path):
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = "down"
    _good(p)
    n.mode = "ok"
    _outage(p)
    assert n.titles() == [DOWN, BACK, DOWN]
    _good(p, 3)
    assert n.titles() == [DOWN, BACK, DOWN, BACK]


def test_recovery_still_comes_when_the_second_down_notice_fails(tmp_path):
    """The operator heard "unreachable" once and was never told otherwise. The new
    outage's end is a notice of its own, with all its attempts."""
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = "down"
    _good(p, 3)
    _fail(p, 20)
    assert n.count(DOWN) == 1 + NOTIFY_MAX_ATTEMPTS
    _good(p, 10)
    assert n.count(BACK) == 3 + NOTIFY_MAX_ATTEMPTS


def test_after_a_given_up_recovery_a_new_outage_gets_full_attempts(tmp_path):
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = "down"
    _good(p, 6)
    _fail(p, 20)
    assert n.count(DOWN) == 1 + NOTIFY_MAX_ATTEMPTS
    n.mode = "ok"
    _good(p, 3)
    assert n.count(BACK) == NOTIFY_MAX_ATTEMPTS  # nothing new: that down never arrived


def test_down_notice_that_raises_is_bounded(tmp_path):
    p, n = _poller(tmp_path, "raise")
    _fail(p, 20)
    assert n.count(DOWN) == NOTIFY_MAX_ATTEMPTS


def test_null_notifier_never_retries(tmp_path, caplog):
    p, _ = _poller(tmp_path)

    class Counting(NullNotifier):
        sends = 0

        def send(self, *a, **k):
            Counting.sends += 1
            return super().send(*a, **k)

    p.notifier = Counting()
    _outage(p)
    _good(p, 5)
    _big(p, 5)
    assert Counting.sends == 3


# --- reply too large ----------------------------------------------------------


def test_too_large_every_tick_for_a_day_sends_one_notice(tmp_path):
    p, n = _poller(tmp_path)
    _big(p, 1440)
    assert n.titles() == [TOO_LARGE]
    _, _, message = n.calls[0]
    assert "After 3 polls like this in a row" in message
    assert "only for the time since shortly before the last such poll" in message
    assert "devices seen only in the time it skips are not recorded" in message
    assert "until a poll works: restart Kismet." in message
    assert "clear its device list" not in message
    assert n.priority_overrides == [4]


@pytest.mark.parametrize("mode", ["down", "raise"])
def test_too_large_notice_is_bounded(tmp_path, mode):
    p, n = _poller(tmp_path, mode)
    for tick in range(1, 11):
        _big(p)
        assert n.count(TOO_LARGE) == min(tick, NOTIFY_MAX_ATTEMPTS)


def test_too_large_delivered_late_is_sent_once(tmp_path):
    p, n = _poller(tmp_path, "down")
    _big(p, 2)
    n.mode = "ok"
    _big(p, 10)
    assert n.count(TOO_LARGE) == 3


def test_a_working_poll_ends_the_too_large_episode(tmp_path):
    p, n = _poller(tmp_path, "down")
    _big(p)
    n.mode = "ok"
    _good(p, 3)
    assert n.count(TOO_LARGE) == 1  # the waiting notice is dropped
    _big(p, 3)
    assert n.count(TOO_LARGE) == 2
    _good(p)
    _big(p, 3)
    assert n.count(TOO_LARGE) == 3


def test_other_failures_do_not_end_the_too_large_episode(tmp_path):
    p, n = _poller(tmp_path)
    _big(p)
    _outage(p)
    _big(p)
    assert n.titles() == [TOO_LARGE, DOWN]


def test_too_large_during_an_outage_is_not_a_recovery(tmp_path):
    p, n = _poller(tmp_path)
    _outage(p)
    _big(p, 5)
    assert n.titles() == [DOWN, TOO_LARGE]
    _fail(p, 10)
    assert n.titles() == [DOWN, TOO_LARGE]
    _good(p)
    assert n.titles() == [DOWN, TOO_LARGE, BACK]


def test_too_large_ticks_do_not_count_towards_unreachable(tmp_path):
    p, n = _poller(tmp_path)
    _big(p, 10)
    _fail(p, RUNTIME_KISMET_LOSS_THRESHOLD - 1)
    assert n.count(DOWN) == 0
    _fail(p)
    assert n.count(DOWN) == 1


def test_too_large_ticks_do_not_restart_the_count_of_failed_ticks(tmp_path):
    p, n = _poller(tmp_path)
    for _ in range(100):
        _big(p)
        _fail(p, 2)
    assert n.titles() == [TOO_LARGE, DOWN]


def test_waiting_recovery_waits_through_a_too_large_spell(tmp_path):
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = "down"
    _good(p)
    n.mode = "ok"
    _big(p, 5)
    assert n.count(BACK) == 1
    _good(p)
    assert n.count(BACK) == 2


def test_run_forever_sends_the_too_large_notice(tmp_path, monkeypatch):
    p, n = _poller(tmp_path)
    ticks = []

    def fake_poll(*a, **k):
        ticks.append(1)
        if len(ticks) <= 5:
            raise KismetReplyTooLarge(0)
        raise KeyboardInterrupt

    monkeypatch.setattr(poller_mod, "poll_once", fake_poll)
    monkeypatch.setattr(p, "_interruptible_sleep", lambda s: None)
    with pytest.raises(KeyboardInterrupt):
        p.run_forever()
    assert n.titles() == [TOO_LARGE]


# --- restart --------------------------------------------------------------------


def test_after_a_restart_each_condition_is_told_again(tmp_path):
    p, n = _poller(tmp_path)
    _outage(p)
    n.mode = "down"
    _good(p)  # recovery waiting
    p.db.close()
    p, n = _poller(tmp_path)
    _good(p, 3)
    assert n.titles() == []  # the waiting recovery is not kept
    _outage(p)
    _big(p)
    assert n.titles() == [DOWN, TOO_LARGE]
    p.db.close()
    p, n = _poller(tmp_path)
    _big(p, 3)
    assert n.titles() == [TOO_LARGE]


# --- allowlist failed to load ---------------------------------------------------


def _bad_allowlist_poller(tmp_path, monkeypatch, mode, on_tick=lambda t, path: None, ticks=10):
    """run_forever over a corrupt allowlist; ``mode`` is the notifier's from the start."""
    path = tmp_path / "allowlist.yaml"
    path.write_text("entries: [\n")
    n = Ntfy(mode)
    monkeypatch.setattr(poller_mod, "build_notifier", lambda cfg: n)
    p = Poller(_config(tmp_path, allowlist_path=str(path)))
    done = []

    def fake_poll(*a, **k):
        done.append(1)
        on_tick(len(done), path)
        if len(done) > ticks:
            raise KeyboardInterrupt
        return 0

    monkeypatch.setattr(poller_mod, "poll_once", fake_poll)
    monkeypatch.setattr(p, "_interruptible_sleep", lambda s: None)
    return p, n, done


def _run(p):
    with pytest.raises(KeyboardInterrupt):
        p.run_forever()


@pytest.mark.parametrize("mode", ["down", "raise"])
def test_allowlist_notice_gets_four_attempts_in_all(tmp_path, monkeypatch, mode):
    seen = []
    p, n, done = _bad_allowlist_poller(
        tmp_path, monkeypatch, mode, on_tick=lambda t, path: seen.append(n.count(ALLOWLIST))
    )
    assert n.count(ALLOWLIST) == 1  # sent at startup
    _run(p)
    assert len(done) == 11  # the loop went on
    assert seen[:5] == [1, 2, 3, 4, 4]  # one more attempt per tick
    assert n.count(ALLOWLIST) == NOTIFY_MAX_ATTEMPTS


def test_allowlist_notice_delivered_late_is_sent_once(tmp_path, monkeypatch):
    p, n, _ = _bad_allowlist_poller(
        tmp_path,
        monkeypatch,
        "down",
        on_tick=lambda t, path: t == 2 and setattr(n, "mode", "ok"),
    )
    _run(p)
    assert n.count(ALLOWLIST) == 3


def test_allowlist_notice_delivered_at_startup_is_not_repeated(tmp_path, monkeypatch):
    p, n, _ = _bad_allowlist_poller(tmp_path, monkeypatch, "ok")
    _run(p)
    assert n.count(ALLOWLIST) == 1


def test_allowlist_notice_stops_once_the_file_loads(tmp_path, monkeypatch):
    def fix(tick, path):
        if tick == 1:
            path.write_text("entries: []\n")

    p, n, _ = _bad_allowlist_poller(tmp_path, monkeypatch, "down", on_tick=fix)
    _run(p)
    # startup, then tick 1 (fixed during it); tick 2 reloads before any retry
    assert n.count(ALLOWLIST) == 2


def test_allowlist_notice_is_not_retried_once_told_to_stop(tmp_path, monkeypatch):
    p, n, done = _bad_allowlist_poller(
        tmp_path,
        monkeypatch,
        "down",
        on_tick=lambda t, path: t == 2 and p._on_signal(15, None),
    )
    p.run_forever()
    assert len(done) == 2
    assert n.count(ALLOWLIST) == 2  # startup and tick 1; none in the stopping tick


def test_allowlist_notice_goes_on_when_a_poll_raises(tmp_path, monkeypatch):
    def boom(tick, path):
        if tick <= 10:
            raise ValueError("poll broke")

    p, n, _ = _bad_allowlist_poller(tmp_path, monkeypatch, "down", on_tick=boom)
    _run(p)
    assert n.count(ALLOWLIST) == NOTIFY_MAX_ATTEMPTS


# --- shadow counts ----------------------------------------------------------------


def _count_hits(path: str, what: str) -> None:
    from lynceus.db import Database

    db = Database(path)
    hit = SimpleNamespace(rule_name="s")
    obs = SimpleNamespace(**{f: None for f in poller_mod._SHADOW_DENOMINATOR_FIELDS})
    obs.ssid = "net"
    try:
        for _ in range(1000):
            if what == "hits":
                poller_mod._record_shadow_hits(db, [hit], 1_700_000_000)
            else:
                poller_mod._record_shadow_field_presence(db, obs, 1_700_000_000)
    finally:
        db.close()


@pytest.mark.parametrize(
    ("what", "key"), [("hits", "shadow:s"), ("seen", "shadow_seen:ssid")]
)
def test_two_processes_lose_no_shadow_count(tmp_path, what, key):
    from lynceus.db import Database

    path = str(tmp_path / "s.db")
    Database(path).close()
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_count_hits, args=(path, what)) for _ in range(2)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(120)
    assert [proc.exitcode for proc in procs] == [0, 0]
    db = Database(path)
    assert db.get_state(key) == "2000"
    db.close()


def test_shadow_hit_log_gives_the_total_and_junk_counts_as_zero(tmp_path, caplog):
    from lynceus.db import Database

    db = Database(str(tmp_path / "s.db"))
    db.set_state("shadow:s", "junk")
    caplog.set_level(logging.INFO, logger="lynceus.poller")
    hit = SimpleNamespace(rule_name="s")
    poller_mod._record_shadow_hits(db, [hit, hit], 1_700_000_000)
    poller_mod._record_shadow_hits(db, [hit], 1_700_000_100)
    assert db.get_state("shadow:s") == "3"
    assert "(cumulative 2 since 1700000000)" in caplog.text
    assert "(cumulative 3 since 1700000000)" in caplog.text
    db.close()
