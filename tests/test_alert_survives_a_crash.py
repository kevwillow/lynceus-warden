"""A process that dies, or loses a lock, between two writes ends after a restart
with one alert, its evidence and a push.

Each "process" is a real child running ``Poller.run_once`` over a fixture. The
failure happens at a fixed point (a patched method), not at a random time:

    device           just after the device row is written
    alert            just after the alert row is written
    evidence         just after the alert and its evidence, before the send
    evidence_insert  inside the alert's transaction, at the evidence insert
    marker           after the alerts were sent, before the marker is removed
    commit:N         just before the Nth COMMIT of one tick
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

MAC = "ac:de:48:11:22:33"
MAC2 = "ac:de:48:11:22:01"
MAC3 = "ac:de:48:11:22:02"
EXIT_KILLED = 42


# --- the child process -------------------------------------------------------


def _config(tmp: Path, window: int):
    from lynceus.config import Config

    return Config(
        db_path=str(tmp / "lynceus.db"),
        kismet_fixture_path=str(tmp / "kismet.json"),
        rules_path=str(tmp / "rules.yaml"),
        alert_dedup_window_seconds=window,
    )


def _recorder(path: Path):
    from lynceus.notify import Notifier

    class _Recorder(Notifier):
        def send(self, severity, title, message, priority_override=None) -> bool:
            with path.open("a", encoding="utf-8") as fh:
                fh.write(message.replace("\n", " ") + "\n")
            return True

    return _Recorder()


def _hold_lock(db_path: str, seconds: float) -> None:
    """A second process takes the write lock; return once it holds it."""
    code = (
        "import sqlite3, sys, time\n"
        "c = sqlite3.connect(sys.argv[1], isolation_level=None)\n"
        "c.execute('BEGIN IMMEDIATE')\n"
        "print('locked', flush=True)\n"
        "time.sleep(float(sys.argv[2]))\n"
        "c.execute('ROLLBACK')\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", code, db_path, str(seconds)], stdout=subprocess.PIPE, text=True
    )
    assert proc.stdout.readline().strip() == "locked"


def _count_commits(die_at: int) -> list[bool]:
    """Die just before the ``die_at``-th COMMIT once the returned list is armed.
    Call before any Database is opened."""
    armed: list[bool] = []
    seen: list[str] = []
    real_connect = sqlite3.connect

    def trace(sql: str) -> None:
        if armed and sql.lstrip().upper().startswith("COMMIT"):
            seen.append(sql)
            if len(seen) == die_at:
                os._exit(EXIT_KILLED)

    def connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.set_trace_callback(trace)
        return conn

    sqlite3.connect = connect
    return armed


def _child(tmp: Path, point: str, mode: str, window: int, offset: int) -> None:
    from lynceus import poller as poller_mod
    from lynceus.db import Database

    if offset:
        real_time = time.time
        time.time = lambda: real_time() + offset

    fired = []

    def fail() -> None:
        if fired:
            return
        fired.append(True)
        if mode == "kill":
            os._exit(EXIT_KILLED)
        if mode == "raise":
            raise sqlite3.OperationalError("injected")
        _hold_lock(str(tmp / "lynceus.db"), 6.0)

    def after(owner, name, when=lambda result: True) -> None:
        real = getattr(owner, name)

        def patched(*args, **kwargs):
            result = real(*args, **kwargs)
            if when(result):
                fail()
            return result

        setattr(owner, name, patched)

    if point == "device":
        after(Database, "upsert_device")
    elif point == "alert":
        after(Database, "add_alert", lambda r: r is not None)
        after(Database, "add_alert_if_none_since", lambda r: r is not None)
    elif point == "evidence":
        after(poller_mod, "build_type_suffix")
    elif point == "evidence_insert":
        from lynceus import db as db_mod

        db_mod.insert_evidence_row = lambda *args, **kwargs: fail()
    elif point == "marker":
        real_delete = Database.delete_state

        def delete_state(self, key):
            if key.startswith("first_seen_owed:"):
                fail()
            real_delete(self, key)

        Database.delete_state = delete_state

    armed = None
    if point.startswith("commit:"):
        armed = _count_commits(int(point.split(":")[1]))

    poller = poller_mod.Poller(_config(tmp, window))
    poller.notifier = _recorder(tmp / "pushes.txt")
    if armed is not None:
        armed.append(True)
        poller.run_once()
        return
    # Two ticks: a failure that raises is retried by the next one.
    poller_mod.Poller.run_once(_Reopen(poller))


class _Reopen:
    """``run_once`` closes the database, so run two ticks before the close."""

    def __init__(self, poller) -> None:
        self._poller = poller
        real_close = poller.db.close
        ticks = []

        def close() -> None:
            if not ticks:
                ticks.append(True)
                poller.run_once()
            else:
                real_close()

        poller.db.close = close

    def __getattr__(self, name):
        return getattr(self._poller, name)


# --- the parent side ---------------------------------------------------------


def _write_inputs(
    tmp: Path, macs=(MAC,), rules=("first seen",), rule_type="new_non_randomized_device"
) -> None:
    now = int(time.time())
    records = [
        {
            "kismet.device.base.macaddr": mac,
            "kismet.device.base.type": "Wi-Fi AP",
            "kismet.device.base.first_time": now - 5,
            "kismet.device.base.last_time": now - 1,
            "kismet.device.base.signal": {"kismet.common.signal.last_signal": -40},
        }
        for mac in macs
    ]
    (tmp / "kismet.json").write_text(json.dumps(records), encoding="utf-8")
    text = "rules:\n" + "".join(
        f"  - name: {name}\n    rule_type: {rule_type}\n    severity: low\n"
        for name in rules
    )
    (tmp / "rules.yaml").write_text(text, encoding="utf-8")


def _run(tmp: Path, point="none", mode="kill", window=3600, offset=0) -> int:
    proc = subprocess.run(
        [sys.executable, __file__, str(tmp), point, mode, str(window), str(offset)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode in (0, EXIT_KILLED), proc.stderr
    return proc.returncode


def _query(tmp: Path, sql: str):
    conn = sqlite3.connect(tmp / "lynceus.db")
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def _attempts(tmp: Path, alert_id: int) -> int:
    return _query(tmp, f"SELECT notify_attempts FROM alerts WHERE id = {int(alert_id)}")[0][0]


def _pushes(tmp: Path) -> list[str]:
    path = tmp / "pushes.txt"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def _markers(db) -> list[tuple[str, str]]:
    return db.list_state_prefix("first_seen_owed:")


def _assert_one_of_each(tmp: Path) -> None:
    got = {
        "alerts": _query(tmp, "SELECT COUNT(*) FROM alerts")[0][0],
        "pushes": len(_pushes(tmp)),
        "evidence": _query(tmp, "SELECT COUNT(*) FROM evidence_snapshots")[0][0],
        "markers": _query(
            tmp, "SELECT COUNT(*) FROM poller_state WHERE key LIKE 'first_seen_owed:%'"
        )[0][0],
    }
    assert got == {"alerts": 1, "pushes": 1, "evidence": 1, "markers": 0}


# --- (1) kill, (3) two hours later and with no dedup window ------------------


@pytest.mark.parametrize(
    ("window", "offset"),
    [(3600, 0), (3600, 7200), (0, 0)],
    ids=["restart", "two-hours-later", "no-dedup-window"],
)
@pytest.mark.parametrize("point", ["device", "alert", "evidence", "evidence_insert"])
def test_killed_between_two_writes(tmp_path, point, window, offset):
    _write_inputs(tmp_path)
    assert _run(tmp_path, point, "kill", window) == EXIT_KILLED
    _run(tmp_path, window=window, offset=offset)
    _assert_one_of_each(tmp_path)


# --- (2) an exception, and a lock held by a second process -------------------


@pytest.mark.parametrize("point", ["device", "alert", "evidence"])
def test_raised_between_two_writes(tmp_path, point):
    _write_inputs(tmp_path)
    _run(tmp_path, point, "raise")
    _assert_one_of_each(tmp_path)


# No "evidence" point here: a lock taken after the evidence only delays the claim.
@pytest.mark.parametrize("point", ["device", "alert"])
def test_locked_for_six_seconds_between_two_writes(tmp_path, point):
    _write_inputs(tmp_path)
    _run(tmp_path, point, "lock")
    _assert_one_of_each(tmp_path)


# --- (6) two first-seen rules ------------------------------------------------


def test_two_first_seen_rules_each_fire_once_across_a_kill(tmp_path):
    _write_inputs(tmp_path, rules=("first seen a", "first seen b"))
    assert _run(tmp_path, "alert", "kill") == EXIT_KILLED
    _run(tmp_path)
    rows = _query(tmp_path, "SELECT rule_name FROM alerts ORDER BY rule_name")
    assert rows == [("first seen a",), ("first seen b",)]
    assert len(_pushes(tmp_path)) == 2


# --- every commit in the tick ------------------------------------------------


def test_killed_before_every_commit_of_a_tick(tmp_path):
    """The marker must be in the device row's own transaction, and nothing else
    between two commits may lose the alert. One exception is allowed: a kill
    after the send and before its stamp pushes twice."""
    sent_but_unstamped = []
    for n in range(1, 40):
        tmp = tmp_path / str(n)
        tmp.mkdir()
        _write_inputs(tmp)
        if _run(tmp, f"commit:{n}") != EXIT_KILLED:
            break
        unstamped = bool(_pushes(tmp)) and _query(
            tmp, "SELECT COUNT(*) FROM alerts WHERE notified_at IS NULL"
        )[0][0]
        if unstamped:
            sent_but_unstamped.append(n)
        _run(tmp)
        got = (
            _query(tmp, "SELECT COUNT(*) FROM alerts")[0][0],
            len(_pushes(tmp)),
            _query(tmp, "SELECT COUNT(*) FROM evidence_snapshots")[0][0],
            _query(tmp, "SELECT COUNT(*) FROM poller_state WHERE key LIKE 'first_seen_%'")[0][0],
        )
        assert got == (1, 2 if unstamped else 1, 1, 0), f"killed before commit {n}"
    else:
        pytest.fail("the tick never completed")
    assert n > 5, "the commit hook did not fire"
    assert len(sent_but_unstamped) == 1


# --- a watchlist rule keeps its own window -----------------------------------


def test_watchlist_alert_is_pushed_when_an_owed_device_returns_days_later(tmp_path):
    from lynceus.db import Database

    _write_inputs(tmp_path, rules=("watched",), rule_type="watchlist_mac")
    db = Database(str(tmp_path / "lynceus.db"))
    db.add_watchlist(pattern=MAC, pattern_type="mac", severity="high", description="tracker")
    db.close()
    assert _run(tmp_path, "marker", "kill") == EXIT_KILLED
    assert len(_pushes(tmp_path)) == 1
    _run(tmp_path, offset=3 * 86400)
    assert len(_pushes(tmp_path)) == 2


# --- two passes on one address in one process --------------------------------


def _pass(poller, db, obs, now: int, notifier) -> None:
    from lynceus.allowlist import Allowlist
    from lynceus.poller import process_observation

    process_observation(
        obs, db, poller.config, now,
        effective_location_id="home", effective_location_label="Home",
        ensured_locations=set(), processed_counter=[0], admitted_counter=[0],
        ruleset=poller.ruleset, clock_trusted=True, allowlist=Allowlist(),
        notifier=notifier,
    )


@pytest.mark.parametrize("window", [3600, 0])
def test_a_second_thread_during_the_first_send_does_not_push_again(tmp_path, monkeypatch, window):
    """The BLE bridge handles the address right after the poll loop's claim."""
    from lynceus.db import Database
    from lynceus.poller import _NEW_IN_FLIGHT, Poller

    _write_inputs(tmp_path)
    poller = Poller(_config(tmp_path, window))
    obs = poller.client.get_devices_since(0)[0]
    now = int(time.time())
    sent = _recorder(tmp_path / "pushes.txt")
    real_claim = poller.db.record_alert_notify_attempt
    errors: list[BaseException] = []
    held: list[bool] = []

    def other_thread() -> None:
        db = Database(str(tmp_path / "lynceus.db"))
        try:
            _pass(poller, db, obs, now, sent)
        except BaseException as exc:
            errors.append(exc)
        finally:
            db.close()

    def claim_then_other_thread(alert_id, **kwargs):
        result = real_claim(alert_id, **kwargs)
        thread = threading.Thread(target=other_thread)
        thread.start()
        thread.join(timeout=30)
        assert not thread.is_alive()
        # Recorded, not asserted: a raise here is caught and the send goes on.
        held.append(_NEW_IN_FLIGHT.get(MAC) == threading.get_ident())
        return result

    monkeypatch.setattr(poller.db, "record_alert_notify_attempt", claim_then_other_thread)
    try:
        _pass(poller, poller.db, obs, now, sent)
    finally:
        poller.db.close()
    assert errors == []
    assert held == [True], "the second thread freed an address it did not take"
    assert len(_pushes(tmp_path)) == 1


def test_a_pass_that_raised_leaves_the_address_to_the_next_pass(tmp_path, monkeypatch):
    from lynceus.db import Database
    from lynceus.poller import Poller

    _write_inputs(tmp_path)
    poller = Poller(_config(tmp_path, 3600))
    obs = poller.client.get_devices_since(0)[0]
    now = int(time.time())
    sent = _recorder(tmp_path / "pushes.txt")

    def boom(**kwargs):
        raise sqlite3.OperationalError("injected")

    try:
        with monkeypatch.context() as m:
            m.setattr(poller.db, "add_alert_if_none_since", boom)
            with pytest.raises(RuntimeError):
                _pass(poller, poller.db, obs, now, sent)
    finally:
        poller.db.close()

    # From another thread: the thread that held the address would not notice.
    def next_pass() -> None:
        db = Database(str(tmp_path / "lynceus.db"))
        try:
            _pass(poller, db, obs, now + 60, sent)
        finally:
            db.close()

    thread = threading.Thread(target=next_pass)
    thread.start()
    thread.join(timeout=30)
    assert len(_pushes(tmp_path)) == 1


# --- (4) and (5): who may send a row with no attempts ------------------------


def _leftover_alert(db, mac: str, ts: int) -> int:
    db.upsert_device(mac, "wifi", None, 0, ts)
    return db.add_alert(ts=ts, rule_name="first seen", mac=mac, message=mac, severity="low")


def test_sweep_takes_a_leftover_row_and_not_a_live_one(tmp_path):
    from lynceus.db import Database
    from lynceus.poller import Poller, retry_undelivered_alerts

    _write_inputs(tmp_path)
    now = int(time.time())
    db = Database(str(tmp_path / "lynceus.db"))
    _leftover_alert(db, MAC, now - 600)
    db.close()

    poller = Poller(_config(tmp_path, 3600))
    try:
        # Written by this process after it started; ts is the start of a slow tick.
        live = _leftover_alert(poller.db, MAC2, now - 600)
        sent = _recorder(tmp_path / "pushes.txt")
        assert retry_undelivered_alerts(poller.db, sent, now_ts=now) == 1
        assert _pushes(tmp_path)[0].startswith(MAC)
        assert _attempts(tmp_path, live) == 0
    finally:
        poller.db.close()


def test_second_poller_between_alert_row_and_claim_gives_one_push(tmp_path, monkeypatch):
    from lynceus.allowlist import Allowlist
    from lynceus.poller import Poller, process_observation, retry_undelivered_alerts

    _write_inputs(tmp_path)
    first = Poller(_config(tmp_path, 3600))
    obs = first.client.get_devices_since(0)[0]
    now = int(time.time())
    first_sent = _recorder(tmp_path / "first.txt")
    second_sent = tmp_path / "second.txt"
    real_claim = first.db.record_alert_notify_attempt

    def claim_after_the_second_poller(alert_id, **kwargs):
        # A second poller is another process, with its own list of sends.
        monkeypatch.setattr("lynceus.poller._SENDING", set())
        second = Poller(_config(tmp_path, 3600))
        try:
            retry_undelivered_alerts(second.db, _recorder(second_sent), now_ts=now + 60)
        finally:
            second.db.close()
        return real_claim(alert_id, **kwargs)

    monkeypatch.setattr(first.db, "record_alert_notify_attempt", claim_after_the_second_poller)
    try:
        process_observation(
            obs, first.db, first.config, now,
            effective_location_id="home", effective_location_label="Home",
            ensured_locations=set(), processed_counter=[0], admitted_counter=[0],
            ruleset=first.ruleset, clock_trusted=True, allowlist=Allowlist(),
            notifier=first_sent,
        )
    finally:
        first.db.close()
    assert len(second_sent.read_text(encoding="utf-8").splitlines()) == 1
    assert not (tmp_path / "first.txt").exists()


# --- (b) a claim that could not be written -----------------------------------


@pytest.mark.parametrize("how", ["returns False", "raises"])
def test_failed_send_is_counted_when_the_claim_could_not_be(tmp_path, monkeypatch, how):
    from lynceus.allowlist import Allowlist
    from lynceus.notify import Notifier
    from lynceus.poller import Poller, process_observation

    class _Down(Notifier):
        def send(self, severity, title, message, priority_override=None) -> bool:
            if how == "raises":
                raise OSError("down")
            return False

    _write_inputs(tmp_path)
    poller = Poller(_config(tmp_path, 3600))
    real_claim = poller.db.record_alert_notify_attempt
    calls = []

    def locked_once(alert_id, **kwargs):
        calls.append(alert_id)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database is locked")
        return real_claim(alert_id, **kwargs)

    monkeypatch.setattr(poller.db, "record_alert_notify_attempt", locked_once)
    try:
        process_observation(
            poller.client.get_devices_since(0)[0], poller.db, poller.config, int(time.time()),
            effective_location_id="home", effective_location_label="Home",
            ensured_locations=set(), processed_counter=[0], admitted_counter=[0],
            ruleset=poller.ruleset, clock_trusted=True, allowlist=Allowlist(),
            notifier=_Down(),
        )
        assert _attempts(tmp_path, calls[0]) == 1
    finally:
        poller.db.close()


# --- (c) evidence never costs the alert --------------------------------------


def test_evidence_insert_failure_still_saves_and_pushes_the_alert(tmp_path):
    _write_inputs(tmp_path)
    from lynceus.db import Database

    db = Database(str(tmp_path / "lynceus.db"))
    with db.transaction() as conn:
        conn.execute(
            "CREATE TRIGGER no_evidence BEFORE INSERT ON evidence_snapshots "
            "BEGIN SELECT RAISE(ABORT, 'no'); END"
        )
    db.close()
    _run(tmp_path)
    assert _query(tmp_path, "SELECT COUNT(*) FROM alerts")[0][0] == 1
    assert len(_pushes(tmp_path)) == 1


# --- (7) no marker is left behind --------------------------------------------


def test_no_marker_is_left_after_a_clean_tick(tmp_path, monkeypatch):
    """One device on each return path: allowlist snooze, watchful snooze, the end
    (with its rule type snoozed)."""
    from lynceus.allowlist import Allowlist, AllowlistEntry
    from lynceus.poller import Poller

    _write_inputs(tmp_path, macs=(MAC, MAC2, MAC3))
    poller = Poller(_config(tmp_path, 3600))
    now = int(time.time())
    poller.allowlist = Allowlist(
        entries=[AllowlistEntry(pattern=MAC, pattern_type="mac", expires_at=now + 3600)]
    )
    with poller.db.transaction() as conn:  # watched before the device row exists
        conn.execute(
            "INSERT INTO watchful_recurrence(mac, created_at, first_seen_at, last_seen_at) "
            "VALUES (?, ?, ?, ?)",
            (MAC2, now, now, now),
        )
    poller.db.add_rule_type_snooze("new_non_randomized_device", 3600, now)
    poller.notifier = _recorder(tmp_path / "pushes.txt")

    seen: list[int] = []
    real_sighting = poller.db.insert_sighting

    def sighting(*args, **kwargs):
        seen.append(len(_markers(poller.db)))
        return real_sighting(*args, **kwargs)

    monkeypatch.setattr(poller.db, "insert_sighting", sighting)
    real_close = poller.db.close
    monkeypatch.setattr(poller.db, "close", lambda: None)
    try:
        assert poller.run_once() == 3
        assert seen == [1, 1, 1], "each new device is marked while it is processed"
        assert _markers(poller.db) == []
    finally:
        real_close()


if __name__ == "__main__":
    _child(Path(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]))
