"""A locked database or a hanging ntfy at stop time does not lose a device the
BLE bridge already heard.

The lock is held by a second process, the ntfy server is a real socket that
never answers, and time is real.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from lynceus import poller as poller_mod
from lynceus.allowlist import Allowlist
from lynceus.bridges import ble
from lynceus.bridges.ble import BleBridge
from lynceus.config import Config
from lynceus.db import Database
from lynceus.notify import DEFAULT_TIMEOUT, NtfyNotifier, RecordingNotifier
from lynceus.rules import Rule, Ruleset

MACS = [f"02:00:00:00:00:{n:02x}" for n in range(1, 7)]


def _bridge(tmp_path, notifier=None, flush_interval=60.0):
    path = str(tmp_path / "lynceus.db")
    config = Config(db_path=path)
    bridge = BleBridge(
        db=Database(path),
        config=config,
        ruleset=Ruleset(
            rules=[Rule(name="first seen", rule_type="new_non_randomized_device", severity="low")]
        ),
        allowlist_provider=Allowlist,
        notifier=notifier if notifier is not None else RecordingNotifier(),
        severity_overrides=None,
        location_id=config.location_id,
        location_label=config.location_label,
        adapter="hci0",
        flush_interval=flush_interval,
    )
    bridge._ensure_startup_location()
    return bridge


def _hear(bridge, mac, rssi=-50):
    bridge._record_advert(
        mac_raw=mac,
        rssi=rssi,
        manufacturer_data={},
        service_uuids=(),
        service_data={},
        address_type="public",
    )


def _query(tmp_path, sql):
    conn = sqlite3.connect(tmp_path / "lynceus.db")
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


def _devices(tmp_path):
    return sorted(r[0] for r in _query(tmp_path, "SELECT mac FROM devices"))


def _alert_macs(tmp_path):
    return sorted(r[0] for r in _query(tmp_path, "SELECT mac FROM alerts"))


def _flush(bridge):
    return bridge._flush(int(time.time()))


def _hold_lock(tmp_path, seconds):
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
        [sys.executable, "-c", code, str(tmp_path / "lynceus.db"), str(seconds)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout.readline().strip() == "locked"
    return proc


def _fail_for(monkeypatch, bridge, *macs):
    """Storing these devices always fails."""
    real = bridge.db.upsert_device

    def upsert(**kwargs):
        if kwargs["mac"] in macs:
            raise ValueError("cannot store this one")
        return real(**kwargs)

    monkeypatch.setattr(bridge.db, "upsert_device", upsert)


def _errors(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]


# --- a locked database -------------------------------------------------------


def test_a_six_second_lock_loses_no_device(tmp_path):
    bridge = _bridge(tmp_path)
    for mac in MACS:
        _hear(bridge, mac)
    holder = _hold_lock(tmp_path, 6.0)

    started = time.monotonic()
    assert _flush(bridge) == 0
    # One wait for the lock, not one per device.
    assert time.monotonic() - started < 8.0
    assert list(bridge._buffer) == MACS

    assert _flush(bridge) == len(MACS)
    holder.wait(timeout=10)
    assert _devices(tmp_path) == MACS
    assert _alert_macs(tmp_path) == MACS
    assert len(bridge.notifier.calls) == len(MACS)
    assert bridge._buffer == {}
    bridge.db.close()


def test_a_lock_after_the_device_write_still_gives_the_first_seen_alert_once(
    tmp_path, monkeypatch
):
    bridge = _bridge(tmp_path)
    _hear(bridge, MACS[0])
    real = bridge.db.upsert_device
    holders = []

    def upsert_then_lock(**kwargs):
        real(**kwargs)
        if not holders:
            holders.append(_hold_lock(tmp_path, 6.0))

    monkeypatch.setattr(bridge.db, "upsert_device", upsert_then_lock)

    assert _flush(bridge) == 0
    assert _devices(tmp_path) == [MACS[0]] and _alert_macs(tmp_path) == []
    assert _flush(bridge) == 1
    holders[0].wait(timeout=10)
    _hear(bridge, MACS[0])
    _flush(bridge)

    assert _alert_macs(tmp_path) == [MACS[0]]
    assert len(bridge.notifier.calls) == 1
    bridge.db.close()


def test_a_lock_at_the_alert_write_also_holds_the_rest_of_the_window(tmp_path, monkeypatch):
    """That failure reaches the bridge wrapped in another exception."""
    bridge = _bridge(tmp_path)
    _hear(bridge, MACS[0])
    _hear(bridge, MACS[1])
    real = bridge.db.add_alert_if_none_since
    holders = []

    def lock_then_add(**kwargs):
        if not holders:
            holders.append(_hold_lock(tmp_path, 6.0))
        return real(**kwargs)

    monkeypatch.setattr(bridge.db, "add_alert_if_none_since", lock_then_add)

    assert _flush(bridge) == 0
    assert list(bridge._buffer) == MACS[:2]
    assert (bridge._buffer[MACS[0]].tries, bridge._buffer[MACS[1]].tries) == (0, 0)
    assert _devices(tmp_path) == [MACS[0]]
    assert _flush(bridge) == 2
    holders[0].wait(timeout=10)
    assert _alert_macs(tmp_path) == MACS[:2]
    bridge.db.close()


def test_a_device_behind_a_lock_of_eight_windows_is_still_stored(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(ble, "MAX_BUFFERED_ADDRESSES", 3)
    bridge = _bridge(tmp_path)
    # The same lock, with a shorter wait in each window.
    bridge.db._conn.execute("PRAGMA busy_timeout = 100")
    for mac in MACS[:3]:
        _hear(bridge, mac)
    holder = _hold_lock(tmp_path, 60.0)

    for _ in range(8):
        assert _flush(bridge) == 0
        _hear(bridge, MACS[3])  # past the cap
        assert list(bridge._buffer) == MACS[:3]
    assert _errors(caplog) == []
    holder.kill()
    holder.wait(timeout=10)

    assert _flush(bridge) == 3
    assert _devices(tmp_path) == MACS[:3]
    bridge.db.close()


@pytest.mark.parametrize("text", ["database is busy", "database table is locked"])
def test_the_other_lock_messages_also_hold_the_rest_of_the_window(tmp_path, monkeypatch, text):
    bridge = _bridge(tmp_path)
    _hear(bridge, MACS[0])
    _hear(bridge, MACS[1])

    def upsert(**kwargs):
        raise sqlite3.OperationalError(text)

    monkeypatch.setattr(bridge.db, "upsert_device", upsert)
    _flush(bridge)

    assert [entry.tries for entry in bridge._buffer.values()] == [0, 0]
    assert _devices(tmp_path) == []
    bridge.db.close()


def test_a_rule_named_like_a_lock_does_not_make_an_error_a_lock(tmp_path, monkeypatch, caplog):
    """The wrapped alert error carries the rule name."""
    bridge = _bridge(tmp_path)
    bridge.ruleset = Ruleset(
        rules=[
            Rule(name="blocked devices", rule_type="new_non_randomized_device", severity="low")
        ]
    )
    _hear(bridge, MACS[0])
    real = bridge.db.add_alert_if_none_since

    def add(**kwargs):
        if kwargs["mac"] == MACS[0]:
            raise sqlite3.OperationalError("disk I/O error")
        return real(**kwargs)

    monkeypatch.setattr(bridge.db, "add_alert_if_none_since", add)
    _flush(bridge)
    _hear(bridge, MACS[1])
    _flush(bridge)
    _flush(bridge)

    assert bridge._buffer == {}
    assert len(_errors(caplog)) == 1 and "lost 1 device(s)" in _errors(caplog)[0]
    assert _alert_macs(tmp_path) == [MACS[1]]
    bridge.db.close()


# --- an entry that keeps failing ---------------------------------------------


def test_an_entry_that_always_fails_is_dropped_after_three_windows(tmp_path, monkeypatch, caplog):
    bridge = _bridge(tmp_path)
    _fail_for(monkeypatch, bridge, MACS[0])
    _hear(bridge, MACS[0])
    _hear(bridge, MACS[1])

    assert _flush(bridge) == 1, "one bad entry must not hold the others back"
    assert list(bridge._buffer) == [MACS[0]]
    assert _flush(bridge) == 0
    assert list(bridge._buffer) == [MACS[0]]
    assert _errors(caplog) == []

    assert _flush(bridge) == 0
    assert bridge._buffer == {}
    assert len(_errors(caplog)) == 1 and "lost 1 device(s)" in _errors(caplog)[0]
    assert _devices(tmp_path) == [MACS[1]]
    bridge.db.close()


def test_entries_put_back_merge_new_adverts_and_count_towards_the_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(ble, "MAX_BUFFERED_ADDRESSES", 3)
    bridge = _bridge(tmp_path)
    _fail_for(monkeypatch, bridge, MACS[0])
    _hear(bridge, MACS[0], rssi=-70)
    first_seen = bridge._buffer[MACS[0]].first_seen
    _flush(bridge)
    assert list(bridge._buffer) == [MACS[0]]

    for mac in MACS[1:]:
        _hear(bridge, mac)
    assert len(bridge._buffer) == 3
    _hear(bridge, MACS[0], rssi=-40)
    entry = bridge._buffer[MACS[0]]
    assert (entry.rssi, entry.first_seen, entry.tries) == (-40, first_seen, 1)

    monkeypatch.undo()
    _flush(bridge)
    _hear(bridge, MACS[0])
    assert bridge._buffer[MACS[0]].tries == 0, "a stored entry starts a new count"
    bridge.db.close()


# --- stopping ----------------------------------------------------------------


def test_the_final_flush_says_how_many_devices_it_lost(tmp_path, monkeypatch, caplog):
    bridge = _bridge(tmp_path)
    _fail_for(monkeypatch, bridge, MACS[0], MACS[1])
    for mac in MACS[:3]:
        _hear(bridge, mac)

    bridge.stop()
    asyncio.run(bridge.run())

    assert len(_errors(caplog)) == 1 and "lost 2 device(s)" in _errors(caplog)[0]
    assert _devices(tmp_path) == [MACS[2]]


def test_the_final_flush_still_tries_the_devices_after_a_lock(tmp_path, caplog):
    bridge = _bridge(tmp_path)
    for mac in MACS:
        _hear(bridge, mac)
    holder = _hold_lock(tmp_path, 6.0)

    bridge.stop()
    asyncio.run(bridge.run())
    holder.wait(timeout=10)

    assert _devices(tmp_path) == MACS[1:]
    assert len(_errors(caplog)) == 1 and "lost 1 device(s)" in _errors(caplog)[0]


@pytest.fixture
def ntfy():
    """A server that takes each publish after ``delay[0]`` seconds. Yields its
    URL, the delay and the messages it took."""
    delay, taken = [0.0], []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            time.sleep(delay[0])
            taken.append(body.decode())
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}", delay, taken
    server.shutdown()
    server.server_close()


def _stop_with_a_full_window(tmp_path, url):
    """Six devices buffered, then the shutdown flush."""
    bridge = _bridge(tmp_path, NtfyNotifier(url, "test-topic"))
    for mac in MACS:
        _hear(bridge, mac)
    bridge.stop()
    asyncio.run(bridge.run())


def test_a_stop_with_a_healthy_ntfy_pushes_the_whole_last_window(tmp_path, ntfy):
    url, _, taken = ntfy
    _stop_with_a_full_window(tmp_path, url)

    assert len(taken) == 6
    assert _restart_and_sweep(tmp_path) == (0, 0, [])


def test_a_stop_with_a_slow_ntfy_leaves_the_rest_for_the_sweep(tmp_path, ntfy):
    url, delay, taken = ntfy
    delay[0] = 1.0
    started = time.monotonic()
    _stop_with_a_full_window(tmp_path, url)

    # Sends start at about 0, 1 and 2 s. None starts after 3 s.
    assert 2 <= len(taken) <= 3
    assert time.monotonic() - started < 6
    first, second, later = _restart_and_sweep(tmp_path)
    assert (first, second) == (6 - len(taken), 0)
    pushed = taken + [message for _, _, message in later]
    assert len({m.split(" (delayed")[0] for m in pushed}) == len(pushed) == 6


def test_a_second_stop_does_not_move_the_grace(tmp_path):
    bridge = _bridge(tmp_path)
    _hear(bridge, MACS[0])
    bridge.stop()
    time.sleep(2.0)
    bridge.stop()
    time.sleep(1.2)
    asyncio.run(bridge.run())

    assert bridge.notifier.calls == []


def test_the_grace_does_not_follow_the_wall_clock(tmp_path, monkeypatch):
    bridge = _bridge(tmp_path)
    _hear(bridge, MACS[0])
    bridge.stop()
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 3600)
    asyncio.run(bridge.run())

    assert len(bridge.notifier.calls) == 1


class _FakeScanner:
    async def start(self):
        pass

    async def stop(self):
        pass


@pytest.fixture
def hanging_ntfy():
    """A server that takes a request and never answers. Yields its URL and the
    list of connections it has taken."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(32)
    taken = []

    def accept():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            taken.append(conn)

    threading.Thread(target=accept, daemon=True).start()
    yield f"http://127.0.0.1:{server.getsockname()[1]}", taken
    server.close()
    for conn in taken:
        conn.close()


def _restart_and_sweep(tmp_path):
    """What a new process does: note the leftover rows, then sweep."""
    db = Database(str(tmp_path / "lynceus.db"))
    db.mark_leftover_alerts()
    notifier = RecordingNotifier()
    now = int(time.time()) + 60
    first = poller_mod.retry_undelivered_alerts(db, notifier, now_ts=now)
    second = poller_mod.retry_undelivered_alerts(db, notifier, now_ts=now + 60)
    db.close()
    return first, second, notifier.calls


def test_stopping_with_a_hanging_ntfy_stores_all_six_and_pushes_them_after_a_restart(
    tmp_path, monkeypatch, hanging_ntfy
):
    url, requests = hanging_ntfy
    monkeypatch.setattr(ble, "_BLEAK_IMPORT_ERROR", None)
    bridge = _bridge(tmp_path, NtfyNotifier(url, "test-topic"), flush_interval=0.2)
    bridge._make_scanner = _FakeScanner
    for mac in MACS:
        _hear(bridge, mac)
    thread = threading.Thread(target=lambda: asyncio.run(bridge.run()), daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not requests and time.monotonic() < deadline:
        time.sleep(0.01)
    assert requests, "the first push never started"

    # The poller's own stop, with its own join timeout.
    started = time.monotonic()
    poller_mod.Poller._stop_ble_bridge(None, bridge, thread)
    elapsed = time.monotonic() - started
    print(f"send already running at stop: stopped after {elapsed:.2f}s")

    assert not thread.is_alive()
    assert elapsed < 13
    assert len(requests) == 1, "ntfy was called again after the grace"
    assert _devices(tmp_path) == MACS
    assert _query(tmp_path, "SELECT notify_attempts, notified_at FROM alerts") == [(1, None)] * 6
    first, second, calls = _restart_and_sweep(tmp_path)
    assert (first, second, len(calls)) == (6, 0, 6)


def test_a_send_that_starts_late_in_the_grace_still_ends_inside_the_join(tmp_path, hanging_ntfy):
    url, requests = hanging_ntfy
    bridge = _bridge(tmp_path, NtfyNotifier(url, "test-topic"))
    for mac in MACS:
        _hear(bridge, mac)

    started = time.monotonic()
    bridge.stop()
    # Not 2.9: a slow machine could then start the send after the grace.
    time.sleep(2.7)
    thread = threading.Thread(target=lambda: asyncio.run(bridge.run()), daemon=True)
    thread.start()
    thread.join(timeout=poller_mod.BLE_BRIDGE_JOIN_TIMEOUT_SECONDS)
    elapsed = time.monotonic() - started
    print(f"send started late in the grace: stopped after {elapsed:.2f}s")

    assert not thread.is_alive()
    assert 12 < elapsed < 15
    assert len(requests) == 1
    assert _devices(tmp_path) == MACS


def test_a_normal_stop_sends_nothing_twice(tmp_path, monkeypatch):
    monkeypatch.setattr(ble, "_BLEAK_IMPORT_ERROR", None)
    notifier = RecordingNotifier()
    bridge = _bridge(tmp_path, notifier, flush_interval=0.2)
    bridge._make_scanner = _FakeScanner
    for mac in MACS[:3]:
        _hear(bridge, mac)
    thread = threading.Thread(target=lambda: asyncio.run(bridge.run()), daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while len(notifier.calls) < 3 and time.monotonic() < deadline:
        time.sleep(0.01)
    for mac in MACS[3:]:
        _hear(bridge, mac)
    bridge.stop()
    thread.join(timeout=10)
    assert not thread.is_alive()

    _, _, later = _restart_and_sweep(tmp_path)
    pushed = [message for _, _, message in notifier.calls + later]
    assert len(pushed) == len(set(m.split(" (delayed")[0] for m in pushed)) == 6
    assert _alert_macs(tmp_path) == MACS


def test_the_join_timeout_leaves_room_for_a_send_already_in_progress():
    slowest = ble.STOP_SEND_GRACE_SECONDS + DEFAULT_TIMEOUT
    assert poller_mod.BLE_BRIDGE_JOIN_TIMEOUT_SECONDS >= slowest + 5


def _one_sighting_below_escalation(tmp_path, mac):
    day = 86400
    before = int(time.time()) - 2 * day
    db = Database(str(tmp_path / "lynceus.db"))
    db.upsert_device(mac=mac, device_type="ble", oui_vendor=None, is_randomized=0, now_ts=before)
    source = db.add_alert(ts=before, rule_name="r", mac=mac, message="seen", severity="high")
    db.mark_alert_notified(source, now_ts=before)
    entry_id = db.create_watchful_from_alert(source, None, before)
    with db._lock, db._conn:
        db._conn.execute(
            "UPDATE watchful_recurrence SET sighting_count = ?, last_seen_at = ? WHERE id = ?",
            (Database.WATCHFUL_RECURRENCE_ESCALATION_THRESHOLD - 1, before, entry_id),
        )
    db.close()


def test_a_watchful_escalation_in_the_last_window_is_pushed_at_stop(tmp_path):
    _one_sighting_below_escalation(tmp_path, MACS[0])
    bridge = _bridge(tmp_path)
    _hear(bridge, MACS[0])
    bridge.stop()
    asyncio.run(bridge.run())

    assert [title for _, title, _ in bridge.notifier.calls] == ["lynceus: watchful escalation"]
    assert bridge.notifier.priority_overrides == [4]


def test_a_watchful_escalation_held_back_at_stop_is_sent_when_the_device_is_next_seen(tmp_path):
    """The retry sweep leaves escalations alone, so only a sighting can send it."""
    mac = MACS[0]
    _one_sighting_below_escalation(tmp_path, mac)
    bridge = _bridge(tmp_path)
    _hear(bridge, mac)
    bridge.stop()
    time.sleep(3.1)  # past the grace
    asyncio.run(bridge.run())
    held = "SELECT notify_attempts, notified_at FROM alerts WHERE rule_type='watchful_recurrence'"
    assert _query(tmp_path, held) == [(1, None)]
    assert bridge.notifier.calls == []
    assert _restart_and_sweep(tmp_path) == (0, 0, [])

    # Age the escalation past the retry spacing. Moving the clock instead would
    # trip the bridge's clock-jump guard.
    wait = poller_mod.WATCHFUL_RETRY_BASE_SECONDS + 1
    db = Database(str(tmp_path / "lynceus.db"))
    with db._lock, db._conn:
        db._conn.execute("UPDATE watchful_recurrence SET escalated_at = escalated_at - ?", (wait,))
        db._conn.execute(
            "UPDATE alerts SET ts = ts - ? WHERE rule_type='watchful_recurrence'", (wait,)
        )
    db.close()

    later = _bridge(tmp_path)
    for _ in range(2):
        _hear(later, mac)
        _flush(later)
    assert [title for _, title, _ in later.notifier.calls] == ["lynceus: watchful escalation"]
    later.db.close()
