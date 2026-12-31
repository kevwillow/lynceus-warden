"""Kismet down when Lynceus starts: one push an hour, however often it restarts."""

from __future__ import annotations

import logging
import socket
import sqlite3
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from lynceus import poller as poller_mod
from lynceus.config import Config
from lynceus.db import Database
from lynceus.notify import NullNotifier
from lynceus.poller import (
    START_NOTICE_INTERVAL_SECONDS,
    START_NOTICE_RETRY_SECONDS,
    STATE_KEY_START_NOTICE_SENT_TS,
    Poller,
)
from tests.test_poller_small_fixes import BACK, Ntfy

pytestmark = pytest.mark.usefixtures("restore_signal_handlers")

DOWN = "Lynceus: cannot start, Kismet unreachable"
KEY = "Lynceus: cannot start, Kismet refused the API key"
T0 = 1_800_000_000


@pytest.fixture
def start(tmp_path, monkeypatch):
    """One daemon start. ``start(status)`` fails with that; ``start(ok=True)`` works."""
    ntfy = Ntfy()
    now = [T0]
    health = {}
    client = SimpleNamespace(health_check=lambda: health)
    monkeypatch.setattr(poller_mod, "build_notifier", lambda cfg: ntfy)
    monkeypatch.setattr(poller_mod, "build_kismet_client", lambda cfg: client)
    monkeypatch.setattr(poller_mod, "HEALTH_CHECK_RETRY_BACKOFF", [0.0])
    monkeypatch.setattr(
        poller_mod,
        "time",
        SimpleNamespace(time=lambda: now[0], monotonic=lambda: now[0], sleep=lambda s: None),
    )
    config = Config(
        db_path=str(tmp_path / "lynceus.db"),
        location_id="t",
        location_label="t",
        kismet_url="http://someone:hunter2@127.0.0.1:1",
        kismet_api_key="madeupkey",
    )

    def run(status=None, ok=False):
        health.clear()
        health.update(reachable=ok, status_code=status, error="hunter2 madeupkey 127.0.0.1")
        if ok:
            return Poller(config)
        with pytest.raises(RuntimeError):
            Poller(config)
        return None

    run.ntfy, run.now, run.config = ntfy, now, config
    return run


def test_thirty_failed_starts_send_one_push(start):
    for _ in range(30):
        start()
        start.now[0] += 20
    assert start.ntfy.titles() == [DOWN]
    assert start.ntfy.priority_overrides == [4]
    message = start.ntfy.calls[0][2]
    assert "Kismet is unreachable" in message
    assert not any(s in message for s in ("hunter2", "someone", "madeupkey", "127.0.0.1"))


@pytest.mark.parametrize("status", [401, 403])
def test_a_refused_key_says_so(start, status):
    start(status)
    ((_, title, message),) = start.ntfy.calls
    assert title == KEY
    assert f"(HTTP {status})" in message and "madeupkey" not in message


def test_the_next_one_comes_after_an_hour(start):
    start()
    start.now[0] += START_NOTICE_INTERVAL_SECONDS - 1
    start()
    assert start.ntfy.titles() == [DOWN]
    start.now[0] += 1
    start()
    start()
    assert start.ntfy.titles() == [DOWN, DOWN]


@pytest.mark.parametrize("jump", [-10 * 86400, 10 * 86400], ids=["set-back", "set-ahead"])
def test_a_moved_clock_neither_silences_it_nor_repeats_it(start, jump):
    start()
    start.now[0] += jump
    for _ in range(10):
        start()
        start.now[0] += 20
    assert start.ntfy.titles() == [DOWN, DOWN]


@pytest.mark.parametrize("mode", ["down", "raise"])
def test_a_failing_send_is_tried_once_a_quarter_hour(start, mode):
    start.ntfy.mode = mode
    for _ in range(30):
        start()
        start.now[0] += 20
    assert start.ntfy.titles() == [DOWN]
    start.now[0] = T0 + START_NOTICE_RETRY_SECONDS
    start()
    start()
    assert start.ntfy.titles() == [DOWN, DOWN]
    start.ntfy.mode = "ok"
    start(ok=True)
    assert BACK not in start.ntfy.titles()  # nothing was delivered to pair with


@pytest.mark.parametrize("broken", ["get_state", "set_state"])
def test_state_that_cannot_be_used_sends_nothing(start, monkeypatch, broken):
    def fail(*args):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Database, broken, fail)
    for _ in range(5):
        start()
    assert start.ntfy.titles() == []


def test_a_damaged_stamp_is_written_over(start):
    db = Database(start.config.db_path)
    db.set_state(STATE_KEY_START_NOTICE_SENT_TS, "soon")
    db.close()
    start()
    start()
    assert start.ntfy.titles() == [DOWN]


def test_without_ntfy_nothing_counts_as_sent(start, monkeypatch, caplog):
    monkeypatch.setattr(poller_mod, "build_notifier", lambda cfg: NullNotifier())
    with caplog.at_level(logging.INFO):
        start()
    assert "sent the notice" not in caplog.text
    # Set up a minute later, ntfy gets the next one, and no "again" before it.
    monkeypatch.setattr(poller_mod, "build_notifier", lambda cfg: start.ntfy)
    start.now[0] += 60
    start(ok=True)
    assert start.ntfy.titles() == []
    start()
    assert start.ntfy.titles() == [DOWN]


def test_reachable_again_once_and_the_hour_still_holds(start):
    start()
    start(ok=True)
    start(ok=True)
    assert start.ntfy.titles() == [DOWN, BACK]
    # A restart loop that finds Kismet every other time.
    for _ in range(20):
        start()
        start(ok=True)
        start.now[0] += 20
    assert start.ntfy.titles() == [DOWN, BACK]


def test_no_reachable_again_without_a_failed_start(start):
    start(ok=True)
    assert start.ntfy.titles() == []


def test_an_undelivered_reachable_again_is_retried_by_the_poll_loop(start):
    start()
    start.ntfy.mode = "down"
    poller = start(ok=True)
    start.ntfy.mode = "ok"
    poller._note_kismet_poll_result(poll_failed=False)
    poller._note_kismet_poll_result(poll_failed=False)
    assert start.ntfy.titles() == [DOWN, BACK, BACK]


def test_once_has_the_same_limit(start, tmp_path, monkeypatch):
    monkeypatch.setattr(poller_mod, "load_config", lambda path: start.config)
    monkeypatch.setattr(poller_mod, "_log_config_provenance", lambda path: None)
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: None)
    start()
    assert poller_mod.main(["--config", "unused", "--once"]) == 1
    assert start.ntfy.titles() == [DOWN]


def test_nothing_changes_with_the_check_off(start):
    start()
    start.config.kismet_health_check_on_startup = False
    Poller(start.config)
    assert start.ntfy.titles() == [DOWN]


# --- real processes -------------------------------------------------------------

# Only the waits between tries are cut, so that thirty starts take seconds.
CHILD = """
import sys, urllib3.util.retry
from lynceus import poller
urllib3.util.retry.Retry.sleep = lambda *args, **kwargs: None
poller.HEALTH_CHECK_RETRY_BACKOFF[:] = [0.0, 0.0, 0.0]
sys.exit(poller.main(["--config", sys.argv[1]]))
"""


def test_thirty_real_starts_against_a_dead_port(tmp_path):
    pushes = []

    class Ntfy(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            pushes.append(self.headers["Title"])
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    with socket.socket() as dead:
        dead.bind(("127.0.0.1", 0))  # bound and not listening: refused
        server = ThreadingHTTPServer(("127.0.0.1", 0), Ntfy)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        config = tmp_path / "lynceus.yaml"
        config.write_text(
            f"kismet_url: http://127.0.0.1:{dead.getsockname()[1]}\n"
            f"db_path: {tmp_path / 'lynceus.db'}\n"
            f"ntfy_url: http://127.0.0.1:{server.server_address[1]}\n"
            "ntfy_topic: madeup\n"
        )
        try:
            for _ in range(30):
                done = subprocess.run(
                    [sys.executable, "-c", CHILD, str(config)],
                    capture_output=True,
                    timeout=120,
                )
                assert done.returncode == 1, done.stderr[-2000:]
        finally:
            server.shutdown()
            server.server_close()
    assert len(pushes) == 1
