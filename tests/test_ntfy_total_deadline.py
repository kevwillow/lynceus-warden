"""An ntfy send has a total deadline, not just a per-read one.

``requests``' ``timeout`` limits the connect and each wait between bytes, so a
server that trickles its response one byte at a time held the send, and with
it the poll loop, far past the timeout. Codex cold review, 2026-12-13. A real
loopback socket: a mocked ``requests.post`` never trickles.
"""

from __future__ import annotations

import socket
import threading
import time

import pytest

from lynceus import notify
from lynceus.notify import NtfyNotifier


@pytest.fixture(autouse=True)
def _all_send_slots_free_afterwards():
    """A send abandoned at its deadline holds its slot until the server lets go,
    which on a slow runner can be after the test ends. Wait for every slot, so
    the next test starts with all of them (CI, 2026-12-14)."""
    yield
    held = []
    try:
        for _ in range(notify.MAX_SENDS_IN_FLIGHT):
            assert notify._IN_FLIGHT.acquire(timeout=15), "a send slot was never released"
            held.append(1)
    finally:
        for _ in held:
            notify._IN_FLIGHT.release()


def test_a_trickling_server_cannot_hold_a_send_past_its_timeout():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    stop = threading.Event()

    def _trickle():
        conn, _ = srv.accept()
        conn.recv(65536)
        # Never more than 0.2 s between bytes, so a per-read timeout never fires.
        for byte in b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 200:
            if stop.is_set():
                break
            conn.sendall(bytes([byte]))
            time.sleep(0.2)
        conn.close()

    threading.Thread(target=_trickle, daemon=True).start()
    notifier = NtfyNotifier(f"http://127.0.0.1:{srv.getsockname()[1]}", "t", timeout=1.0)
    try:
        started = time.monotonic()
        ok, detail = notifier.send_with_detail("high", "title", "body")
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        srv.close()

    assert ok is False
    assert elapsed < 2.0, f"the send took {elapsed:.1f}s against a 1s timeout"
    assert detail and "deadline" in detail


def test_stuck_sends_do_not_queue_later_ones_behind_them():
    """A send abandoned at its deadline keeps its thread until the server lets
    go. With a pool, later sends queued behind four stuck ones, timed out
    without ever starting and then ran late. Now at most four run at once and a
    fifth fails at once, without a POST. Codex review, 2026-12-13."""

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    stop = threading.Event()
    accepted = []

    def _serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            accepted.append(conn)
            threading.Thread(target=_trickle, args=(conn,), daemon=True).start()

    def _trickle(conn):
        conn.recv(65536)
        while not stop.is_set():
            try:
                conn.sendall(b"a")
            except OSError:
                return
            time.sleep(0.1)
        conn.close()

    threading.Thread(target=_serve, daemon=True).start()
    limit = notify.MAX_SENDS_IN_FLIGHT
    notifier = NtfyNotifier(f"http://127.0.0.1:{srv.getsockname()[1]}", "t", timeout=0.3)
    try:
        for _ in range(limit):
            ok, detail = notifier.send_with_detail("high", "t", "b")
            assert ok is False and "deadline" in detail
        started = time.monotonic()
        ok, detail = notifier.send_with_detail("high", "t", "b")
        elapsed = time.monotonic() - started
        time.sleep(0.3)
        assert ok is False
        assert "still running" in detail, detail
        assert elapsed < 0.1, f"the fifth send waited {elapsed:.2f}s instead of failing at once"
        assert len(accepted) == limit, "the fifth send still reached the server"
    finally:
        stop.set()
        srv.close()


def test_a_thread_that_cannot_start_is_a_failed_send_and_frees_its_slot(monkeypatch):
    """``Thread.start`` raises RuntimeError when the process is out of threads.
    That must be a failed send, not an exception out of the poll loop, and it
    must not leak one of the send slots."""

    def _no_threads(self):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(notify.threading.Thread, "start", _no_threads)
    notifier = NtfyNotifier("http://127.0.0.1:9", "t", timeout=0.5)
    for _ in range(notify.MAX_SENDS_IN_FLIGHT + 1):
        ok, detail = notifier.send_with_detail("high", "t", "b")
        assert ok is False
        assert "could not start" in detail, detail
