"""Size and total-time limits on every request to Kismet, against a real server."""

from __future__ import annotations

import contextlib
import gzip
import socket
import threading
import time

import pytest
import requests
from urllib3.util.retry import Retry

from lynceus import kismet
from lynceus.kismet import KismetClient

# Taken at import, before conftest's autouse fixture turns retries off.
_REAL_INCREMENT = Retry.increment

# How long a test waits before it calls a request hung.
HUNG_AFTER = 8.0

CALLS = {
    "devices": lambda c: c.get_devices_since(0),
    "status": lambda c: c.health_check(),
    "sources": lambda c: c.list_sources(),
}


@pytest.fixture(autouse=True)
def _real_retries(monkeypatch):
    monkeypatch.setattr(Retry, "increment", _REAL_INCREMENT)


def _head(status: str = "200 OK", *headers: str) -> bytes:
    lines = [f"HTTP/1.1 {status}", *headers, "Connection: close", "", ""]
    return "\r\n".join(lines).encode()


@contextlib.contextmanager
def _server(reply):
    """Loopback server calling ``reply(conn)`` for each request it reads."""
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.1)
    stop = threading.Event()
    seen: list[bytes] = []

    def serve(conn):
        with conn, contextlib.suppress(OSError):
            seen.append(conn.recv(65536))
            reply(conn, stop)

    def accept():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            conn.settimeout(HUNG_AFTER * 2)
            threading.Thread(target=serve, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=accept, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{listener.getsockname()[1]}", seen
    finally:
        stop.set()
        thread.join()
        listener.close()


def _endless(head: bytes, pause: float = 0):
    def reply(conn, stop):
        conn.sendall(head)
        while not stop.wait(pause):
            conn.sendall(b" " * 65536)

    return reply


def _one_byte_at_a_time(head: bytes, gap: float):
    def reply(conn, stop):
        conn.sendall(head)
        while not stop.wait(gap):
            conn.sendall(b" ")

    return reply


def _whole(data: bytes):
    return lambda conn, stop: conn.sendall(data)


def _finish(call):
    """Run ``call`` on a thread, so a hang fails the test instead of stopping it."""
    outcome: dict = {}

    def run():
        try:
            outcome["value"] = call()
        except Exception as e:
            outcome["error"] = e

    started = time.monotonic()
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(HUNG_AFTER)
    assert not thread.is_alive(), f"still running after {HUNG_AFTER}s"
    return outcome, time.monotonic() - started


def _error_text(name, outcome) -> str:
    """The failure as each caller sees it: health_check reports, the rest raise."""
    if name == "status":
        assert outcome["value"]["reachable"] is False
        return outcome["value"]["error"]
    assert isinstance(outcome["error"], requests.RequestException)
    return str(outcome["error"])


@pytest.fixture
def short_deadlines(monkeypatch):
    monkeypatch.setattr(kismet, "KISMET_DEVICE_DEADLINE_SECONDS", 1.0, raising=False)
    monkeypatch.setattr(kismet, "KISMET_SMALL_DEADLINE_SECONDS", 1.0, raising=False)


# The pause keeps the body small enough to fail, not run out of memory, without a deadline.
ENDLESS = _endless(_head(), pause=0.001)


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize(
    "reply",
    [
        ENDLESS,
        _one_byte_at_a_time(_head(), 0.03),
        _one_byte_at_a_time(b"HTTP/1.1 200 OK\r\nX-Slow: ", 0.03),
    ],
    ids=["endless", "one-byte-body", "one-byte-header"],
)
def test_a_reply_that_never_ends_is_given_up(name, reply, short_deadlines, monkeypatch):
    # Out of the way, so that only the deadline can end the endless reply.
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_BYTES", 10**12)
    monkeypatch.setattr(kismet, "KISMET_SMALL_REPLY_MAX_BYTES", 10**12, raising=False)
    with _server(reply) as (url, _):
        client = KismetClient(url, timeout=0.15)
        if reply is ENDLESS:
            # On a busy machine the server can pause for longer than 0.15 s. A higher
            # ``timeout`` would raise the deadline too, so only the wait is changed.
            get = client._session.get
            monkeypatch.setattr(
                client._session, "get", lambda url, **kw: get(url, **{**kw, "timeout": HUNG_AFTER})
            )
        outcome, took = _finish(lambda: CALLS[name](client))
    assert "total deadline" in _error_text(name, outcome)
    assert took < 6  # not a tight limit: a busy machine can hold the test up


def test_giving_up_shuts_the_body_read_down(short_deadlines):
    client = KismetClient("http://127.0.0.1:1", timeout=0.2)
    with _server(_one_byte_at_a_time(_head(), 0.05)) as (url, _):
        client.base_url = url
        _finish(client.list_sources)
        for thread in client._stuck:
            thread.join(2)
        assert client._stuck and not any(t.is_alive() for t in client._stuck)


def test_stuck_requests_are_not_piled_up(short_deadlines):
    reply = _one_byte_at_a_time(b"HTTP/1.1 200 OK\r\nX-Slow: ", 0.05)
    with _server(reply) as (url, seen):
        client = KismetClient(url, timeout=0.2)
        for _ in range(kismet.KISMET_MAX_STUCK_REQUESTS):
            _finish(client.list_sources)
        outcome, _ = _finish(client.list_sources)
    assert "still running" in str(outcome["error"])
    assert len(seen) == kismet.KISMET_MAX_STUCK_REQUESTS


@pytest.mark.parametrize("status", ["502 Bad Gateway", "503 Unavailable", "504 Timeout"])
@pytest.mark.parametrize("name", CALLS)
def test_an_endless_error_body_is_not_read_before_the_retry(name, status):
    with _server(_endless(_head(status))) as (url, seen):
        outcome, _ = _finish(lambda: CALLS[name](KismetClient(url, timeout=1.0)))
    assert status[:3] in _error_text(name, outcome)
    assert len(seen) == 4  # the first try and three retries, as before


@pytest.mark.parametrize("name", CALLS)
def test_retry_after_does_not_set_how_long_a_retry_sleeps(name):
    head = _head("503 Unavailable", "Retry-After: 3600", "Content-Length: 0")
    with _server(_whole(head)) as (url, _):
        outcome, _ = _finish(lambda: CALLS[name](KismetClient(url, timeout=1.0)))
    assert "503" in _error_text(name, outcome)


@pytest.mark.parametrize("name", CALLS)
def test_a_huge_error_reply_is_not_read(name):
    head = _head("500 Server Error", f"Content-Length: {10**12}")
    with _server(_endless(head)) as (url, _):
        outcome, _ = _finish(lambda: CALLS[name](KismetClient(url, timeout=1.0)))
    assert "500" in _error_text(name, outcome)


@pytest.mark.parametrize("name", ["status", "sources"])
@pytest.mark.parametrize("encoding", ["plain", "gzip"])
def test_a_small_reply_over_its_limit_is_refused(name, encoding):
    body = b"[" + b" " * (32 * 1024 * 1024) + b"]"
    headers = []
    if encoding == "gzip":
        body = gzip.compress(body)
        headers.append("Content-Encoding: gzip")
        assert len(body) < 100_000
    reply = _head("200 OK", f"Content-Length: {len(body)}", *headers) + body
    with _server(_whole(reply)) as (url, _):
        outcome, _ = _finish(lambda: CALLS[name](KismetClient(url, timeout=5.0)))
    assert f"over the {4 * 1024 * 1024} byte limit" in _error_text(name, outcome)


def test_a_refused_reply_keeps_its_error_when_the_login_did_not_split_off():
    """That error takes no response argument, so raising it anew was a TypeError."""
    size = kismet.KISMET_SMALL_REPLY_MAX_BYTES + 1
    reply = _whole(_head("200 OK", f"Content-Length: {size}") + b" " * size)
    with _server(reply) as (url, _):
        with pytest.raises(kismet.KismetReplyTooLarge, match="byte limit"):
            KismetClient(f"{url}\\a:b@c", timeout=5).list_sources()


def test_the_device_reply_keeps_its_larger_limit():
    body = b"[" + b" " * (5 * 1024 * 1024) + b"]"
    with _server(_whole(_head("200 OK", f"Content-Length: {len(body)}") + body)) as (url, _):
        outcome, _ = _finish(lambda: KismetClient(url, timeout=5.0).get_devices_since(0))
    assert outcome == {"value": []}


def test_a_longer_configured_timeout_stretches_the_deadline(short_deadlines):
    def reply(conn, stop):
        stop.wait(1.5)
        conn.sendall(_head("200 OK", "Content-Length: 2") + b"[]")

    with _server(reply) as (url, _):
        outcome, _ = _finish(lambda: KismetClient(url, timeout=2.0).list_sources())
    assert outcome == {"value": []}


def test_the_client_works_again_once_given_up_requests_have_ended(short_deadlines):
    frozen = threading.Event()
    frozen.set()

    def reply(conn, stop):
        if not frozen.is_set():
            conn.sendall(_head("200 OK", "Content-Length: 2") + b"[]")
            return
        conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        while frozen.is_set() and not stop.wait(0.05):
            conn.sendall(b" ")
        # Closing mid-header ends the request the client gave up on.

    with _server(reply) as (url, _):
        client = KismetClient(url, timeout=0.2)
        for _ in range(kismet.KISMET_MAX_STUCK_REQUESTS):
            _finish(client.list_sources)
        outcome, _ = _finish(client.list_sources)
        assert "still running" in str(outcome["error"])
        stuck = list(client._stuck)
        frozen.clear()
        for thread in stuck:
            thread.join(HUNG_AFTER)
        assert not any(thread.is_alive() for thread in stuck)
        outcome, _ = _finish(client.list_sources)
    assert outcome == {"value": []}


@pytest.mark.parametrize(
    ("timeout", "device", "small"), [(10.0, 180, 30), (30.0, 180, 90), (40.0, 240, 120)]
)
def test_the_total_time_the_client_waits(timeout, device, small, monkeypatch):
    waited: list[float] = []
    real_join = threading.Thread.join

    def join(thread, seconds=None):
        if thread.name == "kismet-get":
            waited.append(seconds)
        return real_join(thread, seconds)

    monkeypatch.setattr(threading.Thread, "join", join)
    with _server(_whole(_head("200 OK", "Content-Length: 2") + b"[]")) as (url, _):
        client = KismetClient(url, timeout=timeout)
        client.get_devices_since(0)
        client.health_check()
        client.list_sources()
    assert waited == [device, small, small]


@pytest.mark.parametrize("name", CALLS)
def test_a_reply_that_starts_after_its_deadline_is_not_read(name, short_deadlines):
    def reply(conn, stop):
        # The header trickles past the deadline, each wait well within timeout.
        conn.sendall(b"HTTP/1.1 200 OK\r\nX-Slow: ")
        for _ in range(30):
            stop.wait(0.05)
            conn.sendall(b" ")
        conn.sendall(b"\r\n\r\n")
        while not stop.wait(0.05):
            conn.sendall(b" ")

    with _server(reply) as (url, _):
        client = KismetClient(url, timeout=0.15)
        outcome, _ = _finish(lambda: CALLS[name](client))
        assert "total deadline" in _error_text(name, outcome)
        (thread,) = client._stuck
        thread.join(3)
        assert not thread.is_alive()
