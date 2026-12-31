"""Kismet and ntfy requests do not follow redirects.

requests re-sends per-request cookies (the Kismet API key rides in one) to a
redirect target on another host, and a redirected ntfy POST was followed as
if delivered. Audit 2026-12-12. Real loopback sockets: a mocked requests call
never exercises redirect handling.
"""

from __future__ import annotations

import socket
import threading

import pytest
import requests

from lynceus.kismet import KismetClient
from lynceus.notify import NtfyNotifier


def _server(response: bytes):
    """Serve ``response`` to every connection; return (port, request list)."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    seen: list[bytes] = []

    def _run():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            conn.settimeout(5)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
            seen.append(data)
            conn.sendall(response)
            conn.close()

    threading.Thread(target=_run, daemon=True).start()
    return srv, srv.getsockname()[1], seen


@pytest.fixture
def target():
    srv, port, seen = _server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
    )
    yield port, seen
    srv.close()


def _redirector(to_port):
    return _server(
        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%d/x\r\n"
        b"Content-Length: 0\r\nConnection: close\r\n\r\n" % to_port
    )


@pytest.mark.parametrize(
    "call",
    [
        lambda c: c.get_devices_since(0),
        lambda c: c.list_sources(),
        lambda c: c.health_check(),
    ],
    ids=["get_devices_since", "list_sources", "health_check"],
)
def test_kismet_does_not_carry_its_api_key_through_a_redirect(target, call):
    to_port, seen_at_target = target
    srv, port, _ = _redirector(to_port)
    try:
        client = KismetClient(f"http://127.0.0.1:{port}", api_key="SECRETKEY", timeout=5.0)
        try:
            result = call(client)
        except requests.exceptions.RequestException:
            pass
        else:  # health_check reports a failure instead of raising
            assert result["reachable"] is False
    finally:
        srv.close()
    assert seen_at_target == [], "the request followed the redirect"


def test_ntfy_does_not_follow_a_redirect(target):
    to_port, seen_at_target = target
    srv, port, _ = _redirector(to_port)
    try:
        ok = NtfyNotifier(f"http://127.0.0.1:{port}", "topic", timeout=5).send("low", "t", "m")
    finally:
        srv.close()
    assert ok is False
    assert seen_at_target == [], "the POST followed the redirect"
