"""No reply body stays in memory after its request, without the cycle collector."""

from __future__ import annotations

import gc
import tracemalloc

import pytest
import requests

from lynceus import kismet
from lynceus.kismet import KismetClient
from tests.test_kismet_request_limits import _head, _server

MIB = 1024 * 1024
BODY = b"[" + b" " * (8 * MIB) + b"]"


def _reply(head: bytes, body: bytes, *, then_trickle: bool = False):
    data = head + body

    def reply(conn, stop):
        conn.sendall(data)
        # Each wait is short, so only the total deadline can end the read.
        while then_trickle and not stop.wait(0.05):
            conn.sendall(b" ")

    return reply


CASES = {
    "healthy": (_reply(_head("200 OK", f"Content-Length: {len(BODY)}"), BODY), 64 * MIB),
    "over-limit": (_reply(_head(), BODY), 4 * MIB),
    "cut-off": (
        _reply(_head("200 OK", f"Content-Length: {2 * len(BODY)}"), BODY, then_trickle=True),
        64 * MIB,
    ),
    "not-json": (
        _reply(_head("200 OK", f"Content-Length: {len(BODY)}"), BODY[:-1] + b"x"),
        64 * MIB,
    ),
    # Shut down mid-body, a reply with no length reads as one that ended.
    "cut-off-no-length": (_reply(_head(), BODY, then_trickle=True), 64 * MIB),
}


@pytest.mark.parametrize("case", CASES)
def test_no_reply_body_is_left_after_a_poll(case, monkeypatch):
    reply, limit = CASES[case]
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_BYTES", limit)
    monkeypatch.setattr(kismet, "KISMET_DEVICE_DEADLINE_SECONDS", 1.0)
    with _server(reply) as (url, _):
        client = KismetClient(url, timeout=0.15 if case.startswith("cut") else 5.0)
        gc.collect()
        gc.disable()
        tracemalloc.start()
        try:
            for _ in range(3):
                try:
                    client.get_devices_since(0)
                except (requests.RequestException, ValueError) as e:
                    if case.startswith("cut"):
                        assert "total deadline" in str(e)
                for thread in client._stuck:
                    thread.join(3)
            left = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
            gc.enable()
    assert left < 2 * MIB, f"{left / MIB:.1f} MiB left after three polls"
