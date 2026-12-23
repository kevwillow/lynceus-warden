"""No reply body stays in memory after its request, without the cycle collector."""

from __future__ import annotations

import contextlib
import gc
import tracemalloc

import pytest
import requests

from lynceus import kismet
from lynceus.kismet import KismetClient
from tests.test_kismet_request_limits import _head, _server

MIB = 1024 * 1024
BODY = b"[" + b" " * (8 * MIB) + b"]"


def _reply(head: bytes, body: bytes, *, then_stall: bool = False):
    data = head + body

    def reply(conn, stop):
        conn.sendall(data)
        if then_stall:
            stop.wait(5)

    return reply


CASES = {
    "healthy": (_reply(_head("200 OK", f"Content-Length: {len(BODY)}"), BODY), 64 * MIB),
    "over-limit": (_reply(_head(), BODY), 4 * MIB),
    "cut-off": (
        _reply(_head("200 OK", f"Content-Length: {len(BODY) + 1}"), BODY, then_stall=True),
        64 * MIB,
    ),
    # Shut down mid-body, a reply with no length reads as one that ended.
    "cut-off-no-length": (_reply(_head(), BODY, then_stall=True), 64 * MIB),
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
                with contextlib.suppress(requests.RequestException, ValueError):
                    client.get_devices_since(0)
                for thread in client._stuck:
                    thread.join(3)
            left = tracemalloc.get_traced_memory()[0]
        finally:
            tracemalloc.stop()
            gc.enable()
    assert left < 2 * MIB, f"{left / MIB:.1f} MiB left after three polls"
