"""Cookies a reply sets are neither kept nor sent back; the API key still is sent."""

from __future__ import annotations

import pytest

from lynceus.kismet import KismetClient
from tests.test_kismet_request_limits import _head, _server

KEY = "made-up-api-key"


def _setting_cookies(seen):
    def reply(conn, stop):
        conn.sendall(
            _head(
                "200 OK",
                "Set-Cookie: KISMET=made-up-other; Path=/",
                "Set-Cookie: tracking=1; Path=/",
                "Content-Length: 2",
            )
            + b"[]"
        )

    return reply


def _cookie_lines(request: bytes) -> list[str]:
    return [line for line in request.decode().split("\r\n") if line.lower().startswith("cookie:")]


@pytest.mark.parametrize("key", [KEY, None], ids=["with-key", "without"])
def test_a_reply_cannot_change_what_is_sent(key):
    with _server(_setting_cookies([])) as (url, seen):
        client = KismetClient(url, api_key=key, timeout=5.0)
        for _ in range(3):
            client.health_check()
            client.list_sources()
            client.get_devices_since(0)
    expected = [f"Cookie: KISMET={key}"] if key else []
    assert [_cookie_lines(request) for request in seen] == [expected] * 9
    assert len(client._session.cookies) == 0
