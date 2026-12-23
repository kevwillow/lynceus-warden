"""What a reply may cost once parsed, and how its bytes are read."""

from __future__ import annotations

import gzip
import json
from pathlib import Path

import pytest
import requests

from lynceus import kismet
from lynceus.kismet import KismetClient, KismetReplyTooLarge
from tests.test_kismet_request_limits import CALLS, _error_text, _finish, _head, _server, _whole

CAPTURE = Path(__file__).parent / "fixtures" / "kismet_devices_real_2025_09.json"


def _reply(body: bytes, *headers: str):
    length = f"Content-Length: {len(body)}"
    return _whole(_head("200 OK", length, *headers) + body)


def _ask(name, body, *headers):
    with _server(_reply(body, *headers)) as (url, _):
        outcome, _ = _finish(lambda: CALLS[name](KismetClient(url, timeout=5.0)))
    return outcome


def _full_size_healthy_reply() -> bytes:
    records = json.loads(CAPTURE.read_bytes())
    unit = json.dumps(records, separators=(",", ":")).encode()[1:-1]
    copies = (kismet.KISMET_REPLY_MAX_BYTES - 2) // (len(unit) + 1)
    return b"[" + b",".join([unit] * copies) + b"]"


def test_a_healthy_reply_of_the_full_size_passes():
    body = _full_size_healthy_reply()
    assert len(body) > kismet.KISMET_REPLY_MAX_BYTES - 10_000
    with _server(_reply(body)) as (url, _):
        devices = KismetClient(url, timeout=30.0).get_devices_since(0)
    assert len(devices) > 40_000


#: One of each character that is counted, in the shapes that cost the most.
DEAR = {
    "empty-records": lambda n: b"[" + b",".join([b"{}"] * (n // 2 + 1)) + b"]",
    "short-strings": lambda n: b"[" + b",".join(b'"%x"' % i for i in range(n + 1)) + b"]",
    "nested-lists": lambda n: b"[" * 500 + b"]" * 500 if n < 500 else b"[" + b"[[]]," * n + b"1]",
}


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize("shape", DEAR)
def test_a_reply_with_too_many_values_is_refused(name, shape, monkeypatch):
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_ITEMS", 1000, raising=False)
    body = gzip.compress(gzip.compress(DEAR[shape](1000)))
    outcome = _ask(name, body, "Content-Encoding: gzip, gzip")
    assert "more than 1000 values" in _error_text(name, outcome)
    if name != "status":
        assert isinstance(outcome["error"], KismetReplyTooLarge)


@pytest.mark.parametrize("name", CALLS)
def test_a_reply_at_the_limit_is_read(name, monkeypatch):
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_ITEMS", 1000, raising=False)
    body = b"[" + b",".join([b"1"] * 1000) + b"]"
    outcome = _ask(name, body)
    assert "error" not in outcome
    if name == "status":
        assert outcome["value"]["reachable"] is True


def test_the_limit_stops_the_reported_reply():
    body = b"[" + b"{}," * (4 * 1024 * 1024) + b"{}]"
    outcome = _ask("devices", gzip.compress(gzip.compress(body)), "Content-Encoding: gzip, gzip")
    assert isinstance(outcome["error"], requests.RequestException)
    assert "values" in str(outcome["error"])


@pytest.mark.usefixtures("restore_signal_handlers")
def test_the_too_large_notice_is_true_for_both_limits(tmp_path):
    from tests.test_poller_small_fixes import _big, _poller

    poller, ntfy = _poller(tmp_path)
    _big(poller)
    ((_, _title, message),) = ntfy.calls
    assert "too large to read (over 64 MiB, or too many values)" in message
