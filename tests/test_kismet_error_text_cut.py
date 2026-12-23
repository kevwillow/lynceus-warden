"""Text the server chooses is cut to 200 characters in errors and in the log."""

from __future__ import annotations

import logging
import traceback

import pytest
import requests
from urllib3.util.retry import Retry

from lynceus.kismet import KismetClient
from tests.test_kismet_request_limits import CALLS, _finish, _head, _server, _whole

_REAL_INCREMENT = Retry.increment

LONG = "Z" * 60_000


@pytest.fixture(autouse=True)
def _real_retries(monkeypatch):
    monkeypatch.setattr(Retry, "increment", _REAL_INCREMENT)


REPLIES = {
    "reason": _head(f"500 {LONG}", "Content-Length: 0"),
    "retried-reason": _head(f"503 {LONG}", "Content-Length: 0"),
    "status-line": f"{LONG}\r\n\r\n".encode(),
    "chunk-length": _head("200 OK", "Transfer-Encoding: chunked") + f"{LONG}\r\n".encode(),
    "header": _head("200 OK", "Content-Length: 2", f"{LONG}") + b"[]",
}


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize("reply", REPLIES)
def test_server_text_is_cut_in_the_error_and_the_log(reply, name, caplog):
    caplog.set_level(logging.DEBUG)
    with _server(_whole(REPLIES[reply])) as (url, _):
        outcome, _ = _finish(lambda: CALLS[name](KismetClient(url, timeout=2.0)))
    said = caplog.text
    if "error" in outcome:
        assert isinstance(outcome["error"], (requests.RequestException, ValueError))
        assert len(str(outcome["error"])) <= 200
        said += "".join(traceback.format_exception(outcome["error"]))
    elif name == "status" and outcome["value"]["error"]:
        assert len(outcome["value"]["error"]) <= 200
        said += outcome["value"]["error"]
    assert "Z" * 201 not in said


def test_a_cut_error_keeps_both_ends():
    with _server(_whole(REPLIES["reason"])) as (url, _):
        error = KismetClient(url, timeout=2.0).health_check()["error"]
    assert error.startswith("500 Server Error: Z")
    assert error.endswith("/system/status.json")
    assert " ... " in error and len(error) == 200


def test_a_short_error_is_left_alone():
    with _server(_whole(_head("500 Oh no", "Content-Length: 0"))) as (url, _):
        error = KismetClient(url, timeout=2.0).health_check()["error"]
    assert error == f"500 Server Error: Oh no for url: {url}/system/status.json"


@pytest.mark.parametrize("length", [0, 80, 200, 201, 60_000])
def test_the_cut_leaves_what_fits_and_never_exceeds_the_limit(length):
    from lynceus.kismet import _cut

    text = "abcdefgh"[:length] if length < 8 else ("abcdefgh" * length)[:length]
    if length <= 200:
        assert _cut(text) == text
    else:
        assert len(_cut(text)) == 200
