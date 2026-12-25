"""What a reply may cost once parsed, and how its bytes are read."""

from __future__ import annotations

import gzip
import json
import logging
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
import requests

from lynceus import kismet
from lynceus.config import Config
from lynceus.db import Database
from lynceus.kismet import KismetClient, KismetReplyTooLarge, parse_kismet_device
from lynceus.poller import poll_once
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
    assert "maps and lists" in str(outcome["error"])


@pytest.mark.usefixtures("restore_signal_handlers")
def test_the_too_large_notice_is_true_for_both_limits(tmp_path):
    from tests.test_poller_small_fixes import _big, _poller

    poller, ntfy = _poller(tmp_path)
    _big(poller)
    ((_, _title, message),) = ntfy.calls
    assert "too large to read (over 64 MiB, or too many values)" in message


#: One record for each way a record is dropped with a line in the log.
_SEEN = {"kismet.device.base.first_time": 1, "kismet.device.base.last_time": 2}
DROPPED = [
    {},
    {**_SEEN, "kismet.device.base.type": 7, "kismet.device.base.macaddr": "02:00:00:00:00:01"},
    {**_SEEN, "kismet.device.base.type": "Wi-Fi AP", "kismet.device.base.macaddr": "no"},
    {**_SEEN, "kismet.device.base.type": "Wi-Fi AP",
     "kismet.device.base.macaddr": "02:00:00:00:00:01", "kismet.device.base.first_time": "x"},
    [],
]


def _drop_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.name == "lynceus.kismet"]


@pytest.mark.parametrize("record", DROPPED, ids=["missing", "type", "mac", "invalid", "not-a-map"])
def test_dropped_records_give_ten_lines_and_the_number_of_the_rest(record, caplog):
    body = json.dumps([record] * 25).encode()
    counter = [0]
    with _server(_reply(body)) as (url, _):
        client = KismetClient(url, timeout=5.0)
        for _ in range(2):  # each poll has its own ten
            caplog.clear()
            assert client.get_devices_since(0, unparseable_counter=counter) == []
            lines = _drop_lines(caplog)
            assert len(lines) == 11
            assert lines[-1] == "15 more dropped kismet devices were not logged one by one"
    assert counter == [50]


def test_ten_dropped_records_need_no_summary(caplog):
    with _server(_reply(json.dumps([{}] * 10).encode())) as (url, _):
        KismetClient(url, timeout=5.0).get_devices_since(0)
    assert len(_drop_lines(caplog)) == 10


def test_lines_that_are_not_shown_take_none_of_the_ten(caplog):
    unknown = {**_SEEN, "kismet.device.base.type": "Toaster",
               "kismet.device.base.macaddr": "02:00:00:00:00:01"}
    body = json.dumps([unknown] * 25 + [{}]).encode()
    caplog.set_level("INFO", logger="lynceus.kismet")
    with _server(_reply(body)) as (url, _):
        KismetClient(url, timeout=5.0).get_devices_since(0)
    (line,) = _drop_lines(caplog)
    assert "missing required field" in line


def test_the_fixture_client_has_the_same_limit(tmp_path, caplog):
    path = tmp_path / "devices.json"
    path.write_text(json.dumps([{"kismet.device.base.last_time": 5}] * 25))
    kismet.FakeKismetClient(str(path)).get_devices_since(0)
    assert len(_drop_lines(caplog)) == 11


def _sources(name: bytes) -> bytes:
    return (
        b'[{"kismet.datasource.name": "' + name + b'", "kismet.datasource.running": true}]'
    )


@pytest.mark.parametrize(
    "header",
    ["application/json; charset=punycode", "application/json; charset=latin-1", "text/plain"],
)
def test_the_charset_the_server_names_plays_no_part(header):
    body = _sources("caf\u00e9".encode())
    outcome = _ask("sources", body, f"Content-Type: {header}")
    assert outcome["value"][0]["name"] == "caf\u00e9"


def test_a_slow_charset_does_not_hold_the_caller():
    body = b"a" * 600_000 + b"-" + b"9" * 600_000
    started = time.monotonic()
    outcome = _ask("sources", body, "Content-Type: application/json; charset=punycode")
    assert time.monotonic() - started < 5
    assert isinstance(outcome["error"], requests.JSONDecodeError)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-16-le", "utf-32-be"])
def test_the_unicode_encodings_are_still_told_apart(encoding):
    body = _sources("caf\u00e9".encode()).decode().encode(encoding)
    assert _ask("sources", body)["value"][0]["name"] == "caf\u00e9"


def test_a_name_that_is_not_utf_8_does_not_fail_the_poll():
    record = (
        b'{"kismet.device.base.macaddr": "02:00:00:00:00:01", '
        b'"kismet.device.base.type": "Wi-Fi AP", "kismet.device.base.first_time": 1, '
        b'"kismet.device.base.last_time": 2, "kismet.device.base.name": "bad\xff\xfename"}'
    )
    (device,) = _ask("devices", b"[" + record + b"]")["value"]
    assert device.ssid == "bad\ufffd\ufffdname"


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize(
    "body", [b"[" * 100_000, b'{"a":' * 100_000, b"not json", b""],
    ids=["lists", "maps", "not-json", "empty"],
)
def test_a_bad_reply_is_the_usual_error(name, body):
    outcome = _ask(name, body)
    if name == "status":
        assert outcome["value"]["reachable"] is False
        assert outcome["value"]["status_code"] is None
    else:
        assert type(outcome["error"]) is requests.JSONDecodeError


def test_a_deeply_nested_reply_says_so(monkeypatch):
    # How deep is too deep depends on the Python build and the stack, so say it here.
    def too_deep(text):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(kismet.json, "loads", too_deep)
    outcome = _ask("devices", b"[[1]]")
    assert "nested too deeply" in str(outcome["error"])


#: One whole record as Kismet 2025.09 serves it, every vector and the datasource
#: block included, with made-up names and addresses. The two channel lists hold
#: what a two-band radio's would; a file source leaves them empty.
UNTRIMMED = Path(__file__).parent / "fixtures" / "kismet_device_untrimmed.json"


def test_a_healthy_full_size_reply_of_whole_records_passes_with_room_to_spare():
    unit = UNTRIMMED.read_bytes().strip()
    copies = (kismet.KISMET_REPLY_MAX_BYTES - 2) // (len(unit) + 1)
    body = b"[" + b",".join([unit] * copies) + b"]"
    assert len(body) > kismet.KISMET_REPLY_MAX_BYTES - 20_000
    containers = body.count(b"{") + body.count(b"[")
    values = containers + body.count(b",")
    with _server(_reply(body)) as (url, _):
        devices = KismetClient(url, timeout=30.0).get_devices_since(0)
    assert len(devices) == copies
    assert values * 1.5 <= kismet.KISMET_REPLY_MAX_ITEMS
    assert containers * 1.5 <= kismet.KISMET_REPLY_MAX_CONTAINERS


def test_the_413_byte_reply_is_refused():
    body = b"[" + b"{}," * ((64 * 1024 * 1024 - 6) // 3 - 1) + b"{}]"
    wire = gzip.compress(gzip.compress(body))
    assert len(body) <= kismet.KISMET_REPLY_MAX_BYTES and len(wire) < 1000
    outcome = _ask("devices", wire, "Content-Encoding: gzip, gzip")
    assert isinstance(outcome["error"], KismetReplyTooLarge)
    assert "maps and lists" in str(outcome["error"])


@pytest.mark.parametrize("name", CALLS)
@pytest.mark.parametrize("extra", [0, 1], ids=["at-the-limit", "one-over"])
def test_maps_and_lists_have_their_own_limit(name, extra, monkeypatch):
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_CONTAINERS", 100, raising=False)
    body = b"[" + b",".join([b"{}"] * (99 + extra)) + b"]"
    outcome = _ask(name, body)
    if extra:
        assert "more than 100 maps and lists" in _error_text(name, outcome)
    else:
        assert "error" not in outcome
        if name == "status":
            assert outcome["value"]["reachable"] is True


@pytest.mark.parametrize(
    "bad",
    [
        {"kismet.device.base.type": "x" * 100_000},
        {"kismet.device.base.type": ["x" * 100_000]},
        {"kismet.device.base.macaddr": "x" * 100_000},
        {"kismet.device.base.macaddr": ["x" * 100_000]},
    ],
    ids=["unknown-type", "non-string-type", "malformed-mac", "non-string-mac"],
)
def test_a_huge_value_is_cut_in_the_drop_line(bad, caplog):
    record = {
        "kismet.device.base.macaddr": "02:00:00:00:00:01",
        "kismet.device.base.type": "Wi-Fi Device",
        "kismet.device.base.first_time": 1,
        "kismet.device.base.last_time": 2,
        **bad,
    }
    caplog.set_level(logging.DEBUG, logger="lynceus.kismet")
    assert parse_kismet_device(record) is None
    (line,) = [r.getMessage() for r in caplog.records]
    assert "dropping kismet device" in line and "xxx" in line
    assert len(line) < 300


@pytest.mark.parametrize("field", ["first-time-zero", "no-source-name"])
def test_a_huge_address_is_cut_when_validation_or_the_source_fails(field, caplog):
    """Two lines name the address as it arrived, padding and all."""
    record = {
        "kismet.device.base.macaddr": "02:00:00:00:00:01" + " " * 100_000,
        "kismet.device.base.type": "Wi-Fi Device",
        "kismet.device.base.first_time": 0 if field == "first-time-zero" else 1,
        "kismet.device.base.last_time": 2,
        "kismet.device.base.seenby": [{"kismet.common.seenby.uuid": "u" * 100_000}],
    }
    caplog.set_level(logging.DEBUG, logger="lynceus.kismet")
    parse_kismet_device(record)
    assert caplog.records
    for r in caplog.records:
        assert len(r.getMessage()) < 600, r.getMessage()[:200]


def test_huge_keys_uuids_and_source_names_are_cut_too(tmp_path, caplog, monkeypatch):
    huge = "x" * 100_000
    record = {
        "kismet.device.base.macaddr": "02:00:00:00:00:01",
        "kismet.device.base.type": "BTLE",
        "kismet.device.base.first_time": 1,
        "kismet.device.base.last_time": 2,
        "kismet.device.base.service_uuids": [huge, [huge]],
        "kismet.device.base.seenby": [{"kismet.common.seenby.uuid": huge}],
    }
    caplog.set_level(logging.DEBUG, logger="lynceus")
    obs = parse_kismet_device(record)
    db = Database(str(tmp_path / "lynceus.db"))
    client = SimpleNamespace(get_devices_since=lambda since, **_: [obs])
    config = Config(location_id="t", location_label="t")
    poll_once(client, db, config, 10, source_allowlist=frozenset({"wlan0"}))
    db.close()

    def boom(mac):
        raise RuntimeError("parser")

    monkeypatch.setattr(kismet, "normalize_mac", boom)
    parse_kismet_device({**record, huge: 1})

    for start in (
        "dropping malformed ble service uuid",
        "dropping non-string ble service uuid",
        "source_allowlist mismatch",
        "dropping kismet device, parser raised",
    ):
        (line,) = [r.getMessage() for r in caplog.records if r.getMessage().startswith(start)]
        assert len(line) < 600, start


#: Network names and other text that holds the characters the limits count.
NAMES = ["{" * 32, "[,]" * 10, 'a "quoted" {name}', "ends in a backslash \\", '\\"{,[', ""]


@pytest.mark.parametrize("name", CALLS)
def test_text_in_names_does_not_count_towards_the_limits(name, monkeypatch):
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_CONTAINERS", 20)
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_ITEMS", 40)
    body = json.dumps([{"kismet.device.base.name": n} for n in NAMES]).encode()
    outcome = _ask(name, body)
    assert "error" not in outcome
    if name == "status":
        assert outcome["value"]["reachable"] is True


@pytest.mark.parametrize(
    "text", ['"\\\\"', '"\\""', '"\\\\\\""', '""'], ids=["backslash", "quote", "both", "empty"]
)
def test_structure_after_an_escaped_string_still_counts(text, monkeypatch):
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_CONTAINERS", 100)
    body = ("[" + text + "," + ",".join(["{}"] * 100) + "]").encode()
    outcome = _ask("devices", body)
    assert "more than 100 maps and lists" in str(outcome["error"])


@pytest.mark.parametrize("encoding", ["utf-16", "utf-32-le"])
def test_other_encodings_keep_the_plain_count(encoding, monkeypatch):
    # A quote byte can be half of another character there, so strings are not
    # told apart.
    monkeypatch.setattr(kismet, "KISMET_REPLY_MAX_CONTAINERS", 100)
    body = json.dumps(["\u2022"] + [{}] * 100, ensure_ascii=False).encode(encoding)
    outcome = _ask("devices", body)
    assert "more than 100 maps and lists" in str(outcome["error"])


@pytest.mark.parametrize("chunk", range(1, 9))
def test_strings_are_followed_across_the_pieces_counted(chunk, monkeypatch):
    monkeypatch.setattr(kismet, "_COUNT_CHUNK_BYTES", chunk)
    data = [{n: [n, "\\" * i, '"' * i]} for i, n in enumerate(NAMES)]
    body = bytearray(json.dumps(data).encode())
    # One map and one list for each item, the outer list, and the commas between.
    assert kismet._count_outside_strings(body) == (13, 17)


@pytest.mark.parametrize("tail", [b'"{[,', b'"{[,\\', b'"{[,\\"'])
def test_a_string_that_never_ends_hides_only_itself(tail):
    assert kismet._count_outside_strings(bytearray(b"[{}," + tail)) == (2, 1)
