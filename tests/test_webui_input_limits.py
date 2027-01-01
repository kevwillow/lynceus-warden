"""Input limits in the web UI: allowlist add, body size, redirect targets."""

from __future__ import annotations

import html
import logging
import re
from urllib.parse import urlencode

import pytest
import yaml
from fastapi.testclient import TestClient
from starlette.requests import Request

from lynceus.allowlist import derive_ui_path
from lynceus.config import Config
from lynceus.db import Database
from lynceus.webui.app import _safe_redirect_target, create_app
from lynceus.webui.auth import EXEMPT_PATHS, MAX_PASSWORD_BYTES, hash_password
from lynceus.webui.credentials import write_credentials
from lynceus.webui.csrf import CSRF_COOKIE_NAME, CSRF_FORM_FIELD, CSRF_HEADER_NAME
from tests.surrogate_forms import BAD, surrogates_arrive

SMALL = 16 * 1024
FORM = "application/x-www-form-urlencoded"
LONG_PASSWORD = "é" * (MAX_PASSWORD_BYTES // 2)


@pytest.fixture
def make_client(tmp_path, monkeypatch):
    surrogates_arrive(monkeypatch)
    opened = []

    def build(*, entries: list | None = None, password: str | None = None):
        primary = tmp_path / "allowlist.yaml"
        primary.write_text("entries: []\n", encoding="utf-8")
        if entries is not None:
            derive_ui_path(primary).write_text(
                yaml.safe_dump({"entries": entries}), encoding="utf-8"
            )
        config = Config(db_path=str(tmp_path / "ui.db"), allowlist_path=str(primary))
        if password is not None:
            write_credentials(config.resolved_ui_auth_path(), hash_password(password))
        db = Database(config.db_path)
        db.ensure_location("default", "Default")
        client = TestClient(create_app(config, db), follow_redirects=False)
        client.primary = primary
        opened.append((client, db))
        return client

    yield build
    for client, db in opened:
        client.close()
        db.close()


def _token(client, page: str = "/alerts") -> str:
    client.get(page)
    return client.cookies[CSRF_COOKIE_NAME]


def _add(client, pattern: str, pattern_type: str = "ssid"):
    return client.post(
        "/allowlist/add",
        data={CSRF_FORM_FIELD: _token(client), "pattern": pattern, "pattern_type": pattern_type},
    )


def _saved(client) -> list[str]:
    ui = derive_ui_path(client.primary)
    if not ui.exists():
        return []
    return [e["pattern"] for e in yaml.safe_load(ui.read_text(encoding="utf-8"))["entries"]]


# --- allowlist add ----------------------------------------------------------


@pytest.mark.parametrize("pattern_type", ["ssid", "ble_local_name"])
@pytest.mark.parametrize("char", ["\n", "\r", "\x00", "\x07", "\x7f", "\x85", "\u2028", "\u2029"])
def test_add_refuses_control_and_separator_characters(make_client, pattern_type, char):
    client = make_client()
    resp = _add(client, f"Cafe{char}Guest", pattern_type)
    assert resp.status_code == 400
    assert "control characters" in resp.text
    assert _saved(client) == []


@pytest.mark.parametrize(
    "pattern",
    [
        "a" * 32,
        "é" * 16,
        "Кафе 東京",
        # Joined emoji holds U+200D, which isprintable() rejects.
        "\U0001f469\u200d\U0001f4bb net",
        "\\" + "a" * 127,
    ],
)
def test_add_saves_valid_ssids(make_client, pattern):
    client = make_client()
    assert _add(client, pattern).status_code == 303
    assert _saved(client) == [pattern]


@pytest.mark.parametrize(
    "pattern",
    ["a" * 33, "é" * 17, "a" * 5000, "\\" + "a" * 128, "\\" + "é" * 64],
)
def test_add_refuses_long_ssids(make_client, pattern):
    client = make_client()
    resp = _add(client, pattern)
    assert resp.status_code == 400
    assert "bytes or fewer" in resp.text
    assert _saved(client) == []


def test_ssid_byte_limit_leaves_other_types_alone(make_client):
    client = make_client()
    assert _add(client, "n" * 40, "ble_local_name").status_code == 303


def test_add_log_line_quotes_the_pattern(make_client, caplog):
    client = make_client()
    with caplog.at_level(logging.INFO, logger="lynceus.webui.app"):
        assert _add(client, "Cafe Guest").status_code == 303
    (line,) = [r.getMessage() for r in caplog.records if "allowlist UI add" in r.getMessage()]
    assert "pattern='Cafe Guest' " in line


def test_saved_entries_past_the_limits_still_load_list_and_remove(make_client):
    patterns = ["L" * 200, "bell\x07name", "two\nlines"]
    client = make_client(entries=[{"pattern": p, "pattern_type": "ssid"} for p in patterns])

    page = client.get("/allowlist")
    assert page.status_code == 200
    keys = [html.unescape(k) for k in re.findall(r'name="entry_keys" value="([^"]*)"', page.text)]
    # A line break is escaped; a browser would rewrite it on the way back.
    written = [f"ssid:{'L' * 200}", "ssid:bell\x07name", "ssid%:two%000alines"]
    assert sorted(keys) == sorted(written)

    resp = client.post(
        "/allowlist/bulk_remove",
        data={CSRF_FORM_FIELD: client.cookies[CSRF_COOKIE_NAME], "entry_keys": keys},
    )
    assert resp.status_code == 303
    assert _saved(client) == []


# --- body size on paths that need no sign-in --------------------------------


def _chunks(body: bytes):
    for i in range(0, len(body), 4096):
        yield body[i : i + 4096]


@pytest.mark.parametrize("path", [*EXEMPT_PATHS, "/login/", "/static/x"])
@pytest.mark.parametrize("chunked", [False, True], ids=["content-length", "chunked"])
@pytest.mark.parametrize("token_in", ["header", "form"])
def test_large_body_on_an_exempt_path_gets_413(make_client, path, chunked, token_in):
    client = make_client(password=LONG_PASSWORD)
    token = _token(client, "/login")
    headers = {"content-type": FORM}
    if token_in == "header":
        headers[CSRF_HEADER_NAME] = token
    body = f"{CSRF_FORM_FIELD}={token}&pad=".encode().ljust(SMALL + 1, b"a")

    resp = client.post(path, content=_chunks(body) if chunked else body, headers=headers)

    assert ("content-length" in resp.request.headers) is not chunked
    assert resp.status_code == 413


def test_body_of_exactly_the_small_limit_is_read(make_client):
    client = make_client(password=LONG_PASSWORD)
    token = _token(client, "/login")
    body = f"{CSRF_FORM_FIELD}={token}&password=wrong&pad=".encode().ljust(SMALL, b"a")
    resp = client.post("/login", content=body, headers={"content-type": FORM})
    assert resp.status_code == 401


def test_sign_in_fits_the_longest_next_and_a_long_password(make_client):
    client = make_client(password=LONG_PASSWORD)
    token = _token(client, "/login")
    # "&" is three bytes on the wire, the most an ASCII character takes.
    next_path = "/" + "&" * 2047
    fields = {CSRF_FORM_FIELD: token, "next": next_path, "password": LONG_PASSWORD}
    assert len(urlencode(fields)) > 9000

    resp = client.post("/login", data=fields)

    assert resp.status_code == 303
    assert resp.headers["location"] == next_path


def test_bulk_ack_still_takes_a_large_body(make_client):
    client = make_client(password=LONG_PASSWORD)
    token = _token(client, "/login")
    signed_in = client.post(
        "/login", data={CSRF_FORM_FIELD: token, "password": LONG_PASSWORD}
    )
    assert signed_in.status_code == 303
    fields = {
        CSRF_FORM_FIELD: client.cookies[CSRF_COOKIE_NAME],
        # Long ids take the body past 16 KiB. The form parser stops at 1000 fields.
        "alert_ids": [str(10**17 + i) for i in range(990)],
    }
    assert len(urlencode(fields, doseq=True)) > SMALL

    resp = client.post("/alerts/bulk-ack", data=fields)

    assert resp.status_code == 200, resp.text


# --- redirect back to an alert ----------------------------------------------


def _back_href(client, referer: bytes) -> str:
    # A refused bulk-ack renders an error page whose back link is the target.
    resp = client.post(
        "/alerts/bulk-ack",
        data={CSRF_FORM_FIELD: _token(client)},
        headers=[(b"referer", referer), (b"accept", b"text/html")],
    )
    assert resp.status_code == 400
    return resp.text


@pytest.mark.parametrize(
    "suffix",
    [b"9" * 5000, b"1" * 19, b"0"],
    ids=["very-long", "too-long", "zero"],
)
def test_odd_referer_falls_back_to_the_default(make_client, suffix):
    client = make_client()
    body = _back_href(client, b"http://testserver/alerts/" + suffix)
    assert 'href="/"' in body
    assert 'href="/alerts/' not in body


def test_non_ascii_digit_in_the_referer_falls_back():
    # Built from a raw scope: the test client would re-encode the byte.
    scope = {
        "type": "http",
        "scheme": "http",
        "path": "/",
        "query_string": b"",
        "headers": [(b"host", b"testserver"), (b"referer", b"http://testserver/alerts/\xb2")],
    }
    assert _safe_redirect_target(Request(scope), "/fallback") == "/fallback"


@pytest.mark.parametrize("suffix", [b"7", b"9" * 18])
def test_alert_referer_is_kept(make_client, suffix):
    client = make_client()
    body = _back_href(client, b"http://testserver/alerts/" + suffix)
    assert f'href="/alerts/{suffix.decode()}"' in body


@pytest.mark.parametrize("pattern_type", ["ssid", "ble_local_name"])
def test_add_refuses_a_lone_surrogate(make_client, pattern_type):
    client = make_client()
    token = _token(client)
    # Raw bytes: the test client will not encode a surrogate.
    fields = {"pattern": b"Cafe" + BAD + b"Guest", "pattern_type": pattern_type.encode()}
    body = b"".join(
        b'--x\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (k.encode(), v)
        for k, v in fields.items()
    )

    resp = client.post(
        "/allowlist/add",
        content=body + b"--x--\r\n",
        headers={
            "content-type": "multipart/form-data; boundary=x",
            CSRF_HEADER_NAME: token,
        },
    )

    assert resp.status_code == 400
    assert "invalid characters" in resp.text
    assert _saved(client) == []
    assert client.get("/allowlist").status_code == 200


@pytest.mark.parametrize(
    "field,message",
    [
        ("note", "note must not contain invalid characters"),
        ("pattern_type", "invalid pattern_type"),
        ("expires_at", "invalid expires_at"),
    ],
)
def test_add_refuses_a_lone_surrogate_in_the_other_fields(make_client, field, message):
    client = make_client()
    token = _token(client)
    fields = {"pattern": b"Cafe", "pattern_type": b"ssid", field: b"a" + BAD}
    body = b"".join(
        b'--x\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (k.encode(), v)
        for k, v in fields.items()
    )

    resp = client.post(
        "/allowlist/add",
        content=body + b"--x--\r\n",
        headers={
            "content-type": "multipart/form-data; boundary=x",
            CSRF_HEADER_NAME: token,
        },
    )

    assert resp.status_code == 400
    assert message in resp.text
    assert _saved(client) == []
    assert client.get("/allowlist").status_code == 200


def test_a_real_utf7_form_never_saves_a_surrogate(make_client):
    # "+2AA-" is UTF-7 for U+D800. A parser that honours the charset gets the
    # surrogate and the form is refused; one that does not saves the plain text.
    client = make_client()
    token = _token(client)
    body = b"".join(
        b'--x\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (k, v)
        for k, v in [(b"pattern", b"Cafe+2AA-Guest"), (b"pattern_type", b"ssid")]
    )

    resp = client.post(
        "/allowlist/add",
        content=body + b"--x--\r\n",
        headers={
            "content-type": "multipart/form-data; boundary=x; charset=utf-7",
            CSRF_HEADER_NAME: token,
        },
    )

    assert resp.status_code in (303, 400)
    assert _saved(client) == (["Cafe+2AA-Guest"] if resp.status_code == 303 else [])
    assert client.get("/allowlist").status_code == 200


def test_add_keeps_a_line_break_in_a_note(make_client):
    client = make_client()
    data = {
        CSRF_FORM_FIELD: _token(client),
        "pattern": "Cafe",
        "pattern_type": "ssid",
        "note": "first\nsecond",
    }
    assert client.post("/allowlist/add", data=data).status_code == 303
    assert _saved(client) == ["Cafe"]
