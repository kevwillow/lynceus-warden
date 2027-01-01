"""Web UI form handling: text that is not UTF-8, cut-off bodies, checkbox values."""

from __future__ import annotations

import asyncio
import getpass
import hashlib
import html
import io
import re
import socket
import threading
import time
from urllib.parse import urlencode

import pytest
import uvicorn
import yaml
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from lynceus import gps_setting, presence
from lynceus.allowlist import derive_ui_path
from lynceus.cli import ui_passwd
from lynceus.config import Config
from lynceus.db import Database
from lynceus.webui import auth
from lynceus.webui.app import create_app
from lynceus.webui.credentials import load_credentials, write_credentials
from lynceus.webui.csrf import (
    CSRF_COOKIE_NAME,
    CSRF_FORM_FIELD,
    CSRF_HEADER_NAME,
    CSRFMiddleware,
)
from tests.surrogate_forms import BAD, surrogates_arrive

PASSWORD = "correct horse battery"
FORM = "application/x-www-form-urlencoded"


@pytest.fixture(scope="module")
def stored_hash():
    return auth.hash_password(PASSWORD)


@pytest.fixture
def make_client(tmp_path, stored_hash, monkeypatch):
    surrogates_arrive(monkeypatch)
    opened = []

    def build(*, entries: list | None = None, password: bool = False):
        primary = tmp_path / "allowlist.yaml"
        primary.write_text("entries: []\n", encoding="utf-8")
        if entries is not None:
            derive_ui_path(primary).write_text(
                yaml.safe_dump({"entries": entries}), encoding="utf-8"
            )
        config = Config(db_path=str(tmp_path / "ui.db"), allowlist_path=str(primary))
        db = Database(config.db_path)
        db.ensure_location("default", "Default")
        if password:
            write_credentials(config.resolved_ui_auth_path(), stored_hash)
        app = create_app(config, db)
        client = TestClient(app, follow_redirects=False, raise_server_exceptions=False)
        client.ui_file = derive_ui_path(primary)
        client.db = db
        opened.append((client, db))
        return client

    yield build
    for client, db in opened:
        client.close()
        db.close()


def _token(client) -> str:
    client.get("/login")
    client.get("/healthz")
    return client.cookies[CSRF_COOKIE_NAME]


def _saved(client) -> list[str]:
    if not client.ui_file.exists():
        return []
    data = yaml.safe_load(client.ui_file.read_text(encoding="utf-8"))
    return [e["pattern"] for e in data["entries"]]


def _multipart(client, path, fields: dict, *, charset="utf-8", token=None, extra=b""):
    body = b"".join(
        b'--x\r\nContent-Disposition: form-data; name="%s"\r\n\r\n%s\r\n' % (k.encode(), v)
        for k, v in fields.items()
    )
    return client.post(
        path,
        content=body + extra + b"--x--\r\n",
        headers={
            "content-type": f"multipart/form-data; boundary=x; charset={charset}",
            CSRF_HEADER_NAME: token or _token(client),
        },
    )


# --- 1: the password ---------------------------------------------------------


@pytest.mark.parametrize("password", ["\ud800", "correct horse battery\udcff"])
def test_a_password_that_is_not_utf8_is_wrong_and_costs_one_scrypt(
    password, stored_hash, monkeypatch
):
    calls = []
    real = hashlib.scrypt
    monkeypatch.setattr(hashlib, "scrypt", lambda *a, **k: calls.append(1) or real(*a, **k))

    assert auth.verify_password(password, stored_hash) is False
    assert len(calls) == 1
    assert auth.verify_against_configured(password, stored_hash) is False
    assert auth.verify_against_configured(password, None) is False
    assert len(calls) == 3


def test_hashing_a_password_that_is_not_utf8_is_refused():
    with pytest.raises(auth.PasswordError, match="not valid UTF-8"):
        auth.hash_password("long enough password\ud800")


def _passwd(tmp_path, *args):
    cfg = tmp_path / "lynceus.yaml"
    cfg.write_text(f"db_path: {tmp_path / 'ui.db'}\n", encoding="utf-8")
    return ui_passwd.main(["--config", str(cfg), *args])


@pytest.mark.parametrize(
    "stdin",
    [
        lambda: io.StringIO("long enough password\udcff\n"),
        lambda: io.TextIOWrapper(io.BytesIO(b"long enough password\xff\n"), encoding="utf-8"),
    ],
    ids=["escaped-byte", "decode-error"],
)
def test_ui_passwd_refuses_stdin_that_is_not_utf8(tmp_path, monkeypatch, capsys, stdin):
    monkeypatch.setattr("sys.stdin", stdin())
    assert _passwd(tmp_path, "--stdin") == 1
    assert "not valid UTF-8" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["lynceus.yaml"]


def test_ui_passwd_refuses_a_typed_password_that_is_not_utf8(tmp_path, monkeypatch, capsys):
    def undecodable(prompt):
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")

    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr(getpass, "getpass", undecodable)
    assert _passwd(tmp_path) == 1
    assert "not valid UTF-8" in capsys.readouterr().err


def _send_password(client, way: str, password: str):
    token = _token(client)
    fields = {CSRF_FORM_FIELD: token, "password": password}
    if way == "urlencoded-form-token":
        return client.post("/login", data=fields)
    if way == "urlencoded-header-token":
        return client.post(
            "/login", data={"password": password}, headers={CSRF_HEADER_NAME: token}
        )
    charset = "utf-7" if way == "multipart-utf-7" else "utf-8"
    raw = BAD if way == "multipart-not-utf8" else password.encode()
    return _multipart(client, "/login", {"password": raw}, charset=charset, token=token)


@pytest.mark.parametrize(
    "way",
    [
        "urlencoded-form-token",
        "urlencoded-header-token",
        "multipart",
        "multipart-utf-7",
        "multipart-not-utf8",
    ],
)
def test_five_failed_tries_lock_out_however_the_password_is_sent(make_client, way):
    client = make_client(password=True)
    for _ in range(5):
        resp = _send_password(client, way, "wrong password!")
        assert resp.status_code == 401
        assert "Too many" not in resp.text
    resp = _send_password(client, "urlencoded-form-token", PASSWORD)
    assert resp.status_code == 429


# --- 2: text that is not UTF-8 elsewhere -------------------------------------


@pytest.mark.parametrize("password,status", [(PASSWORD, 303), ("wrong password!", 401)])
def test_login_next_that_is_not_utf8_becomes_the_default(make_client, password, status):
    client = make_client(password=True)
    resp = _multipart(
        client, "/login", {"password": password.encode(), "next": b"/alerts" + BAD}
    )
    assert resp.status_code == status
    if status == 303:
        assert resp.headers["location"] == "/"


#: Forms read with ``request.form()``, which the route signature does not list.
MANUAL_FIELDS = {
    "/presence/config": [
        "enabled",
        "mode",
        "min_rssi_wifi",
        "min_rssi_ble",
        "window_start_0",
        "window_end_0",
        "cooldown_minutes",
        "severity",
        "home_bssids",
    ],
    "/settings/sighting-gps": ["on"],
    "/settings/sighting-gps/clear": ["confirm"],
}
PATH_VALUES = {
    "{alert_id}": "1",
    "{entry_id}": "1",
    "{mac:path}": "aa:bb:cc:dd:ee:01",
    "{rule_type}": "watchlist_mac",
}


def _post_fields(app):
    """(route path, concrete URL, field) for every field of every POST route."""
    for route in app.routes:
        if not isinstance(route, APIRoute) or "POST" not in route.methods:
            continue
        url = route.path
        for name, value in PATH_VALUES.items():
            url = url.replace(name, value)
        declared = [f.alias for f in route.dependant.body_params]
        # "extra" stands for a field no route knows, so routes with none are sent one.
        for field in declared + MANUAL_FIELDS.get(route.path, []) + ["extra"]:
            yield route.path, url, field


def test_every_post_field_that_is_not_utf8_is_refused(make_client):
    client = make_client(password=True)
    token = _token(client)
    assert client.post(
        "/login", data={CSRF_FORM_FIELD: token, "password": PASSWORD}
    ).status_code == 303
    checked, wrong = [], []
    for path, url, field in _post_fields(client.app):
        if path == "/login" and field in ("password", "next"):
            continue  # covered above
        # /logout would end the session the rest of the loop needs.
        if path == "/logout":
            continue
        resp = _multipart(client, url, {field: b"a" + BAD}, token=client.cookies[CSRF_COOKIE_NAME])
        checked.append((path, field))
        if resp.status_code != 400 and not (path == "/login" and resp.status_code == 401):
            wrong.append((path, field, resp.status_code))
    assert wrong == []
    assert len({path for path, _ in checked}) >= 30
    assert _saved(client) == []


def test_logout_field_that_is_not_utf8_is_refused(make_client):
    client = make_client(password=True)
    token = _token(client)
    client.post("/login", data={CSRF_FORM_FIELD: token, "password": PASSWORD})
    resp = _multipart(client, "/logout", {"extra": BAD}, token=client.cookies[CSRF_COOKIE_NAME])
    assert resp.status_code == 400


@pytest.mark.parametrize("field", ["q", "source", "status", "type", "entry_keys"])
def test_bulk_remove_with_text_that_is_not_utf8_removes_nothing(make_client, field):
    client = make_client(entries=[{"pattern": "Cafe", "pattern_type": "ssid"}])
    fields = {"entry_keys": b"ssid:Cafe", field: b"ssid:Cafe" + BAD}
    resp = _multipart(client, "/allowlist/bulk_remove", fields)
    assert resp.status_code == 400
    assert _saved(client) == ["Cafe"]


def test_a_file_name_that_is_not_utf8_is_refused(make_client):
    part = (
        b'--x\r\nContent-Disposition: form-data; name="f"; filename="%s"\r\n\r\nz\r\n' % BAD
    )
    resp = _multipart(make_client(), "/alerts/1/ack", {}, extra=part)
    assert resp.status_code == 400


@pytest.mark.parametrize("charset", ["undefined", "punycode"])
@pytest.mark.parametrize("path", ["/presence/config", "/settings/sighting-gps"])
def test_a_form_naming_an_odd_charset_turns_nothing_on(make_client, path, charset):
    client = make_client()
    resp = _multipart(client, path, {"on": b"\\ud800"}, charset=charset)
    if path == "/settings/sighting-gps" and resp.status_code == 303:
        # A parser that reads it anyway sees plain text, which is not "1".
        assert "gps=off" in resp.headers["location"]
    else:
        assert resp.status_code == 400
    assert not gps_setting.is_enabled(client.db)
    assert presence.load_config(client.db) is None


# --- 3: a body cut off part way ----------------------------------------------


@pytest.mark.parametrize("token_in", ["header", "form"])
def test_a_cut_off_body_never_reaches_the_app(token_in):
    reached, sent = [], []
    headers = [(b"cookie", f"{CSRF_COOKIE_NAME}=t".encode()), (b"content-type", FORM.encode())]
    if token_in == "header":
        headers.append((CSRF_HEADER_NAME.lower().encode(), b"t"))
    messages = [
        {"type": "http.request", "body": b"_csrf=t&pattern=Caf", "more_body": True},
        {"type": "http.disconnect"},
    ]

    async def app(scope, receive, send):
        reached.append(await receive())

    async def receive():
        return messages.pop(0)

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/allowlist/add", "headers": headers}
    asyncio.run(CSRFMiddleware(app)(scope, receive, send))

    assert reached == []
    assert sent == []


@pytest.mark.parametrize("token_in", ["header", "form"])
def test_a_cut_off_add_saves_nothing_over_a_real_socket(make_client, token_in):
    client = make_client()
    token = _token(client)
    handled = threading.Event()

    async def app(scope, receive, send):
        await client.app(scope, receive, send)
        if scope.get("method") == "POST":
            handled.set()

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="off"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
    thread.start()
    try:
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.1)
        assert server.started

        body = urlencode(
            {CSRF_FORM_FIELD: token, "pattern_type": "ssid", "pattern": "Cafe"}
        ).encode()
        head = (
            "POST /allowlist/add HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Cookie: {CSRF_COOKIE_NAME}={token}\r\nContent-Type: {FORM}\r\n"
            # Promise more than is sent: the rest of the pattern never arrives.
            f"Content-Length: {len(body) + 6}\r\n"
        )
        if token_in == "header":
            head += f"{CSRF_HEADER_NAME}: {token}\r\n"
        with socket.create_connection(listener.getsockname()) as conn:
            conn.sendall(head.encode() + b"\r\n" + body)
        assert handled.wait(10)
    finally:
        server.should_exit = True
        thread.join(10)
        listener.close()

    assert _saved(client) == []


# --- 4: removing saved entries with their checkbox ---------------------------

LINE_BREAKS = ["a\nb", "a\rb", "a\r\nb", "a\x00b", "a%000ab", "a\ud800b", "a?b"]


def _checkbox_values(client) -> list[str]:
    page = client.get("/allowlist")
    assert page.status_code == 200
    return [html.unescape(v) for v in re.findall(r'name="entry_keys" value="([^"]*)"', page.text)]


@pytest.mark.parametrize("pattern_type", ["ssid", "ble_local_name"])
def test_each_checkbox_removes_exactly_its_own_entry(make_client, pattern_type):
    client = make_client(
        entries=[{"pattern": p, "pattern_type": pattern_type} for p in LINE_BREAKS]
    )
    values = _checkbox_values(client)
    assert len(set(values)) == len(LINE_BREAKS)
    # Nothing a browser rewrites when it sends a form.
    assert not any(c in v for v in values for c in "\r\n\x00")

    left = list(LINE_BREAKS)
    for pattern, value in zip(LINE_BREAKS, values, strict=True):
        resp = client.post(
            "/allowlist/bulk_remove",
            data={CSRF_FORM_FIELD: client.cookies[CSRF_COOKIE_NAME], "entry_keys": value},
        )
        assert resp.status_code == 303
        left.remove(pattern)
        assert _saved(client) == left


def test_an_expired_entry_that_is_not_utf8_still_renders(make_client):
    # The clock warning prints patterns too.
    client = make_client(
        entries=[
            {"pattern": "new\ud800", "pattern_type": "ssid", "added_at": 2_000_000},
            {
                "pattern": "old\ud800",
                "pattern_type": "ssid",
                "added_at": 1_000_000,
                "expires_at": 1_000_060,
                "note": "n\ud800",
            },
        ]
    )
    page = client.get("/allowlist")
    assert page.status_code == 200
    assert "disagrees" in page.text


@pytest.mark.parametrize(
    "plain,other",
    [("a%0041", "aA"), ("50%0025", "50%"), ("x%000ay", "x\ny")],
)
def test_a_value_from_an_older_page_is_taken_as_written(make_client, plain, other):
    client = make_client(
        entries=[{"pattern": p, "pattern_type": "ssid"} for p in (plain, other)]
    )
    resp = client.post(
        "/allowlist/bulk_remove",
        data={CSRF_FORM_FIELD: _token(client), "entry_keys": f"ssid:{plain}"},
    )
    assert resp.status_code == 303
    assert _saved(client) == [other]


def test_a_surrogate_does_not_stand_for_a_question_mark(make_client, monkeypatch):
    client = make_client(password=True)
    write_credentials(
        client.app.state.config.resolved_ui_auth_path(),
        auth.hash_password("correct horse?battery"),
    )
    client.app.state.credentials = load_credentials(
        client.app.state.config.resolved_ui_auth_path()
    )
    counted = []
    real = client.app.state.login_limiter.record_failure
    monkeypatch.setattr(
        client.app.state.login_limiter,
        "record_failure",
        lambda who: counted.append(who) or real(who),
    )

    resp = _multipart(client, "/login", {"password": b"correct horse" + BAD + b"battery"})

    assert resp.status_code == 401
    assert len(counted) == 1


# --- the request token -------------------------------------------------------


@pytest.mark.parametrize("path", ["/login", "/allowlist/add"])
def test_a_wrong_header_token_is_refused(make_client, path):
    client = make_client(password=path == "/login")
    _token(client)
    resp = client.post(
        path,
        data={"password": "x", "pattern": "Cafe", "pattern_type": "ssid"},
        headers={CSRF_HEADER_NAME: "not-the-token"},
    )
    assert resp.status_code == 403
    assert _saved(client) == []


@pytest.mark.parametrize("path", ["/login", "/allowlist/add"])
def test_a_form_token_under_another_content_type_is_refused(make_client, path):
    client = make_client(password=path == "/login")
    body = urlencode(
        {CSRF_FORM_FIELD: _token(client), "pattern": "Cafe", "pattern_type": "ssid"}
    )
    resp = client.post(path, content=body, headers={"content-type": "text/plain"})
    assert resp.status_code == 403
    assert _saved(client) == []
