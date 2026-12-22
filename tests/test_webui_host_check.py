"""With no password, the UI answers only to names it was told about."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from lynceus.config import LOOPBACK_HOSTS, Config
from lynceus.db import Database
from lynceus.webui import host_check
from lynceus.webui.app import create_app
from lynceus.webui.auth import hash_password
from lynceus.webui.credentials import write_credentials

pytestmark = pytest.mark.webui


@pytest.fixture(autouse=True)
def _shipped_host_list(_allow_testclient_hostname, monkeypatch):
    """Undo conftest's extra name, so these tests see what operators get."""
    monkeypatch.setattr(host_check, "LOOPBACK_HOSTS", LOOPBACK_HOSTS)


@pytest.fixture
def make_client(tmp_path):
    dbs = []

    def make(password: bool = False, **settings) -> TestClient:
        cfg = Config(db_path=str(tmp_path / "s.db"), **settings)
        if password:
            write_credentials(cfg.resolved_ui_auth_path(), hash_password("a long test password"))
        db = Database(cfg.db_path)
        dbs.append(db)
        return TestClient(create_app(cfg, db), base_url="http://127.0.0.1:8765")

    yield make
    for db in dbs:
        db.close()


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1:8765", "localhost", "localhost:9000", "LOCALHOST.", "[::1]:8765", "192.168.1.5"],
)
def test_loopback_names_and_ip_addresses_work(make_client, host):
    assert make_client().get("/alerts", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    ["evil.example", "evil.example:8765", "127.0.0.1.evil.example", "localhost.evil.example",
     "testserver", "", "[evil.example]", "localhost@evil.example"],
)
@pytest.mark.parametrize(
    "path", ["/alerts", "/probes", "/export.zip", "/healthz.json", "/static/x"]
)
def test_any_other_name_is_refused(make_client, host, path):
    resp = make_client().get(path, headers={"Host": host})
    assert resp.status_code == 400
    assert "ui_allowed_hosts" in resp.text


def test_a_write_from_another_name_is_refused_before_csrf(make_client):
    resp = make_client().post("/allowlist/add", headers={"Host": "evil.example"})
    assert resp.status_code == 400


def test_a_second_host_header_cannot_slip_by(make_client):
    headers = [("Host", "localhost"), ("Host", "evil.example")]
    assert make_client().get("/alerts", headers=headers).status_code == 400


def test_a_configured_name_works_and_only_that_name(make_client):
    client = make_client(ui_allowed_hosts=["Pi.tailnet.ts.net"])
    assert client.get("/alerts", headers={"Host": "pi.tailnet.ts.net"}).status_code == 200
    assert client.get("/alerts", headers={"Host": "x.pi.tailnet.ts.net"}).status_code == 400


def test_with_a_password_any_name_reaches_the_login_page_but_no_data(make_client):
    client = make_client(password=True)
    assert client.get("/login", headers={"Host": "pi.lan"}).status_code == 200
    assert client.get("/export.zip", headers={"Host": "pi.lan"}).status_code == 401


def test_the_refused_name_cannot_forge_a_log_line(make_client, caplog):
    make_client().get("/alerts", headers={"Host": "evil\x1b[2J.example"})
    line = [r.getMessage() for r in caplog.records if "unknown host" in r.getMessage()]
    assert len(line) == 1 and "\x1b" not in line[0]


@pytest.mark.parametrize("bad", ["*", "http://pi.lan", "pi.lan:8765", "pi.lan/x", "", "*.lan"])
def test_only_plain_names_are_accepted_in_config(bad):
    with pytest.raises(ValidationError, match="ui_allowed_hosts"):
        Config(ui_allowed_hosts=[bad])
