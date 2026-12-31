"""The settings page turns GPS per sighting on and off, and can delete what it stored."""

from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from lynceus import gps_setting
from lynceus.config import Config
from lynceus.db import Database
from lynceus.webui.app import create_app
from lynceus.webui.csrf import CSRF_COOKIE_NAME, CSRF_FORM_FIELD

REPO_ROOT = Path(__file__).resolve().parents[1]
MAC = "0a:00:00:00:00:01"
T = 1_700_000_100


@pytest.fixture()
def env():
    td = tempfile.mkdtemp()
    cfg = Config(db_path=td + "/s.db", rules_path=str(REPO_ROOT / "config" / "rules.yaml"))
    db = Database(cfg.db_path)
    db.ensure_location("default", "Default")
    db.upsert_device(MAC, "wifi", None, 1, T)
    client = TestClient(create_app(cfg, db), follow_redirects=False)
    client.get("/settings")
    yield client, db
    db.close()


def _insert_position(db, gps):
    """Store one sighting with a position, and leave the switch off again."""
    gps_setting.set_enabled(db, True)
    db.insert_sighting(MAC, T, -50, None, "default", gps=gps)
    gps_setting.set_enabled(db, False)


def _post(client, path, data=None):
    body = dict(data or {})
    body[CSRF_FORM_FIELD] = client.cookies.get(CSRF_COOKIE_NAME)
    return client.post(path, data=body)


def test_page_says_off_by_default_and_offers_to_turn_it_on(env):
    client, _ = env
    page = client.get("/settings").text
    assert "GPS with every sighting" in page
    assert "Turn on GPS recording" in page
    assert "Turn off GPS recording" not in page


def test_export_page_owns_up_to_stored_positions_after_turning_it_off(env):
    client, db = env
    assert "No sighting has a stored position" in client.get("/export").text
    _insert_position(db, (52.1, 4.1, None))
    page = " ".join(client.get("/export").text.split())
    assert "1 sighting has a stored position, and the download includes it" in page
    assert "No sighting has" not in page


def test_turn_on_then_off(env):
    client, db = env
    r = _post(client, "/settings/sighting-gps", {"on": "1"})
    assert r.status_code == 303
    assert gps_setting.is_enabled(db) is True
    page = client.get(r.headers["location"]).text
    assert "Turn off GPS recording" in page
    assert "your own movements" in page
    _post(client, "/settings/sighting-gps", {"on": "0"})
    assert gps_setting.is_enabled(db) is False


def test_anything_but_1_turns_it_off(env):
    client, db = env
    gps_setting.set_enabled(db, True)
    _post(client, "/settings/sighting-gps", {"on": "true"})
    assert gps_setting.is_enabled(db) is False


def test_without_csrf_token_nothing_changes(env):
    client, db = env
    r = client.post("/settings/sighting-gps", data={"on": "1"})
    assert r.status_code == 403
    assert gps_setting.is_enabled(db) is False


def test_page_counts_stored_fixes(env):
    client, db = env
    _insert_position(db, (42.36, -71.06, None))
    db.insert_sighting(MAC, T + 5, -50, None, "default")
    assert "1 sighting has a stored position" in client.get("/settings").text


def test_clear_needs_the_confirm_box(env):
    client, db = env
    _insert_position(db, (42.36, -71.06, None))
    r = _post(client, "/settings/sighting-gps/clear")
    assert r.status_code == 400
    assert db._conn.execute("SELECT gps_lat FROM sightings").fetchone()[0] == 42.36


def test_clear_with_confirm_deletes_every_coordinate(env):
    client, db = env
    _insert_position(db, (42.36, -71.06, None))
    r = _post(client, "/settings/sighting-gps/clear", {"confirm": "yes"})
    assert r.status_code == 303
    assert db._conn.execute("SELECT gps_lat FROM sightings").fetchone()[0] is None
    assert "stored positions were deleted" in client.get(r.headers["location"]).text


def test_page_says_when_deleted_values_are_still_in_the_log_file(env, monkeypatch):
    client, db = env
    _insert_position(db, (42.36, -71.06, None))
    reader = sqlite3.connect(db._conn.execute("PRAGMA database_list").fetchone()["file"])
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM sightings").fetchone()
    db._conn.execute("PRAGMA busy_timeout = 50")
    try:
        r = _post(client, "/settings/sighting-gps/clear", {"confirm": "yes"})
    finally:
        reader.close()
    page = client.get(r.headers["location"]).text
    assert "stored positions were deleted" in page
    assert "Restart every Lynceus service" in page


@pytest.mark.parametrize("path", ["/settings/sighting-gps", "/settings/sighting-gps/clear"])
def test_a_locked_database_changes_nothing_and_says_so(env, path):
    client, db = env
    _insert_position(db, (42.36, -71.06, None))
    writer = sqlite3.connect(db._conn.execute("PRAGMA database_list").fetchone()["file"])
    writer.execute("BEGIN IMMEDIATE")
    db._conn.execute("PRAGMA busy_timeout = 50")
    try:
        r = _post(client, path, {"on": "1", "confirm": "yes"})
    finally:
        writer.close()
    assert r.status_code == 303
    assert "did not finish" in client.get(r.headers["location"]).text
    assert gps_setting.is_enabled(db) is False
    assert db.sighting_gps_summary()["count"] == 1
