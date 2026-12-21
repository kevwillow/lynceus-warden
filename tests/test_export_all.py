"""Whole-database export: every device, sighting and alert, with a SHA-256 manifest."""

from __future__ import annotations

import csv
import io
import json
import tempfile
import zipfile
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from lynceus import export_all
from lynceus.casefile.manifest import build_manifest
from lynceus.cli import export_all as cli
from lynceus.config import Config
from lynceus.db import Database
from lynceus.webui.app import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
A = "0a:00:00:00:00:01"
B = "0a:00:00:00:00:02"
DAY = 86400
T0 = 1_767_225_600  # 2026-01-01 00:00 UTC
NOW = T0 + 10 * DAY


def _seed(db):
    db.ensure_location("default", "Default")
    db.upsert_device(A, "wifi", "Acme", 1, T0)
    db.upsert_device(B, "ble", None, 1, T0 + 5 * DAY)
    db.insert_sighting(A, T0, -50, "Cafe", "default", gps=(42.36, -71.06, 10.0))
    db.insert_sighting(A, T0 + DAY, -61, None, "default")
    db.insert_sighting(B, T0 + 5 * DAY, -70, None, "default")
    db.add_alert(ts=T0 + DAY, rule_name="r1", mac=A, message="=HYPERLINK(1)", severity="high")
    db.add_alert(ts=T0 + 5 * DAY, rule_name="r2", mac=B, message="later", severity="low")


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "x.db"))
    _seed(d)
    yield d
    d.close()


def _rows(artifacts, name):
    return list(csv.DictReader(io.StringIO(artifacts[name].decode())))


def test_bundle_holds_the_data_a_readme_and_a_manifest_of_the_rest(db):
    art = export_all.build_artifacts(db, now_ts=NOW)
    assert set(art) == {
        "README.txt",
        "data/devices.csv",
        "data/sightings.csv",
        "data/alerts.csv",
        "manifest.json",
    }
    manifest = json.loads(art["manifest.json"])
    rest = {k: v for k, v in art.items() if k != "manifest.json"}
    assert manifest["manifest_sha256"] == build_manifest(rest)["manifest_sha256"]


def test_sightings_have_position_time_and_numeric_signal(db):
    rows = _rows(export_all.build_artifacts(db, now_ts=NOW), "data/sightings.csv")
    first = next(r for r in rows if r["mac"] == A and r["ssid"] == "Cafe")
    assert first["rssi"] == "-50"
    assert (first["gps_lat"], first["gps_lon"], first["gps_alt"]) == ("42.36", "-71.06", "10.0")
    assert first["time_utc"] == "2026-01-01T00:00:00Z"
    assert len(rows) == 3


def test_alert_text_is_still_guarded_against_formulas(db):
    rows = _rows(export_all.build_artifacts(db, now_ts=NOW), "data/alerts.csv")
    assert {r["message"] for r in rows} == {"'=HYPERLINK(1)", "later"}


def test_a_window_limits_sightings_alerts_and_devices(db):
    art = export_all.build_artifacts(db, now_ts=NOW, since_ts=T0, until_ts=T0 + 2 * DAY)
    assert {r["mac"] for r in _rows(art, "data/sightings.csv")} == {A}
    assert [r["rule_name"] for r in _rows(art, "data/alerts.csv")] == ["r1"]
    assert [r["mac"] for r in _rows(art, "data/devices.csv")] == [A]


def test_readme_says_what_it_is_and_is_not(db):
    readme = export_all.build_artifacts(db, now_ts=NOW)["README.txt"].decode()
    assert "Rows: devices 2, sightings 3, alerts 2." in readme
    assert "bystanders" in readme
    assert "scanner's position" in readme
    assert "have not changed since" in readme


def test_count_rows_matches_the_window(db):
    assert export_all.count_rows(db) == {"devices": 2, "sightings": 3, "alerts": 2}
    assert export_all.count_rows(db, since_ts=T0 + 4 * DAY) == {
        "devices": 1,
        "sightings": 1,
        "alerts": 1,
    }


# --- web --------------------------------------------------------------------


@pytest.fixture
def web():
    td = tempfile.mkdtemp()
    cfg = Config(db_path=td + "/w.db", rules_path=str(REPO_ROOT / "config" / "rules.yaml"))
    d = Database(cfg.db_path)
    _seed(d)
    yield TestClient(create_app(cfg, d), follow_redirects=False)
    d.close()


def test_export_page_shows_what_will_be_exported(web):
    page = web.get("/export").text
    assert "Download everything" in page
    assert "2 devices, 3 sightings and 2 alerts" in page


def test_export_zip_downloads_a_checkable_bundle(web):
    r = web.get("/export.zip")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    assert "attachment" in r.headers["content-disposition"]
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    names = zf.namelist()
    root = names[0].split("/")[0]
    files = {n[len(root) + 1 :]: zf.read(n) for n in names}
    manifest = json.loads(files.pop("manifest.json"))
    assert manifest["manifest_sha256"] == build_manifest(files)["manifest_sha256"]


def test_export_zip_with_a_window(web):
    r = web.get("/export.zip", params={"since": "2026-01-01", "until": "2026-01-02"})
    zf = zipfile.ZipFile(io.BytesIO(r.content))
    name = next(n for n in zf.namelist() if n.endswith("data/alerts.csv"))
    assert "r2" not in zf.read(name).decode()


@pytest.mark.parametrize(
    "params",
    [
        {"since": "yesterday"},
        {"until": "2026-13-01"},
        {"since": "2026-02-01", "until": "2026-01-01"},
    ],
)
def test_bad_dates_are_refused(web, params):
    assert web.get("/export.zip", params=params).status_code == 400


def test_too_big_for_the_web_points_to_the_cli(web, monkeypatch):
    monkeypatch.setattr(export_all, "MAX_WEB_ROWS", 2)
    r = web.get("/export.zip")
    assert r.status_code == 413
    assert "lynceus-export-all" in r.text


# --- CLI --------------------------------------------------------------------


def test_cli_writes_a_bundle_directory(db, tmp_path, capsys):
    out = tmp_path / "out"
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out)]) == 0
    (root,) = list(out.iterdir())
    assert (root / "data" / "sightings.csv").exists()
    manifest = json.loads((root / "manifest.json").read_text())
    assert manifest["manifest_sha256"] in capsys.readouterr().out


def test_cli_refuses_to_merge_into_an_existing_bundle(db, tmp_path):
    out = tmp_path / "out"
    args = ["--db", str(tmp_path / "x.db"), "--out", str(out)]
    assert cli.main(args) == 0
    assert cli.main(args) == 1
    assert cli.main([*args, "--force"]) == 0


def test_cli_refuses_a_database_that_does_not_exist(tmp_path):
    assert cli.main(["--db", str(tmp_path / "nope.db"), "--out", str(tmp_path)]) == 1
    assert not (tmp_path / "nope.db").exists()
