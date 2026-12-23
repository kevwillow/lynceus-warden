"""Whole-database export: every device, sighting and alert, with a SHA-256 manifest."""

from __future__ import annotations

import csv
import io
import json
import os
import shutil
import signal
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from lynceus import export_all, gps_setting
from lynceus.casefile.manifest import build_manifest
from lynceus.cli import export_all as cli
from lynceus.cli import export_case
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
    gps_setting.set_enabled(db, True)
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


def _build(db, **kw):
    """The bundle as {name: bytes}, without its root directory."""
    zf = zipfile.ZipFile(io.BytesIO(export_all.build_zip_bytes(db, **kw)))
    return {n.split("/", 1)[1]: zf.read(n) for n in zf.namelist()}


def _rows(artifacts, name):
    return list(csv.DictReader(io.StringIO(artifacts[name].decode())))


def test_bundle_holds_the_data_a_readme_and_a_manifest_of_the_rest(db):
    art = _build(db, now_ts=NOW)
    assert set(art) == {
        "README.txt",
        "data/devices.csv",
        "data/sightings.csv",
        "data/alerts.csv",
        "data/locations.csv",
        "manifest.json",
    }
    manifest = json.loads(art["manifest.json"])
    rest = {k: v for k, v in art.items() if k != "manifest.json"}
    assert manifest["manifest_sha256"] == build_manifest(rest)["manifest_sha256"]


def test_sightings_have_position_time_and_numeric_signal(db):
    rows = _rows(_build(db, now_ts=NOW), "data/sightings.csv")
    first = next(r for r in rows if r["mac"] == A and r["ssid"] == "Cafe")
    assert first["rssi"] == "-50"
    assert (first["gps_lat"], first["gps_lon"], first["gps_alt"]) == ("42.36", "-71.06", "10.0")
    assert first["time_utc"] == "2026-01-01T00:00:00Z"
    assert len(rows) == 3


def test_alert_text_is_still_guarded_against_formulas(db):
    rows = _rows(_build(db, now_ts=NOW), "data/alerts.csv")
    assert {r["message"] for r in rows} == {"'=HYPERLINK(1)", "later"}


def test_a_window_limits_sightings_alerts_and_devices(db):
    art = _build(db, now_ts=NOW, since_ts=T0, until_ts=T0 + 2 * DAY)
    assert {r["mac"] for r in _rows(art, "data/sightings.csv")} == {A}
    assert [r["rule_name"] for r in _rows(art, "data/alerts.csv")] == ["r1"]
    assert [r["mac"] for r in _rows(art, "data/devices.csv")] == [A]


def test_readme_says_what_it_is_and_is_not(db):
    readme = _build(db, now_ts=NOW)["README.txt"].decode()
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


def test_a_window_keeps_lifetime_and_exported_counts_apart(db):
    """A January export must not pass off February activity as January's."""
    (dev,) = _rows(_build(db, now_ts=NOW, until_ts=T0 + 10), "data/devices.csv")
    assert (dev["exported_sightings"], dev["exported_last_utc"]) == ("1", "2026-01-01T00:00:00Z")
    db.insert_sighting(A, T0 + 2 * DAY, -50, None, "default")
    (dev,) = _rows(_build(db, now_ts=NOW, until_ts=T0 + 10), "data/devices.csv")
    assert dev["exported_sightings"] == "1"


def test_a_device_alerted_on_in_the_window_is_listed_without_sightings(db):
    db.add_alert(ts=T0 + 3 * DAY, rule_name="r3", mac=B, message="m", severity="low")
    art = _build(db, now_ts=NOW, since_ts=T0 + 3 * DAY, until_ts=T0 + 3 * DAY)
    rows = _rows(art, "data/devices.csv")
    assert [(r["mac"], r["exported_sightings"]) for r in rows] == [(B, "0")]


def test_readme_says_evidence_is_left_out(db):
    art = _build(db, now_ts=NOW)
    assert "Evidence records" in art["README.txt"].decode()
    assert "not a backup" in art["README.txt"].decode()
    assert {r["has_evidence"] for r in _rows(art, "data/alerts.csv")} == {"0"}


def test_every_table_comes_from_one_moment(db, tmp_path, monkeypatch):
    """The daemon writes while an export runs. A device that arrives after
    devices.csv was read must not turn up in sightings.csv."""
    other = Database(str(tmp_path / "x.db"))
    real = export_all.export_query
    late = "0a:00:00:00:00:09"

    def export_query(table, since_ts, until_ts):
        if table == "sightings":
            other.upsert_device(late, "wifi", None, 1, T0)
            other.insert_sighting(late, T0, -40, None, "default")
        return real(table, since_ts, until_ts)

    monkeypatch.setattr(export_all, "export_query", export_query)
    art = _build(db, now_ts=NOW)
    other.close()
    assert late not in art["data/sightings.csv"].decode()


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
    assert "Download devices, sightings and alerts" in page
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


def test_few_but_huge_rows_are_refused_too(web, monkeypatch):
    monkeypatch.setattr(export_all, "MAX_WEB_BYTES", 500)
    assert web.get("/export.zip").status_code == 413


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


def _out(tmp_path):
    out = tmp_path / "out"
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out)]) == 0
    (root,) = out.iterdir()
    return out, root


@pytest.mark.parametrize("extra", ["thesis.txt", "data/extra.csv"])
def test_force_never_deletes_a_directory_holding_anything_else(db, tmp_path, capsys, extra):
    out, root = _out(tmp_path)
    (root / extra).write_text("not ours")
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"]) == 1
    assert (root / extra).read_text() == "not ours"
    assert "even with --force" in capsys.readouterr().err


def test_force_never_deletes_a_directory_with_someone_elses_manifest(db, tmp_path):
    out, root = _out(tmp_path)
    (root / "manifest.json").write_text('{"name": "my web app"}')
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"]) == 1
    assert (root / "data" / "alerts.csv").exists()


def test_a_failed_replacement_keeps_the_earlier_export(db, tmp_path, monkeypatch):
    out, root = _out(tmp_path)
    before = (root / "manifest.json").read_bytes()

    def full(*a, **k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(export_all, "_readme", full)
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"]) == 1
    assert [p.name for p in out.iterdir()] == [root.name]
    assert (root / "manifest.json").read_bytes() == before


def test_ctrl_c_during_the_swap_keeps_the_earlier_export(db, tmp_path, monkeypatch):
    out = tmp_path / "out"
    root, _ = export_all.write_directory(db, out, now_ts=NOW)
    before = (root / "manifest.json").read_bytes()
    real, calls = Path.rename, []

    def rename(self, target):
        calls.append(target)
        if len(calls) == 2:  # the old export is aside, the new one not yet in place
            raise KeyboardInterrupt
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(KeyboardInterrupt):
        export_all.write_directory(db, out, now_ts=NOW, overwrite=True)
    assert (root / "manifest.json").read_bytes() == before
    assert [p.name for p in out.iterdir()] == [root.name]


def test_readme_explains_the_added_apostrophe_and_what_else_is_left_out(db):
    readme = " ".join(_build(db, now_ts=NOW)["README.txt"].decode().split())
    assert "has a ' put in front of it" in readme
    assert "home presence settings" in readme


def test_cli_reports_a_file_that_is_not_a_database(tmp_path, capsys):
    junk = tmp_path / "junk.db"
    junk.write_text("not a database " * 100)
    assert cli.main(["--db", str(junk), "--out", str(tmp_path / "out")]) == 1
    assert "could not read" in capsys.readouterr().err


def test_readme_counts_rows_dated_after_the_export(db):
    readme = " ".join(_build(db, now_ts=NOW)["README.txt"].decode().split())
    assert "dated after this export" not in readme
    db.insert_sighting(A, NOW + 9 * DAY, -50, None, "default")
    db.add_alert(ts=NOW + 9 * DAY, rule_name="r", mac=A, message="m", severity="low")
    db.insert_sighting(A, NOW + 5, -50, None, "default")  # written while exporting
    art = _build(db, now_ts=NOW, since_ts=T0)
    readme = " ".join(art["README.txt"].decode().split())
    assert "2 row(s) are dated after this export was made" in readme
    assert "to the time of export" not in readme
    assert len(_rows(art, "data/sightings.csv")) == 5  # kept, not dropped


@pytest.mark.parametrize("command", [cli, export_case])
@pytest.mark.parametrize(
    "kind", ["empty", "customers (id)", "schema_migrations (version, applied_at)"]
)
def test_a_file_that_is_not_ours_is_refused_and_left_alone(tmp_path, capsys, command, kind):
    path = tmp_path / "other.db"
    path.touch()
    if kind != "empty":
        conn = sqlite3.connect(path)
        conn.execute(f"CREATE TABLE {kind}")
        conn.execute(f"INSERT INTO {kind.split()[0]} DEFAULT VALUES")
        conn.commit()
        conn.close()
    before = path.read_bytes()
    args = ["--db", str(path), "--out", str(tmp_path / "out")]
    assert command.main([A, *args] if command is export_case else args) == 1
    assert "not a Lynceus database" in capsys.readouterr().err
    assert path.read_bytes() == before
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_being_killed_leaves_no_partial_export(db, tmp_path, monkeypatch, signum):
    def killed(**kw):
        os.kill(os.getpid(), signum)
        time.sleep(5)

    previous = signal.getsignal(signum)
    monkeypatch.setattr(export_all, "_readme", killed)
    out = tmp_path / "out"
    with pytest.raises(SystemExit) as exc:
        cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out)])
    assert exc.value.code == 128 + signum
    assert list(out.iterdir()) == []
    assert signal.getsignal(signum) == previous


def test_force_keeps_an_export_that_was_edited(db, tmp_path, capsys):
    out, root = _out(tmp_path)
    with (root / "data" / "alerts.csv").open("a") as fh:
        fh.write("my notes\n")
    args = ["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"]
    assert cli.main(args) == 1
    assert "not an unmodified lynceus export" in capsys.readouterr().err
    assert "my notes" in (root / "data" / "alerts.csv").read_text()


def test_force_keeps_an_export_whose_manifest_was_edited(db, tmp_path, capsys):
    out, root = _out(tmp_path)
    manifest = json.loads((root / "manifest.json").read_text())
    manifest["manifest_sha256"] = "0" * 64
    (root / "manifest.json").write_text(json.dumps(manifest))
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"]) == 1


@pytest.mark.parametrize("when", ["cleanup", "twice"])
def test_a_signal_at_the_worst_moment(db, tmp_path, monkeypatch, when):
    """During the cleanup after the swap, or a second one while the first is handled."""
    out, root = _out(tmp_path)
    before = sorted(p.name for p in root.rglob("*"))
    rmtree, hits = shutil.rmtree, []

    def interrupted(path, **kw):
        hits.append(path)
        if len(hits) == 1:
            os.kill(os.getpid(), signal.SIGTERM)
            time.sleep(1)
        rmtree(path, **kw)

    def killed(**kw):
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(1)

    monkeypatch.setattr(export_all.shutil, "rmtree", interrupted)
    if when == "twice":
        monkeypatch.setattr(export_all, "_readme", killed)
    with pytest.raises(SystemExit):
        cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"])
    assert [p.name for p in out.iterdir()] == [root.name]  # nothing hidden left behind
    assert sorted(p.name for p in root.rglob("*")) == before


def test_the_size_limit_page_blames_the_size(web, monkeypatch):
    monkeypatch.setattr(export_all, "MAX_WEB_BYTES", 100)
    page = web.get("/export.zip").text
    assert "over 64 MB" in page and "rows, more than" not in page
    assert "64 MB" in web.get("/export").text


def test_zip_entries_are_readable_after_unzip(db):
    zf = zipfile.ZipFile(io.BytesIO(export_all.build_zip_bytes(db, now_ts=NOW)))
    assert {i.external_attr >> 16 for i in zf.infolist()} == {0o644}


def test_readme_warns_about_spreadsheets_and_withheld_evidence(db):
    readme = " ".join(_build(db, now_ts=NOW)["README.txt"].decode().split())
    assert "set every column to text" in readme
    assert "marked do not publish" in readme
