"""Whole-database export: every device, sighting and alert, with a SHA-256 manifest."""

from __future__ import annotations

import csv
import io
import json
import math
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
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


def test_readme_says_which_columns_are_not_checked(db, tmp_path):
    _spoil(tmp_path / "x.db", "sightings", "rssi", "loud")
    art = _build(db, now_ts=NOW)
    assert "loud" in art["data/sightings.csv"].decode()
    readme = " ".join(art["README.txt"].decode().split())
    assert "Only the time columns are checked" in readme
    assert "written as it is stored" in readme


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


# --- the swap never loses the earlier export ---------------------------------


def _tree(root):
    """Every path under ``root`` with its bytes, or a link's target."""
    out = {}
    for p in [root, *sorted(root.rglob("*"))]:
        if p.is_symlink():
            out[p.relative_to(root)] = ("link", os.readlink(p))
        else:
            out[p.relative_to(root)] = p.read_bytes() if p.is_file() else "dir"
    return out


def _earlier(db, tmp_path):
    out = tmp_path / "out"
    root, _ = export_all.write_directory(db, out, now_ts=NOW)
    db.insert_sighting(A, T0 + 3 * DAY, -40, None, "default")  # the new one differs
    return out, root, _tree(root)


def _fail_renames(monkeypatch, *which, error=OSError, after=False):
    """The n-th Path.rename calls raise ``error``, before or after renaming."""
    real, calls = Path.rename, []

    def rename(self, target):
        calls.append(target)
        hit = len(calls) in which
        if hit and not after:
            raise error(f"planted {len(calls)}")
        result = real(self, target)
        if hit:
            raise error(f"planted {len(calls)}")
        return result

    monkeypatch.setattr(Path, "rename", rename)


def _kept(out):
    (work,) = [p for p in out.iterdir() if p.name.startswith(".")]
    return work


def _force(tmp_path, out):
    try:
        return cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"])
    except (KeyboardInterrupt, SystemExit) as exc:  # would end the whole pytest run
        raise AssertionError(f"the command did not handle {exc!r}") from exc


def _cli_day(monkeypatch):
    monkeypatch.setattr(cli.time, "time", lambda: NOW)


@pytest.mark.parametrize("which", [(1,), (2,)])
def test_one_failed_rename_leaves_the_earlier_export_in_place(
    db, tmp_path, monkeypatch, capsys, which
):
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    _fail_renames(monkeypatch, *which)
    assert _force(tmp_path, out) == 1
    assert _tree(root) == before
    assert [p.name for p in out.iterdir()] == [root.name]
    assert capsys.readouterr().err.count("\n") == 1


def test_when_the_way_back_fails_too_the_earlier_export_is_kept_and_named(
    db, tmp_path, monkeypatch, capsys
):
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    _fail_renames(monkeypatch, 2, 3)
    assert _force(tmp_path, out) == 1
    err = capsys.readouterr().err
    work = _kept(out)
    assert err.count("\n") == 1 and str(work / "old") in err
    assert _tree(work / "old") == before
    assert "planted 2" in err  # why the swap failed, not why the way back did
    assert [p.name for p in work.iterdir()] == ["old"]  # no half-finished new one
    assert work.stat().st_mode & 0o777 == 0o700
    assert (work / "old").stat().st_mode & 0o777 == 0o700
    assert not os.path.lexists(root)  # our own stand-in folder is gone


def _theirs(kind, root, tmp_path):
    if kind == "file":
        root.write_text("theirs")
    elif kind == "link":
        (tmp_path / "elsewhere").mkdir()
        root.symlink_to(tmp_path / "elsewhere")
    else:
        root.mkdir()
        if kind == "folder":
            (root / "theirs.txt").write_text("theirs")


@pytest.mark.parametrize("kind", ["file", "folder", "empty", "link"])
def test_a_name_taken_mid_swap_is_left_alone_and_nothing_is_lost(
    db, tmp_path, monkeypatch, capsys, kind
):
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    real, seen = Path.rename, []

    def rename(self, target):
        result = real(self, target)
        if not seen:  # the earlier export has just been moved aside
            seen.append(True)
            _theirs(kind, root, tmp_path)
            seen.append((_tree(root), os.lstat(root).st_ino))
        return result

    monkeypatch.setattr(Path, "rename", rename)
    assert _force(tmp_path, out) == 1
    assert (_tree(root), os.lstat(root).st_ino) == seen[1]
    assert _tree(_kept(out) / "old") == before
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and str(_kept(out) / "old") in err


def test_an_export_edited_while_the_new_one_was_built_is_not_deleted(
    db, tmp_path, monkeypatch, capsys
):
    out, root, _ = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    real = export_all._write_bundle

    def slow(*a, **k):
        (root / "my-notes.txt").write_text("added during the export")
        return real(*a, **k)

    monkeypatch.setattr(export_all, "_write_bundle", slow)
    assert _force(tmp_path, out) == 1
    assert (root / "my-notes.txt").read_text() == "added during the export"
    assert [p.name for p in out.iterdir()] == [root.name]
    assert "not an unmodified lynceus export" in capsys.readouterr().err


def test_an_export_that_appears_without_force_is_not_replaced(db, tmp_path, monkeypatch):
    """Two runs at once: the other one's finished export turns up mid-build."""
    other, _ = export_all.write_directory(db, tmp_path / "other", now_ts=NOW)
    out = tmp_path / "out"
    root = out / other.name
    real = export_all._write_bundle

    def slow(*a, **k):
        shutil.copytree(other, root)
        return real(*a, **k)

    monkeypatch.setattr(export_all, "_write_bundle", slow)
    db.insert_sighting(A, T0 + 3 * DAY, -40, None, "default")  # ours would differ
    with pytest.raises(OSError):
        export_all.write_directory(db, out, now_ts=NOW)
    assert _tree(root) == _tree(other)
    assert [p.name for p in out.iterdir()] == [root.name]


#: Every step of the swap: each rename, and the mkdir that holds the name.
_STEPS = [(op, n, after) for op, n in (("rename", 1), ("mkdir", 1), ("rename", 2))
          for after in (False, True)]


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize(("op", "n", "after"), _STEPS)
def test_a_signal_at_each_step_of_the_swap_loses_nothing(
    db, tmp_path, monkeypatch, capsys, signum, op, n, after
):
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    real, calls = getattr(Path, op), []

    def step(self, *a, **k):
        # Only the swap's own calls, not the ones that build the new export.
        if not (op == "rename" or self == root):
            return real(self, *a, **k)
        calls.append(self)
        if len(calls) == n and not after:
            os.kill(os.getpid(), signum)
            time.sleep(1)
        result = real(self, *a, **k)
        if len(calls) == n and after:
            os.kill(os.getpid(), signum)
            time.sleep(1)
        return result

    monkeypatch.setattr(Path, op, step)
    # The way back works, so the signal ends the command as it always has.
    with pytest.raises((KeyboardInterrupt, SystemExit)) as exc:
        cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), "--force"])
    if signum == signal.SIGTERM:
        assert exc.value.code == 128 + signum
    else:
        assert exc.type is KeyboardInterrupt
    if (op, n, after) == ("rename", 2, True):  # the new one is already in place
        assert _tree(root) != before and export_all._is_our_bundle(root)
    else:
        assert _tree(root) == before
    assert [p.name for p in out.iterdir()] == [root.name]


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_when_the_way_back_fails_still_says_where_the_export_is(
    db, tmp_path, monkeypatch, capsys, signum
):
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    real, calls = Path.rename, []

    def rename(self, target):
        calls.append(target)
        if len(calls) == 2:
            os.kill(os.getpid(), signum)
            time.sleep(1)
        if len(calls) == 3:
            raise OSError("planted")
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    assert _force(tmp_path, out) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and "interrupted" in err
    assert str(_kept(out) / "old") in err
    assert _tree(_kept(out) / "old") == before


@pytest.mark.parametrize("error", [OSError, KeyboardInterrupt, SystemExit])
def test_a_cleanup_that_fails_halfway_keeps_the_earlier_export(db, tmp_path, monkeypatch, error):
    out, root, before = _earlier(db, tmp_path)
    _fail_renames(monkeypatch, 2, 3)
    real, hits = shutil.rmtree, []

    def halfway(path, **kw):
        hits.append(path)
        if len(hits) == 1:
            next(p for p in Path(path).rglob("*.csv")).unlink()
            if error is not OSError:  # rmtree itself swallows OSError
                raise error
            return None
        return real(path, **kw)

    monkeypatch.setattr(export_all.shutil, "rmtree", halfway)
    with pytest.raises(BaseException) as exc:  # noqa: B017, PT011
        export_all.write_directory(db, out, now_ts=NOW, overwrite=True)
    assert isinstance(exc.value, OSError)
    assert _tree(_kept(out) / "old") == before
    assert str(_kept(out) / "old") in str(exc.value)


@pytest.mark.parametrize("extra", ["empty", "data/empty", "a/b"])
def test_force_keeps_a_folder_someone_added_inside_an_export(db, tmp_path, capsys, extra):
    out, root = _out(tmp_path)
    (root / extra).mkdir(parents=True)
    assert _force(tmp_path, out) == 1
    assert (root / extra).is_dir()
    assert "not an unmodified lynceus export" in capsys.readouterr().err


def test_force_keeps_a_link_put_where_a_file_was(db, tmp_path):
    out, root = _out(tmp_path)
    moved = tmp_path / "alerts.csv"
    (root / "data" / "alerts.csv").rename(moved)
    (root / "data" / "alerts.csv").symlink_to(moved)
    assert _force(tmp_path, out) == 1
    assert (root / "data" / "alerts.csv").is_symlink()


# --- failures are one line ----------------------------------------------------


def _one_line(args, capsys):
    assert cli.main(args) == 1
    err = capsys.readouterr().err
    assert err.startswith("lynceus-export-all: ") and err.count("\n") == 1, err
    return err


def test_a_damaged_schema_page_is_one_line(db, tmp_path, capsys):
    """SQLite quotes the damaged text in its error, which Python then cannot decode."""
    db.close()
    path = tmp_path / "x.db"
    data = bytearray(path.read_bytes())
    data[data.rindex(b"CREATE TABLE schema_migrations") + 7] = 0xFF
    path.write_bytes(data)
    out = tmp_path / "out"
    err = _one_line(["--db", str(path), "--out", str(out)], capsys)
    assert str(path) in err and "restore" in err
    assert not out.exists()


def _main_as_nobody(args):
    """Run the command in a child that has given up root, which may open any folder.

    A fork, because nobody may not be able to read the virtualenv.
    """
    read, write = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover
        code = 70
        try:
            os.dup2(write, 2)
            sys.stderr = os.fdopen(2, "w")
            if os.geteuid() == 0:
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)
            code = cli.main(args)
        except BaseException:
            traceback.print_exc()
        finally:
            sys.stderr.flush()
            os._exit(code)
    os.close(write)
    with os.fdopen(read) as fh:
        err = fh.read()
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), err


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs POSIX folder modes")
@pytest.mark.parametrize("which", ["database folder", "out folder", "above the out folder"])
def test_a_folder_it_may_not_open_is_one_line(db, tmp_path, which):
    db.close()
    base = Path(tempfile.mkdtemp())  # pytest's own folders are closed to other users
    closed = base / ("db" if which == "database folder" else "closed")
    try:
        base.chmod(0o755)
        (base / "db").mkdir()
        (base / "db").chmod(0o777)
        shutil.copy(tmp_path / "x.db", base / "db" / "x.db")
        (base / "db" / "x.db").chmod(0o666)
        closed.mkdir(exist_ok=True)
        closed.chmod(0)
        out = {"database folder": base, "out folder": closed}.get(which, closed / "out")
        code, err = _main_as_nobody(["--db", str(base / "db" / "x.db"), "--out", str(out)])
        assert code == 1, err
        assert err.startswith("lynceus-export-all: ") and err.count("\n") == 1, err
        assert str(closed) in err and "may" in err
        closed.chmod(0o755)
        assert not list(base.rglob("*lynceus-export*"))
    finally:
        closed.chmod(0o755)
        shutil.rmtree(base)


_BAD_TIMES = [
    ("devices", "first_seen", "devices"),
    ("devices", "last_seen", "devices"),
    ("sightings", "ts", "sightings"),
    ("alerts", "ts", "alerts"),
    ("alerts", "note_updated_at", "alerts"),
    ("alerts", "notified_at", "alerts"),
]


def _spoil(path, table, column, value):
    conn = sqlite3.connect(path)
    conn.execute(
        f"UPDATE {table} SET {column} = ? WHERE rowid = (SELECT MIN(rowid) FROM {table})",
        (value,),
    )
    conn.commit()
    conn.close()


@pytest.mark.parametrize("value", ["yesterday", math.inf])
@pytest.mark.parametrize(("table", "column", "named"), _BAD_TIMES)
def test_a_time_that_is_not_a_number_is_one_line(
    db, tmp_path, capsys, table, column, named, value
):
    _spoil(tmp_path / "x.db", table, column, value)
    out = tmp_path / "out"
    err = _one_line(["--db", str(tmp_path / "x.db"), "--out", str(out)], capsys)
    assert f"table {named}" in err and f"column {column}" in err
    assert list(out.iterdir()) == []


@pytest.mark.parametrize("value", ["yesterday", math.inf])
def test_the_web_export_says_what_is_wrong(web, value):
    db_path = web.app.state.db._path
    _spoil(db_path, "sightings", "ts", value)
    r = web.get("/export.zip")
    assert r.status_code == 500
    assert r.headers["content-type"].startswith("text/html")
    assert "column ts" in r.text and "content-disposition" not in r.headers


# --- a time that is not a number is inside no date window ----------------------

_BAD = ["yesterday", b"x", math.inf, -math.inf]
_DATES = [{}, {"since": "2000-01-01"}, {"until": "2100-01-01"}]


@pytest.mark.parametrize("dates", _DATES, ids=["all", "since", "until"])
@pytest.mark.parametrize("value", _BAD, ids=["text", "blob", "inf", "-inf"])
@pytest.mark.parametrize("table", ["sightings", "alerts"])
def test_a_bad_time_is_found_with_any_window(db, web, tmp_path, capsys, table, value, dates):
    _spoil(tmp_path / "x.db", table, "ts", value)
    flags = [a for k, v in dates.items() for a in (f"--{k}", v)]
    out = tmp_path / "out"
    err = _one_line(["--db", str(tmp_path / "x.db"), "--out", str(out), *flags], capsys)
    assert f"table {table}" in err and "column ts" in err
    assert list(out.iterdir()) == []

    _spoil(web.app.state.db._path, table, "ts", value)
    r = web.get("/export.zip", params=dates)
    assert r.status_code == 500 and "column ts" in r.text
    assert "content-disposition" not in r.headers


def test_a_time_past_any_date_names_the_sighting_not_the_sum(db, tmp_path, capsys):
    _spoil(tmp_path / "x.db", "sightings", "ts", 10**15)
    err = _one_line(["--db", str(tmp_path / "x.db"), "--out", str(tmp_path / "out")], capsys)
    assert "table sightings, row 1, column ts" in err


def test_the_export_is_not_hashed_while_it_is_without_its_name(db, tmp_path, monkeypatch):
    out, root, _ = _earlier(db, tmp_path)
    real, named = export_all.hashlib.file_digest, []

    def file_digest(fh, name):
        named.append(os.path.lexists(root))
        return real(fh, name)

    monkeypatch.setattr(export_all.hashlib, "file_digest", file_digest)
    export_all.write_directory(db, out, now_ts=NOW, overwrite=True)
    assert named and all(named)


def _add_a_file(root):
    (root / "my-notes.txt").write_text("added at the last moment")


def _edit_in_place(root):
    path = root / "data" / "alerts.csv"
    path.write_bytes(path.read_bytes().swapcase())  # same name, same size


@pytest.mark.parametrize("change", [_add_a_file, _edit_in_place])
def test_an_export_changed_just_before_it_is_moved_is_kept(db, tmp_path, monkeypatch, change):
    out, root, _ = _earlier(db, tmp_path)
    real, changed = Path.rename, []

    def rename(self, target):
        if self == root and not changed:
            change(root)
            changed.append(_tree(root))
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    with pytest.raises(export_all.BundleExists):
        export_all.write_directory(db, out, now_ts=NOW, overwrite=True)
    assert _tree(root) == changed[0]
    assert [p.name for p in out.iterdir()] == [root.name]


def test_a_full_disk_does_not_stop_the_way_back(db, tmp_path, monkeypatch, capsys):
    """The new copy goes first, so there is room for the folder that holds the name."""
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    real = Path.mkdir

    def mkdir(self, *a, **k):
        if self == root and list(out.glob(".lynceus-export-*/new")):
            raise OSError(28, "No space left on device")
        return real(self, *a, **k)

    monkeypatch.setattr(Path, "mkdir", mkdir)
    assert _force(tmp_path, out) == 1
    assert _tree(root) == before
    assert [p.name for p in out.iterdir()] == [root.name]
    assert "No space left" in capsys.readouterr().err


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_as_the_cleanup_starts_still_says_where_the_export_is(
    db, tmp_path, monkeypatch, capsys, signum
):
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    _fail_renames(monkeypatch, 2, 3)

    def interrupted(*a):  # the first thing the cleanup calls
        os.kill(os.getpid(), signum)
        time.sleep(1)

    monkeypatch.setattr(export_all, "_is_at", interrupted)
    assert _force(tmp_path, out) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and str(_kept(out) / "old") in err
    assert _tree(_kept(out) / "old") == before


def test_a_rename_that_refuses_the_stand_in_does_not_leave_it_behind(
    db, tmp_path, monkeypatch, capsys
):
    """Some file system may refuse any folder in the way, an empty one too."""
    real = Path.rename

    def rename(self, target):
        if os.path.lexists(target):
            raise FileExistsError(17, "File exists", str(target))
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    out = tmp_path / "out"
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out)]) == 1
    assert list(out.iterdir()) == []


def test_the_web_export_answers_a_json_client_and_logs_one_line(web, caplog):
    _spoil(web.app.state.db._path, "sightings", "ts", "yesterday")
    r = web.get("/export.zip", headers={"accept": "application/json"})
    assert r.status_code == 500 and "column ts" in r.json()["detail"]
    lines = [m for m in caplog.messages if "column ts" in m]
    assert len(lines) == 1 and "\n" not in lines[0]


@pytest.mark.parametrize("command", ["export_all", "export_case"])
def test_the_commands_do_not_load_the_web_framework(command):
    """It took most of their start time again."""
    code = f"import sys, lynceus.cli.{command}; sys.exit('fastapi' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0


def test_a_line_break_in_a_rows_name_stays_one_line(db, tmp_path, capsys):
    db.upsert_device("two\nlines", "wifi", None, 1, T0 - DAY)  # the oldest, so _spoil takes it
    conn = sqlite3.connect(tmp_path / "x.db")
    conn.execute("UPDATE devices SET first_seen = 'x' WHERE mac = ?", ("two\nlines",))
    conn.commit()
    conn.close()
    err = _one_line(["--db", str(tmp_path / "x.db"), "--out", str(tmp_path / "out")], capsys)
    assert "row two lines, column first_seen" in err


def test_the_folder_holding_the_name_is_readable_only_by_its_owner(db, tmp_path, monkeypatch):
    real, modes = Path.rename, []
    root = tmp_path / "out" / export_all.bundle_name(NOW)

    def rename(self, target):
        if target == root:
            modes.append(os.stat(target).st_mode & 0o777)
        return real(self, target)

    monkeypatch.setattr(Path, "rename", rename)
    export_all.write_directory(db, tmp_path / "out", now_ts=NOW)
    assert modes == [0o700]


@pytest.mark.parametrize("signum", [signal.SIGINT, signal.SIGTERM])
def test_a_signal_while_the_line_is_being_made_does_not_lose_it(
    db, tmp_path, monkeypatch, capsys, signum
):
    out, root, before = _earlier(db, tmp_path)
    _cli_day(monkeypatch)
    _fail_renames(monkeypatch, 2, 3)
    real, calls = sys.exception, []

    def exception():  # only the report asks for it
        calls.append(True)
        if len(calls) == 1:
            os.kill(os.getpid(), signum)
            time.sleep(1)
        return real()

    monkeypatch.setattr(export_all.sys, "exception", exception)
    assert _force(tmp_path, out) == 1
    err = capsys.readouterr().err
    assert err.count("\n") == 1 and str(_kept(out) / "old") in err
    assert _tree(_kept(out) / "old") == before


def test_a_reused_inode_number_is_not_taken_for_the_new_export(db, tmp_path, monkeypatch):
    """ext4 gives a freed number to the next folder made. On a full disk that folder
    is the stand-in for the way back, and two interrupts there leave it standing."""
    out, root, before = _earlier(db, tmp_path)
    real_mkdir, real_rmdir, real_same, mkdirs = Path.mkdir, Path.rmdir, os.path.samestat, []

    def mkdir(self, *a, **k):
        if self != root:
            return real_mkdir(self, *a, **k)
        mkdirs.append(self)
        if len(mkdirs) == 1:  # the swap fails for lack of room
            raise OSError(28, "No space left on device")
        real_mkdir(self, *a, **k)
        raise KeyboardInterrupt  # just after the way back's mkdir

    def rmdir(self):
        if self == root and len(mkdirs) == 2:
            raise KeyboardInterrupt  # and again before the stand-in is removed
        return real_rmdir(self)

    def samestat(a, b):  # once the new copy is gone, its number is the stand-in's
        return not list(out.glob(".lynceus-export-*/new")) or real_same(a, b)

    monkeypatch.setattr(Path, "mkdir", mkdir)
    monkeypatch.setattr(Path, "rmdir", rmdir)
    monkeypatch.setattr(export_all.os.path, "samestat", samestat)
    with pytest.raises(BaseException) as exc:  # noqa: B017, PT011
        export_all.write_directory(db, out, now_ts=NOW, overwrite=True)
    assert isinstance(exc.value, export_all.OldExportKept)
    assert _tree(_kept(out) / "old") == before


# --- what a stopped run left behind ------------------------------------------


def _run_line(tmp_path, out, capsys, *flags):
    code = cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), *flags])
    return code, capsys.readouterr().err.splitlines()


def _leave_one(out, name="lynceus-export-2025-12-31"):
    """A hidden folder as a killed run leaves it."""
    old = out / f".{name}-abc123" / "old"
    (old / "data").mkdir(parents=True)
    (old / "data" / "alerts.csv").write_text("kept")
    return old


@pytest.mark.parametrize("flags", [["--force"], []], ids=["--force", "refused"])
def test_every_hidden_export_is_named_and_left_as_it_is(db, tmp_path, capsys, flags):
    out, root = _out(tmp_path)
    kept = [_leave_one(out), _leave_one(out, "lynceus-export-2025-11-30")]
    before = [_tree(p.parent) for p in kept]
    capsys.readouterr()
    code, lines = _run_line(tmp_path, out, capsys, *flags)
    assert code == (0 if flags else 1)
    for old in kept:
        assert sum(str(old) in line for line in lines) == 1
    assert len(lines) == (2 if flags else 3)
    assert [_tree(p.parent) for p in kept] == before


def test_the_path_named_is_the_whole_one(db, tmp_path, capsys, monkeypatch):
    out, _ = _out(tmp_path)
    old = _leave_one(out)
    monkeypatch.chdir(tmp_path)
    capsys.readouterr()
    code, lines = _run_line(tmp_path, "out", capsys, "--force")
    assert code == 0 and str(old) in lines[0]


def test_a_folder_a_running_export_is_using_is_not_named(db, tmp_path, monkeypatch):
    out, root, _ = _earlier(db, tmp_path)
    real, seen = Path.rename, []

    def rename(self, target):
        result = real(self, target)
        if self == root:  # the earlier export is aside and this run is alive
            seen.append(export_all.kept_exports(out))
        return result

    monkeypatch.setattr(Path, "rename", rename)
    export_all.write_directory(db, out, now_ts=NOW, overwrite=True)
    assert seen == [[]]


def test_the_folder_is_let_go_when_a_run_ends_with_one_kept(db, tmp_path, monkeypatch):
    out, _, _ = _earlier(db, tmp_path)
    _fail_renames(monkeypatch, 2, 3)
    with pytest.raises(export_all.OldExportKept):
        export_all.write_directory(db, out, now_ts=NOW, overwrite=True)
    assert export_all.kept_exports(out) == [_kept(out) / "old"]


@pytest.mark.parametrize("after", [("rename", 1), ("mkdir", 1)], ids=["aside", "stand-in"])
def test_after_kill_9_the_next_run_names_the_hidden_export(db, tmp_path, capsys, after):
    out, root, before = _earlier(db, tmp_path)
    op, n = after
    script = f"""
import os, signal
from pathlib import Path
from lynceus import export_all
from lynceus.cli import export_all as cli

real, calls = Path.{op}, []

def step(self, *a, **k):
    result = real(self, *a, **k)
    if str(self) == {str(root)!r}:
        os.kill(os.getpid(), signal.SIGKILL)
    return result

Path.{op} = step
cli.time.time = lambda: {NOW}
cli.main(["--db", {str(tmp_path / "x.db")!r}, "--out", {str(out)!r}, "--force"])
"""
    assert subprocess.run([sys.executable, "-c", script], check=False).returncode == -9
    old = _kept(out) / "old"
    assert _tree(old) == before
    capsys.readouterr()
    code, lines = _run_line(tmp_path, out, capsys, "--force")
    assert code == 0, lines
    assert len(lines) == 1 and str(old) in lines[0]
    assert _tree(old) == before


@pytest.mark.parametrize("flags", [["--force"], []], ids=["--force", "plain"])
def test_an_empty_folder_under_the_name_counts_as_free(db, tmp_path, monkeypatch, flags):
    _cli_day(monkeypatch)
    out = tmp_path / "out"
    root = out / export_all.bundle_name(NOW)
    root.mkdir(parents=True)
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), *flags]) == 0
    assert export_all._is_our_bundle(root)
    assert [p.name for p in out.iterdir()] == [root.name]


@pytest.mark.parametrize("flags", [["--force"], []], ids=["--force", "plain"])
@pytest.mark.parametrize("kind", ["file", "link to an empty folder", "folder with a folder"])
def test_anything_else_under_the_name_is_still_refused(
    db, tmp_path, monkeypatch, capsys, kind, flags
):
    _cli_day(monkeypatch)
    out = tmp_path / "out"
    out.mkdir()
    root = out / export_all.bundle_name(NOW)
    if kind == "file":
        root.write_text("theirs")
    elif kind == "folder with a folder":
        (root / "theirs").mkdir(parents=True)
    else:
        (tmp_path / "empty").mkdir()
        root.symlink_to(tmp_path / "empty")
    before = _tree(root), os.lstat(root).st_ino
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(out), *flags]) == 1
    assert "not an unmodified lynceus export" in capsys.readouterr().err
    assert (_tree(root), os.lstat(root).st_ino) == before


# --- a time that can be no date ------------------------------------------------

FIRST_TS, LAST_TS = -62135596800, 253402300799  # years 1 and 9999
_NO_DATE = [1e300, -1e300, 2**62, LAST_TS + 1, FIRST_TS - 1]


@pytest.mark.parametrize("dates", _DATES, ids=["all", "since", "until"])
@pytest.mark.parametrize("value", _NO_DATE)
@pytest.mark.parametrize("table", ["sightings", "alerts"])
def test_a_time_past_any_date_is_found_with_any_window(
    db, web, tmp_path, capsys, table, value, dates
):
    _spoil(tmp_path / "x.db", table, "ts", value)
    flags = [a for k, v in dates.items() for a in (f"--{k}", v)]
    out = tmp_path / "out"
    err = _one_line(["--db", str(tmp_path / "x.db"), "--out", str(out), *flags], capsys)
    assert f"table {table}, row 1, column ts" in err
    assert list(out.iterdir()) == []

    _spoil(web.app.state.db._path, table, "ts", value)
    r = web.get("/export.zip", params=dates)
    assert r.status_code == 500 and "column ts" in r.text
    assert "content-disposition" not in r.headers


@pytest.mark.parametrize("value", [FIRST_TS, LAST_TS])
def test_both_ends_of_the_dates_still_export(db, tmp_path, capsys, value):
    for table in ("sightings", "alerts"):
        _spoil(tmp_path / "x.db", table, "ts", value)
    assert cli.main(["--db", str(tmp_path / "x.db"), "--out", str(tmp_path / "out")]) == 0, (
        capsys.readouterr().err
    )


def test_an_empty_folder_left_behind_is_not_called_an_export(tmp_path):
    (tmp_path / ".lynceus-export-2025-12-31-abc123" / "old").mkdir(parents=True)
    assert export_all.kept_exports(tmp_path) == []
