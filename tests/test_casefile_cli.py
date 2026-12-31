"""lynceus-export-case.

The CLI is one of two entry points and it makes no disclosure decision
of its own: it parses arguments, calls the choke point and writes what
comes back. What is tested here is the operator-facing contract, which
is that a failure is loud and a success is checkable.
"""

from __future__ import annotations

import json
import math
import os
import signal
import sqlite3
import tempfile
import time
from pathlib import Path

import pytest

from lynceus.casefile.query import _check_numbers
from lynceus.cli import export_case
from lynceus.cli.export_case import main
from lynceus.retention import STATE_KEY_LAST_SIGHTINGS_PRUNE
from tests.test_casefile_query import TARGET, WATCHLISTED_NEIGHBOUR, _add_evidence, _seed


@pytest.fixture
def seeded(tmp_path):
    db, alert_id = _seed(tmp_path)
    _add_evidence(db, alert_id, TARGET)
    second = db.add_alert(
        ts=1_699_840_820,
        rule_name="watchlist-mac",
        mac=TARGET,
        message="second sighting",
        severity="high",
        rule_type="watchlist_mac",
    )
    _add_evidence(db, second, TARGET, do_not_publish=1, captured_at=1_699_840_821)
    db.close()
    return tmp_path / "case.db"


def test_a_successful_export_exits_zero_and_writes_a_real_bundle(seeded, tmp_path, capsys):
    out = tmp_path / "cases"
    code = main([TARGET, "--db", str(seeded), "--out", str(out)])
    assert code == 0, capsys.readouterr().err

    bundles = [p for p in out.iterdir() if p.is_dir()]
    assert len(bundles) == 1
    bundle = bundles[0]
    assert (bundle / "case-file.html").exists()
    assert (bundle / "README.txt").exists()
    manifest = json.loads((bundle / "manifest.json").read_text())
    for name in manifest["files"]:
        assert (bundle / name).exists(), f"manifest names a file that is not there: {name}"


def test_the_summary_prints_the_do_not_publish_exclusion(seeded, tmp_path, capsys):
    """A withheld row the operator is not told about is the failure this
    whole rule exists to avoid."""
    main([TARGET, "--db", str(seeded), "--out", str(tmp_path / "cases")])
    out = capsys.readouterr().out
    assert "do_not_publish" in out
    assert "1 evidence" in out


def test_the_summary_prints_the_manifest_digest(seeded, tmp_path, capsys):
    """The digest is the only part of the output a recipient can check
    the bundle against, so it belongs on the terminal, not only in a file."""
    main([TARGET, "--db", str(seeded), "--out", str(tmp_path / "cases")])
    out = capsys.readouterr().out
    bundle = next((tmp_path / "cases").iterdir())
    digest = json.loads((bundle / "manifest.json").read_text())["manifest_sha256"]
    assert digest[:16] in out


def test_an_unknown_mac_exits_non_zero_with_a_readable_message(seeded, tmp_path, capsys):
    code = main(["11:22:33:44:55:66", "--db", str(seeded), "--out", str(tmp_path / "cases")])
    assert code != 0
    err = capsys.readouterr().err
    assert "11:22:33:44:55:66" in err
    assert "lynceus-export-case" in err


def test_a_malformed_mac_is_refused_before_anything_is_written(seeded, tmp_path, capsys):
    out = tmp_path / "cases"
    code = main(["../../etc/passwd", "--db", str(seeded), "--out", str(out)])
    assert code != 0
    assert not out.exists() or not any(out.iterdir())


def test_a_missing_database_is_reported_rather_than_created(tmp_path, capsys):
    """Pointing at the wrong path must not silently produce an empty
    database and then an empty case file."""
    missing = tmp_path / "nope.db"
    code = main([TARGET, "--db", str(missing), "--out", str(tmp_path / "cases")])
    assert code != 0
    assert "nope.db" in capsys.readouterr().err
    assert not missing.exists(), "the CLI created the database it was told to read"


def _one_line_failure(args, capsys):
    assert main(args) == 1
    err = capsys.readouterr().err
    assert err.startswith("lynceus-export-case: ") and err.count("\n") == 1, err
    return err


def _args(db_path, tmp_path):
    return [TARGET, "--db", str(db_path), "--out", str(tmp_path / "cases")]


def test_a_locked_database_that_needs_an_upgrade_fails_cleanly(seeded, tmp_path, capsys):
    conn = sqlite3.connect(seeded)
    conn.execute(
        "DELETE FROM schema_migrations WHERE version = (SELECT MAX(version) FROM schema_migrations)"
    )
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        err = _one_line_failure(_args(seeded, tmp_path), capsys)
    finally:
        conn.close()
    assert "could not read" in err and "locked" in err


@pytest.mark.parametrize("where", ["Database", "build_case_file"])
def test_a_read_only_database_fails_cleanly(seeded, tmp_path, capsys, monkeypatch, where):
    """Root ignores file modes, so the error is raised by hand."""

    def read_only(*a, **k):
        raise sqlite3.OperationalError("attempt to write a readonly database")

    monkeypatch.setattr(export_case, where, read_only)
    err = _one_line_failure(_args(seeded, tmp_path), capsys)
    assert "could not read" in err and "readonly" in err


def test_a_damaged_database_fails_cleanly(seeded, tmp_path, capsys):
    conn = sqlite3.connect(seeded)
    page_size = conn.execute("PRAGMA page_size").fetchone()[0]
    page = conn.execute(
        "SELECT rootpage FROM sqlite_master WHERE name = 'alerts'"
    ).fetchone()[0]
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    with seeded.open("r+b") as fh:
        fh.seek((page - 1) * page_size)
        fh.write(b"\xff" * page_size)

    err = _one_line_failure(_args(seeded, tmp_path), capsys)
    assert "could not read" in err and "malformed" in err


def test_the_database_is_closed_when_reading_it_fails(seeded, tmp_path, capsys, monkeypatch):
    closed = []

    def broken(*a, **k):
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(export_case, "build_case_file", broken)
    monkeypatch.setattr(export_case.Database, "close", lambda self: closed.append(True))
    _one_line_failure(_args(seeded, tmp_path), capsys)
    assert closed


@pytest.mark.parametrize("signum", [signal.SIGTERM, signal.SIGHUP])
def test_being_killed_leaves_no_partial_bundle(seeded, tmp_path, monkeypatch, signum):
    def killed(*a, **k):
        os.kill(os.getpid(), signum)
        time.sleep(5)

    previous = signal.getsignal(signum)
    monkeypatch.setattr(Path, "write_bytes", killed)
    with pytest.raises(SystemExit) as exc:
        main(_args(seeded, tmp_path))
    assert exc.value.code == 128 + signum
    assert list((tmp_path / "cases").iterdir()) == []
    assert signal.getsignal(signum) == previous


def test_a_folder_that_cannot_be_written_to_fails_cleanly(seeded, tmp_path, capsys, monkeypatch):
    def denied(*a, **k):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(tempfile, "mkdtemp", denied)
    assert "could not write" in _one_line_failure(_args(seeded, tmp_path), capsys)


def test_a_damaged_schema_page_fails_cleanly(seeded, tmp_path, capsys):
    """SQLite quotes the damaged text in its error, which Python then cannot decode."""
    conn = sqlite3.connect(seeded)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    data = bytearray(seeded.read_bytes())
    data[data.rindex(b"CREATE TABLE schema_migrations") + 7] = 0xFF
    seeded.write_bytes(data)

    assert "could not read" in _one_line_failure(_args(seeded, tmp_path), capsys)


def test_undecodable_text_while_reading_is_not_taken_for_a_bad_address(
    seeded, tmp_path, capsys, monkeypatch
):
    def undecodable(*a, **k):
        b"\xff".decode()

    monkeypatch.setattr(export_case, "build_case_file", undecodable)
    assert "could not read" in _one_line_failure(_args(seeded, tmp_path), capsys)


def test_an_error_that_quotes_line_breaks_stays_on_one_line(
    seeded, tmp_path, capsys, monkeypatch
):
    def broken(*a, **k):
        raise sqlite3.DatabaseError("malformed database schema (x\n  y\r\nz)")

    monkeypatch.setattr(export_case, "build_case_file", broken)
    assert "(x y z)" in _one_line_failure(_args(seeded, tmp_path), capsys)


@pytest.mark.skipif(
    os.name == "nt" or os.geteuid() == 0, reason="needs POSIX permissions that bind"
)
def test_a_database_in_a_folder_the_user_cannot_enter_fails_cleanly(seeded, tmp_path, capsys):
    """A folder that is really closed: what Path.exists says for one depends on the Python."""
    closed = tmp_path / "closed"
    closed.mkdir()
    db = seeded.rename(closed / "case.db")
    closed.chmod(0)
    try:
        err = _one_line_failure(_args(db, tmp_path), capsys)
    finally:
        closed.chmod(0o700)
    assert "could not read" in err and "Permission denied" in err


_NUMBERS = [
    ("devices", "first_seen"),
    ("devices", "last_seen"),
    ("devices", "sighting_count"),
    ("sightings", "ts"),
    ("sightings", "rssi"),
    ("sightings", "gps_lat"),
    ("sightings", "gps_lon"),
    ("sightings", "gps_alt"),
    ("alerts", "ts"),
    ("alerts", "matched_watchlist_id"),
    ("evidence_snapshots", "captured_at"),
    ("evidence_snapshots", "gps_lat"),
    ("evidence_snapshots", "gps_lon"),
    ("evidence_snapshots", "gps_alt"),
    ("evidence_snapshots", "gps_captured_at"),
]


def _spoil(path, table, column, value):
    """Put ``value`` in one of TARGET's rows that the case file reads."""
    where = {"evidence_snapshots": "do_not_publish = 0"}.get(table, f"mac = '{TARGET}'")
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys = OFF")
    n = conn.execute(
        f"UPDATE {table} SET {column} = ? WHERE rowid = "
        f"(SELECT MIN(rowid) FROM {table} WHERE {where})",
        (value,),
    ).rowcount
    conn.commit()
    conn.close()
    assert n == 1


@pytest.mark.parametrize("value", ["yesterday", b"x", math.inf, -math.inf])
@pytest.mark.parametrize(("table", "column"), _NUMBERS)
def test_a_wrong_kind_of_value_names_the_table_and_row(
    seeded, tmp_path, capsys, table, column, value
):
    _spoil(seeded, table, column, value)
    err = _one_line_failure(_args(seeded, tmp_path), capsys)
    assert f"table {table}" in err and f"column {column}" in err and "row " in err
    assert not (tmp_path / "cases").exists()


@pytest.mark.parametrize("dates", [["--since", "2000-01-01"], ["--until", "2100-01-01"]])
def test_a_bad_time_is_still_one_line_with_a_date_window(seeded, tmp_path, capsys, dates):
    _spoil(seeded, "sightings", "gps_lat", "north")
    err = _one_line_failure([*_args(seeded, tmp_path), *dates], capsys)
    assert "column gps_lat" in err


def test_a_bad_prune_time_is_one_line(seeded, tmp_path, capsys):
    conn = sqlite3.connect(seeded)
    conn.execute(
        "INSERT OR REPLACE INTO poller_state (key, value) VALUES (?, 'soon')",
        (STATE_KEY_LAST_SIGHTINGS_PRUNE,),
    )
    conn.commit()
    conn.close()
    assert "table poller_state" in _one_line_failure(_args(seeded, tmp_path), capsys)


def test_a_bad_value_in_a_withheld_snapshot_does_not_block_the_export(seeded, tmp_path, capsys):
    conn = sqlite3.connect(seeded)
    conn.execute("UPDATE evidence_snapshots SET gps_lat = 'x' WHERE do_not_publish = 1")
    conn.commit()
    conn.close()
    assert main(_args(seeded, tmp_path)) == 0, capsys.readouterr().err


def test_a_bad_value_outside_the_dates_asked_for_does_not_block(seeded, tmp_path, capsys):
    _spoil(seeded, "sightings", "gps_lat", "north")
    args = [*_args(seeded, tmp_path), "--since", "2100-01-01"]
    assert main(args) == 0, capsys.readouterr().err


def test_the_smallest_integer_is_still_a_number(seeded, tmp_path, capsys):
    """SQLite's abs() overflows on it."""
    _spoil(seeded, "sightings", "rssi", -(2**63))
    assert main(_args(seeded, tmp_path)) == 0, capsys.readouterr().err


@pytest.mark.parametrize("dates", [[], ["--since", "2000-01-01"], ["--until", "2100-01-01"]],
                         ids=["all", "since", "until"])
@pytest.mark.parametrize("value", ["yesterday", b"x", math.inf, -math.inf],
                         ids=["text", "blob", "inf", "-inf"])
@pytest.mark.parametrize("table", ["sightings", "alerts"])
def test_a_bad_time_is_found_with_any_window(seeded, tmp_path, capsys, table, value, dates):
    _spoil(seeded, table, "ts", value)
    err = _one_line_failure([*_args(seeded, tmp_path), *dates], capsys)
    assert f"table {table}" in err and "column ts" in err
    assert not (tmp_path / "cases").exists()


def _co_obs_args(db_path, tmp_path, *extra):
    config = tmp_path / "lynceus.yaml"
    config.write_text("co_observation:\n  enabled: true\n")
    return [*_args(db_path, tmp_path), "--config", str(config), *extra]


def _spoil_other(path, value, *, mac=WATCHLISTED_NEIGHBOUR, location=None):
    """Put ``value`` in one of another device's sighting times; return the row id."""
    conn = sqlite3.connect(path)
    row = conn.execute("SELECT MIN(id) FROM sightings WHERE mac = ?", (mac,)).fetchone()[0]
    conn.execute("UPDATE sightings SET ts = ? WHERE id = ?", (value, row))
    if location:
        conn.execute("INSERT INTO locations (id, label) VALUES (?, ?)", (location, location))
        conn.execute("UPDATE sightings SET location_id = ? WHERE id = ?", (location, row))
    conn.commit()
    conn.close()
    return row


@pytest.mark.parametrize("dates", [[], ["--since", "2000-01-01"], ["--until", "2100-01-01"]],
                         ids=["all", "since", "until"])
@pytest.mark.parametrize("value", ["yesterday", b"x", math.inf, -math.inf],
                         ids=["text", "blob", "inf", "-inf"])
def test_a_bad_time_on_another_device_cannot_drop_a_co_observer(
    seeded, tmp_path, capsys, value, dates
):
    row = _spoil_other(seeded, value)
    err = _one_line_failure(_co_obs_args(seeded, tmp_path, *dates), capsys)
    assert f"table sightings, row {row}, column ts" in err
    assert WATCHLISTED_NEIGHBOUR not in err


@pytest.mark.parametrize("why", ["co-observation off", "a place this device never was"])
def test_another_devices_bad_time_that_is_not_read_does_not_block(seeded, tmp_path, capsys, why):
    if why == "co-observation off":
        _spoil_other(seeded, "yesterday")
        args = _args(seeded, tmp_path)
    else:
        _spoil_other(seeded, "yesterday", location="elsewhere")
        args = _co_obs_args(seeded, tmp_path)
    assert main(args) == 0, capsys.readouterr().err


def test_another_devices_bad_alert_does_not_block(seeded, tmp_path, capsys):
    conn = sqlite3.connect(seeded)
    conn.execute(
        "INSERT INTO alerts (ts, rule_name, mac, message, severity)"
        " VALUES ('yesterday', 'r', ?, 'm', 'low')",
        (WATCHLISTED_NEIGHBOUR,),
    )
    conn.commit()
    conn.close()
    assert main(_args(seeded, tmp_path)) == 0, capsys.readouterr().err


def test_a_mac_typed_in_capitals_is_checked_too(seeded, tmp_path, capsys):
    _spoil(seeded, "sightings", "gps_lat", "north")
    args = [TARGET.upper(), *_args(seeded, tmp_path)[1:]]
    assert "column gps_lat" in _one_line_failure(args, capsys)


def test_a_bad_value_after_the_until_date_does_not_block(seeded, tmp_path, capsys):
    _spoil(seeded, "sightings", "gps_lat", "north")
    args = [*_args(seeded, tmp_path), "--until", "2000-01-01"]
    assert main(args) == 0, capsys.readouterr().err


def test_bad_times_elsewhere_do_not_make_the_co_observer_check_slow(seeded):
    """The device's places are read once, not once for every bad row."""
    conn = sqlite3.connect(seeded)
    conn.execute("INSERT INTO locations (id, label) VALUES ('elsewhere', 'x')")
    conn.executemany(
        "INSERT INTO sightings (mac, ts, location_id) VALUES (?, ?, 'loc-a')",
        [(TARGET, 1_699_000_000 + i) for i in range(5000)],
    )

    def steps() -> int:
        ticks = []
        conn.set_progress_handler(lambda: ticks.append(1), 100)
        _check_numbers(conn, TARGET, None, None, co_observers=True)
        conn.set_progress_handler(None, 0)
        return len(ticks)

    clean = steps()
    conn.executemany(
        "INSERT INTO sightings (mac, ts, location_id) VALUES (?, 'x', 'elsewhere')",
        [(WATCHLISTED_NEIGHBOUR,)] * 100,
    )
    assert steps() < 3 * clean + 10
    conn.close()


FIRST_TS, LAST_TS = -62135596800, 253402300799  # years 1 and 9999
_DATE_FLAGS = [[], ["--since", "2000-01-01"], ["--until", "2100-01-01"]]


@pytest.mark.parametrize("dates", _DATE_FLAGS, ids=["all", "since", "until"])
@pytest.mark.parametrize("value", [1e300, -1e300, 2**62, LAST_TS + 1, FIRST_TS - 1])
@pytest.mark.parametrize("table", ["sightings", "alerts"])
def test_a_time_past_any_date_is_found_with_any_window(
    seeded, tmp_path, capsys, table, value, dates
):
    _spoil(seeded, table, "ts", value)
    err = _one_line_failure([*_args(seeded, tmp_path), *dates], capsys)
    assert f"table {table}" in err and "column ts" in err
    assert not (tmp_path / "cases").exists()


@pytest.mark.parametrize(
    ("table", "column"),
    [
        ("devices", "first_seen"),
        ("devices", "last_seen"),
        ("evidence_snapshots", "captured_at"),
        ("evidence_snapshots", "gps_captured_at"),
    ],
)
def test_every_other_time_in_a_case_file_must_be_a_date_too(
    seeded, tmp_path, capsys, table, column
):
    _spoil(seeded, table, column, LAST_TS + 1)
    err = _one_line_failure(_args(seeded, tmp_path), capsys)
    assert f"table {table}" in err and f"column {column}" in err


@pytest.mark.parametrize("value", [FIRST_TS, LAST_TS])
def test_both_ends_of_the_dates_still_export(seeded, tmp_path, capsys, value):
    for table, column in [("devices", "first_seen"), ("sightings", "ts"), ("alerts", "ts"),
                          ("evidence_snapshots", "captured_at")]:
        _spoil(seeded, table, column, value)
    assert main(_args(seeded, tmp_path)) == 0, capsys.readouterr().err
