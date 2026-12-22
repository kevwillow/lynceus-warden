"""An Argus row and its metadata are saved together, or not at all.

The importer used to commit the ``watchlist`` row first and save its Argus
metadata in a second transaction. If the second write failed, or the process
died in between, a watchlist row was left with no metadata. That is exactly how
the importer recognises a row the operator added by hand, so every later import
declined to touch it.

Failures here come from SQLite itself (a trigger that refuses the write) or
from really killing a child process. Nothing in the importer is patched, so
these tests do not depend on how it writes the metadata.
"""

from __future__ import annotations

import csv
import os
import subprocess
import sys
from pathlib import Path

import pytest

import lynceus
from lynceus.cli.import_argus import EXPECTED_HEADER, OverrideConfig, import_csv
from lynceus.db import Database

IDS = ["argus-1", "argus-2", "argus-3"]


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "lynceus.db"))
    yield d
    d.close()


def _row(argus_id: str, **changes) -> dict[str, str]:
    base = {
        "argus_record_id": argus_id,
        "id": "1",
        # Locally administered, so it can never be a real device.
        "identifier": f"02:00:00:00:00:0{argus_id[-1]}",
        "identifier_type": "mac",
        "device_category": "alpr",
        "manufacturer": "Acme",
        "confidence": "85",
        "source_type": "manufacturer_doc",
        "description": "first description",
        "first_seen": "2026-05-06 00:30:28",
        "last_verified": "2026-05-06 00:30:28",
    }
    return {**base, **changes}


def _csv(tmp_path: Path, rows: list[dict[str, str]]) -> str:
    path = tmp_path / "argus.csv"
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("# meta: argus_export v3 (CP11)\n")
        writer = csv.writer(f)
        writer.writerow(EXPECTED_HEADER)
        writer.writerows([row.get(c, "") for c in EXPECTED_HEADER] for row in rows)
    return str(path)


def _rows(**changes) -> list[dict[str, str]]:
    return [_row(i, **changes) for i in IDS]


def _refuse_metadata(db: Database, verb: str, argus_id: str) -> None:
    """Make SQLite refuse one record's metadata INSERT or UPDATE."""
    with db.transaction() as conn:
        conn.execute(
            f"CREATE TRIGGER refuse_metadata BEFORE {verb} ON watchlist_metadata "
            f"WHEN NEW.argus_record_id = '{argus_id}' "
            "BEGIN SELECT RAISE(ABORT, 'metadata write refused'); END"
        )


def _allow_metadata(db: Database) -> None:
    with db.transaction() as conn:
        conn.execute("DROP TRIGGER refuse_metadata")


def _stored(db: Database) -> dict[str, tuple]:
    """Every watchlist row: last digit -> (description, record id, vendor)."""
    found = db._conn.execute(
        "SELECT w.pattern, w.description, m.argus_record_id, m.vendor "
        "FROM watchlist w LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id"
    ).fetchall()
    return {r[0][-1]: (r[1], r[2], r[3]) for r in found}


def _counts(report) -> dict[str, int]:
    return {
        "new": report.imported_new,
        "updated": report.updated,
        "unchanged": report.unchanged,
        "operator": report.operator_preserved,
        "errors": report.errors,
    }


def test_new_row_is_not_kept_when_its_metadata_fails(db, tmp_path):
    path = _csv(tmp_path, _rows())
    _refuse_metadata(db, "INSERT", "argus-2")

    report = import_csv(db, path, OverrideConfig())

    # The rows before and after the bad one are complete; the bad one is absent.
    assert _stored(db) == {
        "1": ("first description", "argus-1", "Acme"),
        "3": ("first description", "argus-3", "Acme"),
    }
    assert _counts(report) == {
        "new": 2, "updated": 0, "unchanged": 0, "operator": 0, "errors": 1,
    }
    assert len(report.error_log) == 1
    assert "argus-2" in report.error_log[0]
    assert "metadata write refused" in report.error_log[0]


def test_next_import_completes_a_row_that_failed(db, tmp_path):
    path = _csv(tmp_path, _rows())
    _refuse_metadata(db, "INSERT", "argus-2")
    import_csv(db, path, OverrideConfig())
    _allow_metadata(db)

    report = import_csv(db, path, OverrideConfig())

    assert _counts(report) == {
        "new": 1, "updated": 0, "unchanged": 2, "operator": 0, "errors": 0,
    }
    assert _stored(db)["2"] == ("first description", "argus-2", "Acme")


def test_row_with_no_device_category_leaves_nothing_behind(db, tmp_path):
    """The same fault from CSV content alone: metadata requires a category."""
    rows = [_row("argus-1"), _row("argus-2", device_category=""), _row("argus-3")]

    report = import_csv(db, _csv(tmp_path, rows), OverrideConfig())

    assert sorted(_stored(db)) == ["1", "3"]
    assert (report.imported_new, report.errors) == (2, 1)

    # Once Argus fills the category in, the row must import like any other.
    report = import_csv(db, _csv(tmp_path, _rows()), OverrideConfig())
    assert (report.imported_new, report.operator_preserved) == (1, 0)
    assert _stored(db)["2"] == ("first description", "argus-2", "Acme")


def test_update_is_undone_when_its_metadata_fails(db, tmp_path):
    import_csv(db, _csv(tmp_path, _rows()), OverrideConfig())
    _refuse_metadata(db, "UPDATE", "argus-2")
    path = _csv(tmp_path, _rows(description="second description", manufacturer="Apex"))

    report = import_csv(db, path, OverrideConfig())

    # argus-2 was reported as failed, so it must not be half changed.
    assert _stored(db) == {
        "1": ("second description", "argus-1", "Apex"),
        "2": ("first description", "argus-2", "Acme"),
        "3": ("second description", "argus-3", "Apex"),
    }
    assert _counts(report) == {
        "new": 0, "updated": 2, "unchanged": 0, "operator": 0, "errors": 1,
    }

    _allow_metadata(db)
    report = import_csv(db, path, OverrideConfig())
    assert _counts(report) == {
        "new": 0, "updated": 1, "unchanged": 2, "operator": 0, "errors": 0,
    }
    assert _stored(db)["2"] == ("second description", "argus-2", "Apex")


# Exits the process, with no cleanup, as the metadata write is about to run.
_KILLED_IMPORT = """
import os, sys
from lynceus.cli.import_argus import OverrideConfig, import_csv
from lynceus.db import Database

db_path, csv_path = sys.argv[1:]
db = Database(db_path)

def die_at_metadata_write(sql):
    is_metadata_write = "watchlist_metadata" in sql and not sql.startswith("SELECT")
    if is_metadata_write and "argus-2" in sql:
        os._exit(77)

db._conn.set_trace_callback(die_at_metadata_write)
import_csv(db, csv_path, OverrideConfig())
"""


def _killed_import(db_path: Path, csv_path: str) -> None:
    src = str(Path(lynceus.__file__).resolve().parents[1])
    done = subprocess.run(
        [sys.executable, "-c", _KILLED_IMPORT, str(db_path), csv_path],
        env={**os.environ, "PYTHONPATH": src},
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert done.returncode == 77, f"not killed where intended: {done.stderr}"


def test_kill_between_the_two_writes_of_a_new_row(tmp_path):
    db_path = tmp_path / "lynceus.db"
    path = _csv(tmp_path, _rows())

    _killed_import(db_path, path)

    db = Database(str(db_path))
    try:
        assert _stored(db) == {"1": ("first description", "argus-1", "Acme")}
        report = import_csv(db, path, OverrideConfig())
        assert _counts(report) == {
            "new": 2, "updated": 0, "unchanged": 1, "operator": 0, "errors": 0,
        }
    finally:
        db.close()


def test_kill_between_the_two_writes_of_an_update(tmp_path):
    db_path = tmp_path / "lynceus.db"
    db = Database(str(db_path))
    import_csv(db, _csv(tmp_path, _rows()), OverrideConfig())
    db.close()
    path = _csv(tmp_path, _rows(description="second description", manufacturer="Apex"))

    _killed_import(db_path, path)

    db = Database(str(db_path))
    try:
        assert _stored(db)["2"] == ("first description", "argus-2", "Acme")
    finally:
        db.close()


def test_update_keeps_created_at_and_only_touches_what_changed(db, tmp_path):
    """The timestamps ``upsert_metadata`` kept must survive the move."""
    import_csv(db, _csv(tmp_path, _rows()), OverrideConfig())
    with db.transaction() as conn:
        conn.execute("UPDATE watchlist_metadata SET created_at = 100, updated_at = 100")
    rows = [
        _row("argus-1"),
        _row("argus-2", description="second description"),  # watchlist only
        _row("argus-3", manufacturer="Apex"),  # metadata only
    ]

    report = import_csv(db, _csv(tmp_path, rows), OverrideConfig())

    assert (report.updated, report.unchanged) == (2, 1)
    stamps = {
        r[0]: (r[1], r[2])
        for r in db._conn.execute(
            "SELECT argus_record_id, created_at, updated_at FROM watchlist_metadata"
        )
    }
    assert stamps["argus-1"] == (100, 100)
    assert stamps["argus-2"] == (100, 100)
    assert stamps["argus-3"][0] == 100
    assert stamps["argus-3"][1] > 100
    assert _stored(db)["2"] == ("second description", "argus-2", "Acme")
    assert _stored(db)["3"] == ("first description", "argus-3", "Apex")
