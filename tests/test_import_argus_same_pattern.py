"""What the import says about a pattern that another row already holds."""

from __future__ import annotations

import logging

import pytest

from lynceus.cli.import_argus import OverrideConfig, import_csv
from lynceus.db import Database

from .test_import_argus import _before_the_insert, _row, _write_csv

_MAC = "02:00:5e:00:00:0a"


def _csv(tmp_path, record_id, category="unknown"):
    return _write_csv(
        tmp_path / f"{record_id}.csv",
        [_row(argus_record_id=record_id, identifier=_MAC, device_category=category)],
    )


@pytest.fixture
def db(tmp_path):
    database = Database(str(tmp_path / "t.db"))
    yield database
    database.close()


def _stored(db):
    return [
        tuple(r)
        for r in db._conn.execute(
            "SELECT w.severity, m.argus_record_id, m.device_category FROM watchlist w "
            "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id"
        )
    ]


def _expected(kept, declined):
    return (
        f"argus import: mac {_MAC!r}: a row with another argus_record_id has this "
        f"pattern (stored argus_record_id='rec-old', severity {kept!r}). This record "
        f"(argus_record_id='rec-new', severity {declined!r}) was not stored; "
        "the stored row is unchanged."
    )


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


def _check(report, caplog, db, before):
    assert (report.dropped_peer_collision, report.operator_preserved) == (1, 0)
    assert (report.imported_new, report.updated, report.unchanged, report.errors) == (0, 0, 0, 0)
    assert _warnings(caplog) == [_expected(before[0][0], "high")]
    assert _stored(db) == before


def test_another_import_stored_the_pattern_a_moment_ago(tmp_path, db, monkeypatch, caplog):
    old = _csv(tmp_path, "rec-old")

    def other_import(other):
        assert import_csv(other, old, OverrideConfig()).imported_new == 1

    _before_the_insert(db, monkeypatch, other_import)
    report = import_csv(db, _csv(tmp_path, "rec-new", "alpr"), OverrideConfig())
    _check(report, caplog, db, [("low", "rec-old", "unknown")])


@pytest.mark.parametrize("dry_run", [False, True])
def test_argus_gave_the_record_a_new_id(tmp_path, db, caplog, dry_run):
    import_csv(db, _csv(tmp_path, "rec-old"), OverrideConfig())
    before = _stored(db)
    caplog.clear()
    report = import_csv(db, _csv(tmp_path, "rec-new", "alpr"), OverrideConfig(), dry_run=dry_run)
    _check(report, caplog, db, before)


@pytest.mark.parametrize("dry_run", [False, True])
@pytest.mark.parametrize("record_id", [None, "yaml-made-up"], ids=["bare", "seeded"])
def test_operators_entry_keeps_the_operator_text(tmp_path, db, caplog, record_id, dry_run):
    metadata = record_id and {"argus_record_id": record_id, "device_category": "tracker"}
    db.add_watchlist(pattern=_MAC, pattern_type="mac", severity="med", metadata=metadata)
    report = import_csv(db, _csv(tmp_path, "rec-new", "alpr"), OverrideConfig(), dry_run=dry_run)
    assert (report.dropped_peer_collision, report.operator_preserved) == (0, 1)
    assert _warnings(caplog) == [
        f"argus import: operator-seeded mac {_MAC}: kept operator severity 'med', "
        "declined Argus severity 'high' (argus_record_id=rec-new). The operator "
        "row OVERRIDES Argus on conflict; its severity and description "
        "are preserved and no Argus metadata is attached. This re-reports "
        "every import until the operator resolves the disagreement."
    ]


def test_stored_id_that_is_not_text_does_not_fail_the_row(tmp_path, db, caplog):
    db.add_watchlist(
        pattern=_MAC,
        pattern_type="mac",
        severity="med",
        metadata={"argus_record_id": b"made-up", "device_category": "tracker"},
    )
    report = import_csv(db, _csv(tmp_path, "rec-new", "alpr"), OverrideConfig())
    assert (report.errors, report.dropped_peer_collision) == (0, 1)
    assert "stored argus_record_id=b'made-up'" in _warnings(caplog)[0]


def test_line_breaks_in_values_stay_on_one_line(tmp_path, db, caplog):
    pattern = "made\nup"

    def csv_for(record_id):
        return _write_csv(
            tmp_path / "wl.csv",
            [_row(argus_record_id=record_id, identifier=pattern, identifier_type="ssid_exact")],
        )

    import_csv(db, csv_for("old\nid"), OverrideConfig())
    caplog.clear()
    import_csv(db, csv_for("new\nid"), OverrideConfig())
    [message] = _warnings(caplog)
    assert "\n" not in message
    for value in (pattern, "old\nid", "new\nid"):
        assert repr(value) in message
