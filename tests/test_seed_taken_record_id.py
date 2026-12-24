"""An ``argus_record_id`` that another row has must cost one entry, not the run."""

from __future__ import annotations

import logging

import pytest
import yaml

from lynceus.cli.seed_watchlist import main
from lynceus.db import Database

_FIRST = "02:00:5e:00:00:01"
_CLASH = "02:00:5e:00:00:02"
_LAST = "02:00:5e:00:00:03"


def _entry(mac, record_id=None, severity="low"):
    entry = {"pattern": mac, "pattern_type": "mac", "severity": severity}
    if record_id is not None:
        entry["metadata"] = {"argus_record_id": record_id, "device_category": "tracker"}
    return entry


def _run(tmp_path, entries):
    path = tmp_path / "wl.yaml"
    path.write_text(yaml.safe_dump({"entries": entries}), encoding="utf-8")
    return main(["--db", str(tmp_path / "t.db"), "--yaml", str(path)])


def _query(tmp_path, sql):
    db = Database(str(tmp_path / "t.db"))
    try:
        return [tuple(r) for r in db._conn.execute(sql).fetchall()]
    finally:
        db.close()


_SAVED = (
    "SELECT w.pattern, m.argus_record_id FROM watchlist w "
    "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id ORDER BY w.pattern"
)


def test_taken_record_id_skips_only_that_entry_twice_in_a_row(tmp_path, caplog):
    entries = [_entry(_FIRST, "rec-made-up"), _entry(_CLASH, "rec-made-up"), _entry(_LAST)]
    caplog.set_level(logging.INFO)
    for inserted, skipped in ((2, 0), (0, 2)):
        caplog.clear()
        assert _run(tmp_path, entries) == 1
        assert _query(tmp_path, _SAVED) == [(_FIRST, "rec-made-up"), (_LAST, None)]
        holder = _query(tmp_path, f"SELECT id FROM watchlist WHERE pattern = '{_FIRST}'")[0][0]
        warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
        assert warnings == [
            f"skipping entry mac/{_CLASH!r}: argus_record_id 'rec-made-up' already belongs to "
            f"watchlist row {holder} (mac/{_FIRST!r}); nothing from this entry was saved"
        ]
        assert "Seed complete" not in caplog.text
        assert "upserted metadata for mac/" + _CLASH not in caplog.text
        assert caplog.records[-1].levelno == logging.ERROR
        assert caplog.records[-1].getMessage() == (
            f"Seed INCOMPLETE: {inserted} inserted, {skipped} skipped, 1 refused "
            "(argus_record_id taken; see the WARNING lines above)"
        )


@pytest.mark.parametrize("own_metadata", [None, "rec-own"])
def test_row_already_there_keeps_what_it_had(tmp_path, own_metadata):
    assert _run(tmp_path, [_entry(_FIRST, "rec-made-up"), _entry(_CLASH, own_metadata)]) == 0
    before = _query(tmp_path, _SAVED)
    assert _run(tmp_path, [_entry(_CLASH, "rec-made-up"), _entry(_LAST)]) == 1
    assert _query(tmp_path, _SAVED) == [*before, (_LAST, None)]


def test_another_broken_rule_still_ends_the_run(tmp_path, caplog):
    assert _run(tmp_path, [_entry(_FIRST, "rec-made-up")]) == 0
    db = Database(str(tmp_path / "t.db"))
    try:
        db._conn.execute(
            "CREATE TRIGGER refuse_metadata BEFORE INSERT ON watchlist_metadata "
            "BEGIN SELECT RAISE(ABORT, 'made-up rule'); END"
        )
        db._conn.commit()
    finally:
        db.close()
    # The id is free here, and then taken: neither time is it what was refused.
    for record_id in ("rec-free", "rec-made-up"):
        caplog.clear()
        assert _run(tmp_path, [_entry(_CLASH, record_id), _entry(_LAST)]) == 1
        assert "seed failed" in caplog.text
        assert _query(tmp_path, _SAVED) == [(_FIRST, "rec-made-up")]


def test_entry_skipped_for_another_reason_keeps_exit_zero(tmp_path, caplog):
    caplog.set_level(logging.INFO)
    assert _run(tmp_path, [_entry(_FIRST, severity="made-up"), _entry(_LAST)]) == 0
    assert caplog.records[-1].getMessage() == "Seed complete: 1 inserted, 1 skipped"


def test_warning_names_the_holder_among_rows_with_metadata(tmp_path, caplog):
    before, after = "02:00:5e:00:00:04", "02:00:5e:00:00:05"
    entries = [
        _entry(before, "rec-before"),
        _entry(_FIRST, "rec-made-up"),
        _entry(after, "rec-after"),
        _entry(_CLASH, "rec-made-up"),
    ]
    assert _run(tmp_path, entries) == 1
    holder = _query(tmp_path, f"SELECT id FROM watchlist WHERE pattern = '{_FIRST}'")[0][0]
    assert f"watchlist row {holder} (mac/{_FIRST!r})" in caplog.text


def test_line_breaks_in_patterns_stay_on_one_line(tmp_path, caplog):
    def ssid(name):
        return {**_entry(name, "rec-made-up"), "pattern_type": "ssid"}

    assert _run(tmp_path, [ssid("made\nup"), ssid("other\nname")]) == 1
    [message] = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert "\n" not in message
    assert repr("made\nup") in message and repr("other\nname") in message
