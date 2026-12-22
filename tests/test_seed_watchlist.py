"""Tests for the lynceus-seed-watchlist CLI."""

from __future__ import annotations

import logging

import pytest
import yaml

from lynceus.cli.seed_watchlist import (
    main,
    seed_ble_uuids,
    seed_from_yaml,
    seed_threat_ouis,
)
from lynceus.config import Config
from lynceus.db import Database
from lynceus.seeds.ble_uuids import TRACKER_UUIDS
from lynceus.seeds.corrections import correct_shipped_labels
from lynceus.seeds.threat_ouis import THREAT_OUIS


def _watchlist_rows(db: Database) -> list[dict]:
    return [dict(r) for r in db._conn.execute("SELECT * FROM watchlist").fetchall()]


def test_seed_threat_ouis_first_run_inserts_all(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    try:
        inserted, skipped = seed_threat_ouis(db)
        assert inserted == len(THREAT_OUIS)
        assert skipped == 0
        rows = _watchlist_rows(db)
        assert len(rows) == len(THREAT_OUIS)
        assert {r["pattern"] for r in rows} == {e["pattern"] for e in THREAT_OUIS}
        assert all(r["pattern_type"] == "oui" for r in rows)
    finally:
        db.close()


def test_seed_threat_ouis_idempotent(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    try:
        seed_threat_ouis(db)
        inserted, skipped = seed_threat_ouis(db)
        assert inserted == 0
        assert skipped == len(THREAT_OUIS)
        assert len(_watchlist_rows(db)) == len(THREAT_OUIS)
    finally:
        db.close()


def test_seed_from_yaml_valid_entries(tmp_path):
    yaml_path = tmp_path / "wl.yaml"
    yaml_path.write_text(
        yaml.safe_dump(
            {
                "entries": [
                    {
                        "pattern": "aa:bb:cc:dd:ee:ff",
                        "pattern_type": "mac",
                        "severity": "high",
                        "description": "test mac",
                    },
                    {
                        "pattern": "11:22:33",
                        "pattern_type": "oui",
                        "severity": "med",
                        "description": "test oui",
                    },
                    {
                        "pattern": "EvilSSID",
                        "pattern_type": "ssid",
                        "severity": "low",
                        "description": "test ssid",
                    },
                ]
            }
        )
    )
    db = Database(str(tmp_path / "t.db"))
    try:
        inserted, skipped = seed_from_yaml(db, str(yaml_path))
        assert inserted == 3
        assert skipped == 0
        assert len(_watchlist_rows(db)) == 3
    finally:
        db.close()


def test_seed_from_yaml_invalid_pattern_type_skipped(tmp_path):
    yaml_path = tmp_path / "wl.yaml"
    yaml_path.write_text(
        yaml.safe_dump(
            {
                "entries": [
                    {
                        "pattern": "aa:bb:cc",
                        "pattern_type": "cellular",
                        "severity": "high",
                        "description": "bad type",
                    },
                    {
                        "pattern": "11:22:33",
                        "pattern_type": "oui",
                        "severity": "low",
                        "description": "good",
                    },
                ]
            }
        )
    )
    db = Database(str(tmp_path / "t.db"))
    try:
        inserted, skipped = seed_from_yaml(db, str(yaml_path))
        assert inserted == 1
        assert skipped == 1
        rows = _watchlist_rows(db)
        assert len(rows) == 1
        assert rows[0]["pattern_type"] == "oui"
    finally:
        db.close()


def test_seed_from_yaml_invalid_severity_skipped(tmp_path):
    yaml_path = tmp_path / "wl.yaml"
    yaml_path.write_text(
        yaml.safe_dump(
            {
                "entries": [
                    {
                        "pattern": "aa:bb:cc",
                        "pattern_type": "oui",
                        "severity": "critical",
                        "description": "bad sev",
                    },
                    {
                        "pattern": "11:22:33",
                        "pattern_type": "oui",
                        "severity": "low",
                        "description": "good",
                    },
                ]
            }
        )
    )
    db = Database(str(tmp_path / "t.db"))
    try:
        inserted, skipped = seed_from_yaml(db, str(yaml_path))
        assert inserted == 1
        assert skipped == 1
    finally:
        db.close()


def test_seed_from_yaml_empty_pattern_skipped(tmp_path):
    yaml_path = tmp_path / "wl.yaml"
    yaml_path.write_text(
        yaml.safe_dump(
            {
                "entries": [
                    {
                        "pattern": "",
                        "pattern_type": "oui",
                        "severity": "low",
                        "description": "empty",
                    },
                    {
                        "pattern": "   ",
                        "pattern_type": "oui",
                        "severity": "low",
                        "description": "whitespace",
                    },
                    {
                        "pattern": "11:22:33",
                        "pattern_type": "oui",
                        "severity": "low",
                        "description": "good",
                    },
                ]
            }
        )
    )
    db = Database(str(tmp_path / "t.db"))
    try:
        inserted, skipped = seed_from_yaml(db, str(yaml_path))
        assert inserted == 1
        assert skipped == 2
    finally:
        db.close()


def test_main_neither_flag_returns_2(tmp_path):
    rc = main(["--db", str(tmp_path / "x.db")])
    assert rc == 2


def test_main_threat_ouis_returns_0(tmp_path):
    db_path = tmp_path / "x.db"
    rc = main(["--db", str(db_path), "--threat-ouis"])
    assert rc == 0
    db = Database(str(db_path))
    try:
        rows = _watchlist_rows(db)
        assert len(rows) == len(THREAT_OUIS)
    finally:
        db.close()


def test_seed_ble_uuids_first_run_inserts_all(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    try:
        inserted, skipped = seed_ble_uuids(db)
        assert inserted == len(TRACKER_UUIDS)
        assert skipped == 0
        rows = _watchlist_rows(db)
        assert len(rows) == len(TRACKER_UUIDS)
        assert {r["pattern"] for r in rows} == {e["pattern"] for e in TRACKER_UUIDS}
        assert all(r["pattern_type"] == "ble_uuid" for r in rows)
    finally:
        db.close()


def test_main_ble_uuids_flag_returns_0(tmp_path):
    db_path = tmp_path / "x.db"
    rc = main(["--db", str(db_path), "--ble-uuids"])
    assert rc == 0
    db = Database(str(db_path))
    try:
        rows = _watchlist_rows(db)
        assert len(rows) == len(TRACKER_UUIDS)
        assert all(r["pattern_type"] == "ble_uuid" for r in rows)
    finally:
        db.close()


# ---------------------------------------------------------------------------
# L-RULES-1: write-time pattern normalization.
# ---------------------------------------------------------------------------


def test_seed_watchlist_normalizes_uppercase_mac_at_write(tmp_path):
    """YAML-authored uppercase MACs must land lowercase in the DB so the
    poller's lowercase-normalized observation MAC matches at lookup time.
    THIS MUST FAIL PRE-FIX (the seeder wrote the YAML pattern verbatim)."""
    yaml_path = tmp_path / "wl.yaml"
    yaml_path.write_text(
        yaml.safe_dump(
            {
                "entries": [
                    {
                        "pattern": "AA:BB:CC:DD:EE:FF",
                        "pattern_type": "mac",
                        "severity": "high",
                        "description": "uppercase mac",
                    }
                ]
            }
        )
    )
    db = Database(str(tmp_path / "t.db"))
    try:
        seed_from_yaml(db, str(yaml_path))
        rows = _watchlist_rows(db)
        assert len(rows) == 1
        assert rows[0]["pattern"] == "aa:bb:cc:dd:ee:ff"
    finally:
        db.close()


def test_seed_watchlist_normalizes_hyphen_mac_at_write(tmp_path):
    """Hyphen-separated MACs (Linux convention from /sys/class/net) coerce
    to canonical colon form."""
    yaml_path = tmp_path / "wl.yaml"
    yaml_path.write_text(
        yaml.safe_dump(
            {
                "entries": [
                    {
                        "pattern": "aa-bb-cc-dd-ee-ff",
                        "pattern_type": "mac",
                        "severity": "high",
                        "description": "hyphen mac",
                    }
                ]
            }
        )
    )
    db = Database(str(tmp_path / "t.db"))
    try:
        seed_from_yaml(db, str(yaml_path))
        rows = _watchlist_rows(db)
        assert len(rows) == 1
        assert rows[0]["pattern"] == "aa:bb:cc:dd:ee:ff"
    finally:
        db.close()


def test_seed_watchlist_rejects_malformed_mac(tmp_path, caplog):
    """A YAML entry whose pattern can't be normalized (here: 3-octet
    string declared as a full MAC) is skipped with a WARNING; the
    counter surfaces in a summary log line so silent drops are
    visible. Other valid entries in the same file still land."""
    yaml_path = tmp_path / "wl.yaml"
    yaml_path.write_text(
        yaml.safe_dump(
            {
                "entries": [
                    {
                        "pattern": "AA:BB:CC",
                        "pattern_type": "mac",
                        "severity": "high",
                        "description": "too short for mac",
                    },
                    {
                        "pattern": "11:22:33:44:55:66",
                        "pattern_type": "mac",
                        "severity": "low",
                        "description": "valid",
                    },
                ]
            }
        )
    )
    db = Database(str(tmp_path / "t.db"))
    try:
        with caplog.at_level(logging.WARNING, logger="lynceus.cli.seed_watchlist"):
            inserted, skipped = seed_from_yaml(db, str(yaml_path))
        assert inserted == 1
        assert skipped == 1
        rows = _watchlist_rows(db)
        assert [r["pattern"] for r in rows] == ["11:22:33:44:55:66"]
        assert "rejected for normalization" in caplog.text
        assert "1 rejected for normalization" in caplog.text
    finally:
        db.close()


# ---------------------------------------------------------------------------
# A label we shipped wrong, in databases that already carry it.
#
# Through 1.6.0 `--ble-uuids` wrote FD5A as "Apple Find My / AirTag service" at
# severity high. FD5A is registered to Samsung. The seeder skips a pattern that
# is already present, so correcting the list alone would fix new installs and
# leave every existing one calling a Samsung tag an AirTag for good.
# ---------------------------------------------------------------------------

_FD5A = "0000fd5a-0000-1000-8000-00805f9b34fb"
_OLD_LABEL = {"severity": "high", "description": "Apple Find My / AirTag service"}


def _seed_row(db, **overrides):
    row = {"pattern": _FD5A, "pattern_type": "ble_uuid", **_OLD_LABEL, **overrides}
    return db.add_watchlist(**row)[0]


def _current_fd5a_seed():
    return next(e for e in TRACKER_UUIDS if e["pattern"] == _FD5A)


def test_reseeding_corrects_the_airtag_label_we_shipped(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    try:
        row_id = _seed_row(db)
        inserted, skipped = seed_ble_uuids(db)
        assert (inserted, skipped) == (len(TRACKER_UUIDS) - 1, 1)
        # Read back on a second connection: the first would show an uncommitted fix.
        db.close()
        db = Database(str(tmp_path / "t.db"))
        row = db.get_watchlist_entry_by_pattern(_FD5A, "ble_uuid")
        assert row["id"] == row_id, "corrected in place: alerts link to this row"
        assert "Samsung" in row["description"]
        assert "AirTag" not in row["description"]
        assert row["severity"] == _current_fd5a_seed()["severity"]
    finally:
        db.close()


def test_the_correction_is_logged_so_the_operator_learns_of_it(tmp_path, caplog):
    db = Database(str(tmp_path / "t.db"))
    try:
        _seed_row(db)
        with caplog.at_level(logging.WARNING, logger="lynceus.cli.seed_watchlist"):
            seed_ble_uuids(db)
        assert "Samsung" in caplog.text
        assert _FD5A in caplog.text
    finally:
        db.close()


@pytest.mark.parametrize("note", ["my own note", None])
def test_a_label_the_operator_wrote_is_never_rewritten(tmp_path, note):
    db = Database(str(tmp_path / "t.db"))
    try:
        _seed_row(db, description=note)
        seed_ble_uuids(db)
        row = db.get_watchlist_entry_by_pattern(_FD5A, "ble_uuid")
        assert (row["severity"], row["description"]) == ("high", note)
    finally:
        db.close()


@pytest.mark.parametrize("ours", ["", " - my car"], ids=["our words", "words added"])
def test_only_our_row_and_our_exact_words_are_corrected(tmp_path, ours):
    """An operator may use the same words for another tag, or add to them."""
    db = Database(str(tmp_path / "t.db"))
    other = "0000abcd-0000-1000-8000-00805f9b34fb"
    words = _OLD_LABEL["description"] + ours
    try:
        _seed_row(db, pattern=other)
        _seed_row(db, description=words)
        seed_ble_uuids(db)
        row = db.get_watchlist_entry_by_pattern(other, "ble_uuid")
        assert (row["severity"], row["description"]) == ("high", _OLD_LABEL["description"])
        row = db.get_watchlist_entry_by_pattern(_FD5A, "ble_uuid")
        assert ((row["severity"], row["description"]) == ("high", words)) is bool(ours)
    finally:
        db.close()


@pytest.mark.parametrize(("severity", "says"), [("high", True), ("low", False)])
def test_the_log_says_when_the_alert_level_went_down(tmp_path, caplog, severity, says):
    """High to med is ntfy priority 5 to 3. The operator should not have to notice."""
    db = Database(str(tmp_path / "t.db"))
    try:
        _seed_row(db, severity=severity)
        with caplog.at_level(logging.WARNING):
            seed_ble_uuids(db)
        assert ("severity goes from high to med" in caplog.text) is says
        assert ("severity goes" in caplog.text) is says
    finally:
        db.close()


def test_nothing_is_written_when_there_is_nothing_to_correct(tmp_path):
    """The daemon asks on every start. An UPDATE that matches no row still wants the
    write lock, so a busy database held the start up for five seconds and then
    logged a warning about a mislabelled row that was not there."""
    db = Database(str(tmp_path / "t.db"))
    try:
        seed_ble_uuids(db)
        ran: list[str] = []
        db._conn.set_trace_callback(ran.append)
        assert correct_shipped_labels(db) == 0
        db._conn.set_trace_callback(None)
        assert ran and not [s for s in ran if not s.lstrip().upper().startswith("SELECT")], ran
    finally:
        db.close()


def test_only_the_ble_uuid_row_is_corrected(tmp_path):
    """The same text under another pattern type is not the row we wrote."""
    db = Database(str(tmp_path / "t.db"))
    try:
        _seed_row(db, pattern_type="ble_local_name")
        seed_ble_uuids(db)
        row = db.get_watchlist_entry_by_pattern(_FD5A, "ble_local_name")
        assert row["description"] == _OLD_LABEL["description"]
    finally:
        db.close()


def test_a_changed_severity_survives_while_our_wrong_words_do_not(tmp_path):
    """⛔ Lowering a noisy row is not agreeing that it is an AirTag.

    Asking for both fields to be untouched would leave an operator who had only
    turned the severity down with "Apple Find My / AirTag service" for good, and
    nothing would say so.
    """
    db = Database(str(tmp_path / "t.db"))
    try:
        _seed_row(db, severity="low")
        seed_ble_uuids(db)
        row = db.get_watchlist_entry_by_pattern(_FD5A, "ble_uuid")
        assert row["severity"] == "low"
        assert "Samsung" in row["description"]
    finally:
        db.close()


def test_the_daemon_corrects_the_label_without_being_reseeded(tmp_path, caplog):
    """Nobody re-runs a seeder because they upgraded.

    The wrong words are on /watchlist and in its CSV export, so the fix has to
    reach a database whose owner does nothing but restart.
    """
    from lynceus.poller import Poller

    fixture = tmp_path / "kismet.json"
    fixture.write_text("[]", encoding="utf-8")
    config = Config(
        db_path=str(tmp_path / "t.db"),
        kismet_fixture_path=str(fixture),
        kismet_health_check_on_startup=False,
    )
    db = Database(config.db_path)
    _seed_row(db)
    db.close()

    with caplog.at_level(logging.WARNING):
        poller = Poller(config)
    poller.db.close()
    db = Database(config.db_path)
    try:
        row = db.get_watchlist_entry_by_pattern(_FD5A, "ble_uuid")
        assert "Samsung" in row["description"]
        assert _FD5A in caplog.text
    finally:
        db.close()


def _daemon_log(tmp_path, caplog, rules: str) -> str:
    from lynceus.poller import Poller

    fixture = tmp_path / "kismet.json"
    fixture.write_text("[]", encoding="utf-8")
    path = tmp_path / "rules.yaml"
    path.write_text(rules, encoding="utf-8")
    config = Config(
        db_path=str(tmp_path / "t.db"),
        kismet_fixture_path=str(fixture),
        kismet_health_check_on_startup=False,
        rules_path=str(path),
    )
    with caplog.at_level(logging.WARNING):
        Poller(config).db.close()
    return caplog.text


_PASTED_AIRTAG_RULE = f"""\
rules:
  - name: airtag_detected
    rule_type: ble_uuid
    severity: high
    patterns: [{_FD5A}]
    description: AirTag-class BLE tracker observed
"""


def test_the_daemon_says_the_pasted_airtag_rule_cannot_see_an_airtag(tmp_path, caplog):
    """⛔ Its owner believes they have an AirTag alert, and gets Samsung tags.

    ``lynceus-validate`` says so, but nobody runs it on account of having
    upgraded, for the same reason nobody re-runs the seeder.
    """
    said = _daemon_log(tmp_path, caplog, _PASTED_AIRTAG_RULE)
    assert "airtag_detected" in said and "belongs to Samsung" in said
    assert "apple_find_my" in said


def test_the_daemon_says_nothing_about_one_that_is_switched_off(tmp_path, caplog):
    off = _PASTED_AIRTAG_RULE + "    enabled: false\n"
    assert "belongs to Samsung" not in _daemon_log(tmp_path, caplog, off)


def test_a_failed_correction_does_not_stop_the_daemon(tmp_path, monkeypatch, caplog):
    """A label is worth less than a running detector."""
    import sqlite3

    from lynceus.poller import Poller

    def _boom(self, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(Database, "correct_shipped_watchlist_label", _boom)
    fixture = tmp_path / "kismet.json"
    fixture.write_text("[]", encoding="utf-8")
    config = Config(
        db_path=str(tmp_path / "t.db"),
        kismet_fixture_path=str(fixture),
        kismet_health_check_on_startup=False,
    )
    with caplog.at_level(logging.WARNING):
        poller = Poller(config)
    poller.db.close()
    assert "database is locked" in caplog.text


def test_correcting_twice_changes_nothing_the_second_time(tmp_path, caplog):
    db = Database(str(tmp_path / "t.db"))
    try:
        _seed_row(db)
        seed_ble_uuids(db)
        first = _watchlist_rows(db)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="lynceus.cli.seed_watchlist"):
            assert seed_ble_uuids(db) == (0, len(TRACKER_UUIDS))
        assert _watchlist_rows(db) == first
        assert caplog.text == ""
    finally:
        db.close()
