"""Tests for evidence snapshot capture and retention."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from pydantic import ValidationError

from lynceus.config import CaptureConfig, Config
from lynceus.db import Database
from lynceus.evidence import (
    _PROBE_SSID_KEYS,
    STATE_KEY_LAST_EVIDENCE_PRUNE,
    capture_evidence,
    prune_old_evidence,
)
from lynceus.kismet import (
    _PROBED_SSID_MAP_FIELD,
    _PROBED_SSID_RECORD_FIELD,
    _TYPE_MAP,
    FakeKismetClient,
)
from lynceus.poller import STATE_KEY_LAST_POLL, poll_once
from lynceus.rules import Rule, Ruleset

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "kismet_devices.json"

MAC = "aa:bb:cc:dd:ee:ff"
LOC = "lab"


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "lynceus.db")


@pytest.fixture
def db(db_path):
    d = Database(db_path)
    d.ensure_location(LOC, "Lab")
    d.upsert_device(MAC, "wifi", "TestVendor", 0, 1700000000)
    yield d
    d.close()


@pytest.fixture
def alert_id(db):
    return db.add_alert(
        ts=1700000000,
        rule_name="test_rule",
        mac=MAC,
        message="boom",
        severity="high",
    )


def _kismet_record(
    *,
    with_signal_rrd: bool = True,
    with_location: bool = True,
    minute_vec: list[int] | None = None,
    last_signal: int = -50,
    rrd_last_time: int = 1700000100,
) -> dict:
    """Build a minimal-but-realistic Kismet device record."""
    record: dict = {
        "kismet.device.base.macaddr": MAC,
        "kismet.device.base.type": "Wi-Fi AP",
        "kismet.device.base.first_time": 1699999100,
        "kismet.device.base.last_time": 1700000100,
        "kismet.device.base.manuf": "TestVendor",
    }
    if with_signal_rrd:
        if minute_vec is None:
            minute_vec = [-50 - i for i in range(60)]
        record["kismet.device.base.signal"] = {
            "kismet.common.signal.last_signal": last_signal,
            "kismet.common.signal.signal_rrd": {
                "kismet.common.rrd.last_time": rrd_last_time,
                "kismet.common.rrd.minute_vec": minute_vec,
            },
        }
    if with_location:
        record["kismet.device.base.location"] = {
            "kismet.common.location.last": {
                "kismet.common.location.geopoint": [-122.4194, 37.7749],
                "kismet.common.location.alt": 52.0,
                "kismet.common.location.time_sec": 1700000095,
            }
        }
    return record


# ---------------------------- migration / schema ----------------------------


def test_migration_creates_evidence_table(db):
    rows = db._conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='evidence_snapshots'"
    ).fetchall()
    assert len(rows) == 1


def test_migration_creates_indexes(db):
    names = {
        r[0]
        for r in db._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='evidence_snapshots'"
        ).fetchall()
    }
    assert "evidence_alert_id_idx" in names
    assert "evidence_mac_captured_idx" in names
    # Migration 008: captured_at-only index for the retention prune.
    # Without this, DELETE WHERE captured_at < ? falls back to a full
    # table scan because (mac, captured_at DESC) leads with mac.
    assert "evidence_captured_at_idx" in names


def test_migration_idempotent(db_path):
    Database(db_path).close()
    Database(db_path).close()
    db = Database(db_path)
    rows = db._conn.execute("SELECT COUNT(*) FROM evidence_snapshots").fetchone()[0]
    db.close()
    assert rows == 0


def test_migration_009_adds_do_not_publish_column(db):
    """Migration 009 lands the v0.5.0 forward-compat column. No
    production logic uses it in v0.4.0; adding it now (while the
    table is empty or small) avoids a destructive migration when
    public-feed export ships."""
    cols = {row[1] for row in db._conn.execute("PRAGMA table_info(evidence_snapshots)").fetchall()}
    assert "do_not_publish" in cols


def test_capture_defaults_do_not_publish_to_zero(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record())
    assert rid is not None
    row = db._conn.execute(
        "SELECT do_not_publish FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    assert row["do_not_publish"] == 0


def test_get_evidence_for_alert_returns_do_not_publish(db, alert_id):
    capture_evidence(db, alert_id, MAC, _kismet_record())
    evidence = db.get_evidence_for_alert(alert_id)
    assert evidence is not None
    assert evidence["do_not_publish"] == 0


# ------------------------------- capture path -------------------------------


def test_capture_inserts_row_with_full_record(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000200)
    assert isinstance(rid, int) and rid > 0
    row = db._conn.execute("SELECT * FROM evidence_snapshots WHERE id = ?", (rid,)).fetchone()
    assert row["alert_id"] == alert_id
    assert row["mac"] == MAC
    assert row["captured_at"] == 1700000200
    decoded = json.loads(row["kismet_record_json"])
    assert decoded["kismet.device.base.macaddr"] == MAC
    assert decoded["kismet.device.base.manuf"] == "TestVendor"


def test_capture_extracts_rssi_history_60_samples(db, alert_id):
    minute_vec = list(range(-50, -110, -1))  # 60 entries
    rid = capture_evidence(
        db, alert_id, MAC, _kismet_record(minute_vec=minute_vec, rrd_last_time=2000)
    )
    row = db._conn.execute(
        "SELECT rssi_history_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    history = json.loads(row["rssi_history_json"])
    assert len(history) == 60
    for entry in history:
        assert set(entry.keys()) == {"ts", "rssi"}
    # The most-recent sample (last in reversed iteration order) should carry
    # the rrd_last_time stamp.
    timestamps = [e["ts"] for e in history]
    assert max(timestamps) == 2000
    assert min(timestamps) == 2000 - 59
    # Oldest-first, as the docstring promises (cold review 2026-12-12).
    assert timestamps == sorted(timestamps)


def test_capture_rssi_history_null_when_signal_rrd_absent(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record(with_signal_rrd=False))
    row = db._conn.execute(
        "SELECT rssi_history_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    assert row["rssi_history_json"] is None


def test_capture_rssi_history_null_when_minute_vec_malformed(db, alert_id):
    record = _kismet_record()
    # Strip out the minute_vec to simulate a malformed signal_rrd block.
    record["kismet.device.base.signal"]["kismet.common.signal.signal_rrd"] = {
        "kismet.common.rrd.last_time": 1700000100
        # minute_vec missing
    }
    rid = capture_evidence(db, alert_id, MAC, record)
    assert rid is not None
    row = db._conn.execute(
        "SELECT rssi_history_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    assert row["rssi_history_json"] is None


def test_capture_extracts_gps_when_present(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record(), store_gps=True)
    row = db._conn.execute(
        "SELECT gps_lat, gps_lon, gps_alt, gps_captured_at FROM evidence_snapshots WHERE id = ?",
        (rid,),
    ).fetchone()
    assert row["gps_lat"] == pytest.approx(37.7749)
    assert row["gps_lon"] == pytest.approx(-122.4194)
    assert row["gps_alt"] == pytest.approx(52.0)
    assert row["gps_captured_at"] == 1700000095


def test_capture_gps_null_when_location_absent(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record(with_location=False), store_gps=True)
    row = db._conn.execute(
        "SELECT gps_lat, gps_lon, gps_alt, gps_captured_at FROM evidence_snapshots WHERE id = ?",
        (rid,),
    ).fetchone()
    assert row["gps_lat"] is None
    assert row["gps_lon"] is None
    assert row["gps_alt"] is None
    assert row["gps_captured_at"] is None


def test_capture_handles_string_record(db, alert_id, caplog):
    """Malformed kismet_record (string instead of dict): warn, return None."""
    with caplog.at_level(logging.WARNING):
        result = capture_evidence(db, alert_id, MAC, "not a dict")
    assert result is None
    rows = db._conn.execute("SELECT COUNT(*) FROM evidence_snapshots").fetchone()[0]
    assert rows == 0
    assert any(
        r.levelname == "WARNING" and "evidence" in r.getMessage().lower() for r in caplog.records
    )


def test_capture_handles_missing_keys(db, alert_id):
    # Pass a dict without any of the expected fields. capture should still
    # write a row (json.dumps of an empty dict round-trips fine; signal/gps
    # gracefully degrade to NULL).
    rid = capture_evidence(db, alert_id, MAC, {"some_other_key": "value"})
    assert rid is not None
    row = db._conn.execute(
        "SELECT rssi_history_json, gps_lat FROM evidence_snapshots WHERE id = ?",
        (rid,),
    ).fetchone()
    assert row["rssi_history_json"] is None
    assert row["gps_lat"] is None


def test_capture_serializes_non_json_native_with_default_str(db, alert_id):
    """default=str must convert datetime-like values without raising."""
    import datetime as _dt

    record = _kismet_record()
    record["captured_at_external"] = _dt.datetime(2026, 5, 10, 12, 0, 0)
    rid = capture_evidence(db, alert_id, MAC, record)
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    decoded = json.loads(row["kismet_record_json"])
    # The datetime was stringified, not raised on.
    assert "captured_at_external" in decoded
    assert isinstance(decoded["captured_at_external"], str)


# -------------------------- foreign-key cascade -----------------------------


def test_foreign_keys_pragma_is_on(db):
    """PRAGMA foreign_keys is per-connection in SQLite (not persistent
    in the file), so test_foreign_key_cascade_deletes_evidence below is
    silently load-bearing on Database.__init__ setting it. Pin the
    contract independently — if a future refactor moves the PRAGMA to
    a place that the running daemon's connection bypasses (raw
    sqlite3.connect, a worker thread, etc.), this guards against the
    regression even if cascade deletes appear to "work" because the
    constraint is parsed-but-inert."""
    result = db._conn.execute("PRAGMA foreign_keys").fetchone()[0]
    assert result == 1, "PRAGMA foreign_keys must be ON for cascade deletes"


def test_foreign_key_cascade_deletes_evidence(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record())
    assert rid is not None
    with db._conn:
        db._conn.execute("DELETE FROM alerts WHERE id = ?", (alert_id,))
    rows = db._conn.execute(
        "SELECT COUNT(*) FROM evidence_snapshots WHERE alert_id = ?",
        (alert_id,),
    ).fetchone()[0]
    assert rows == 0


# --------------------------- poll-path integration --------------------------


def _ruleset_for_fixture_mac() -> Ruleset:
    return Ruleset(
        rules=[
            Rule(
                name="watch_apple",
                rule_type="watchlist_mac",
                severity="high",
                patterns=["a4:83:e7:11:22:33"],
            )
        ]
    )


def test_poll_path_captures_evidence_on_alert(db_path):
    cfg = Config(
        kismet_fixture_path=str(FIXTURE_PATH),
        db_path=db_path,
        location_id="testloc",
        location_label="Test",
    )
    db = Database(db_path)
    client = FakeKismetClient(str(FIXTURE_PATH))
    poll_once(client, db, cfg, 1700001000, ruleset=_ruleset_for_fixture_mac())
    alerts = db._conn.execute("SELECT id FROM alerts WHERE rule_name = 'watch_apple'").fetchall()
    snapshots = db._conn.execute("SELECT alert_id, mac FROM evidence_snapshots").fetchall()
    db.close()
    assert len(alerts) == 1
    assert len(snapshots) == 1
    assert snapshots[0]["alert_id"] == alerts[0]["id"]
    assert snapshots[0]["mac"] == "a4:83:e7:11:22:33"


def test_one_snapshot_per_alert_via_dedup(db_path):
    """A re-fired alert (within the dedup window) does not yield a 2nd snapshot."""
    cfg = Config(
        kismet_fixture_path=str(FIXTURE_PATH),
        db_path=db_path,
        location_id="testloc",
        location_label="Test",
    )
    db = Database(db_path)
    client = FakeKismetClient(str(FIXTURE_PATH))

    poll_once(client, db, cfg, 1700001000, ruleset=_ruleset_for_fixture_mac())
    # Reset the poll state so the same fixture devices are re-emitted on the
    # next call. Without this, get_devices_since(1700001000) returns nothing
    # and the dedup path is never exercised.
    db.set_state(STATE_KEY_LAST_POLL, "0")
    poll_once(client, db, cfg, 1700001100, ruleset=_ruleset_for_fixture_mac())

    alerts = db._conn.execute("SELECT id FROM alerts WHERE rule_name = 'watch_apple'").fetchall()
    snapshots = db._conn.execute("SELECT id FROM evidence_snapshots").fetchall()
    db.close()
    assert len(alerts) == 1
    assert len(snapshots) == 1


def test_capture_disabled_in_poll_path_writes_no_snapshots(db_path):
    cfg = Config(
        kismet_fixture_path=str(FIXTURE_PATH),
        db_path=db_path,
        location_id="testloc",
        location_label="Test",
        evidence_capture_enabled=False,
    )
    db = Database(db_path)
    client = FakeKismetClient(str(FIXTURE_PATH))
    poll_once(client, db, cfg, 1700001000, ruleset=_ruleset_for_fixture_mac())
    alerts = db._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    snapshots = db._conn.execute("SELECT COUNT(*) FROM evidence_snapshots").fetchone()[0]
    db.close()
    assert alerts >= 1
    assert snapshots == 0


# ------------------------------ retention prune -----------------------------


def test_prune_deletes_only_old_rows(db, alert_id):
    new_id = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    old_id = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    # Backdate the second row to 100 days ago.
    with db._conn:
        db._conn.execute(
            "UPDATE evidence_snapshots SET captured_at = ? WHERE id = ?",
            (1700000000 - 100 * 86400, old_id),
        )
    deleted, oldest, _ = prune_old_evidence(db, retention_days=90, now_ts=1700000000)
    assert deleted == 1
    assert oldest == 1700000000
    remaining = db._conn.execute("SELECT id FROM evidence_snapshots ORDER BY id").fetchall()
    assert [r["id"] for r in remaining] == [new_id]


def test_prune_returns_zero_when_nothing_to_delete(db, alert_id):
    capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    deleted, oldest, _ = prune_old_evidence(db, retention_days=90, now_ts=1700000000)
    assert deleted == 0
    assert oldest == 1700000000


def test_prune_returns_none_oldest_when_table_empty(db):
    deleted, oldest, _ = prune_old_evidence(db, retention_days=90, now_ts=1700000000)
    assert deleted == 0
    assert oldest is None


def test_prune_logs_at_info_when_runs(db, alert_id, caplog):
    capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    with caplog.at_level(logging.INFO, logger="lynceus.evidence"):
        prune_old_evidence(db, retention_days=90, now_ts=1700000000)
    msgs = [r.getMessage() for r in caplog.records]
    assert any("Pruned" in m and "evidence" in m for m in msgs)


def test_poll_path_runs_prune_after_24h(db_path, monkeypatch):
    cfg = Config(
        kismet_fixture_path=str(FIXTURE_PATH),
        db_path=db_path,
        location_id="testloc",
        location_label="Test",
    )
    db = Database(db_path)
    client = FakeKismetClient(str(FIXTURE_PATH))
    poll_once(client, db, cfg, 1700001000, ruleset=_ruleset_for_fixture_mac())
    # First poll initialises the prune-state.
    assert db.get_state(STATE_KEY_LAST_EVIDENCE_PRUNE) == "1700001000"
    # Second poll inside the 24h window: state should not advance.
    db.set_state(STATE_KEY_LAST_POLL, "0")
    poll_once(client, db, cfg, 1700001500, ruleset=_ruleset_for_fixture_mac())
    assert db.get_state(STATE_KEY_LAST_EVIDENCE_PRUNE) == "1700001000"
    # After 24h+: state advances.
    db.set_state(STATE_KEY_LAST_POLL, "0")
    poll_once(client, db, cfg, 1700001000 + 86401, ruleset=_ruleset_for_fixture_mac())
    assert db.get_state(STATE_KEY_LAST_EVIDENCE_PRUNE) == str(1700001000 + 86401)
    db.close()


# --------------------------------- config -----------------------------------


def test_config_defaults():
    cfg = Config()
    assert cfg.evidence_capture_enabled is True
    assert cfg.evidence_retention_days == 90


def test_config_rejects_zero_retention():
    with pytest.raises(ValidationError):
        Config(evidence_retention_days=0)


def test_config_rejects_negative_retention():
    with pytest.raises(ValidationError):
        Config(evidence_retention_days=-1)


def test_config_rejects_too_large_retention():
    with pytest.raises(ValidationError):
        Config(evidence_retention_days=3651)


def test_config_accepts_boundary_values():
    assert Config(evidence_retention_days=1).evidence_retention_days == 1
    assert Config(evidence_retention_days=3650).evidence_retention_days == 3650


# ---------------------------- regression (rc3) ------------------------------


def test_capture_circular_record_does_not_raise(db, alert_id, caplog):
    """REGRESSION: capture_evidence with a circular dict must NOT raise.

    json.dumps on a circular reference raises ``ValueError`` (CPython encodes
    it as "Circular reference detected"). Without the try/except guard around
    the capture body, that exception would escape the function — which in the
    poll loop means the *next* hit in the same observation never gets its
    add_alert attempted, and the evidence write itself is silently lost.

    The guarantee here is: capture_evidence catches its own failures so the
    alert path can never be derailed by malformed Kismet input. Returning
    None (rather than raising) is part of the contract.
    """
    bad: dict = {"foo": "bar"}
    bad["self"] = bad  # circular

    with caplog.at_level(logging.WARNING):
        result = capture_evidence(db, alert_id, MAC, bad)

    assert result is None
    # The pre-existing alert is still in the DB (capture must not roll it back):
    assert (
        db._conn.execute("SELECT COUNT(*) FROM alerts WHERE id = ?", (alert_id,)).fetchone()[0] == 1
    )
    # No evidence row was written for that alert:
    assert (
        db._conn.execute(
            "SELECT COUNT(*) FROM evidence_snapshots WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()[0]
        == 0
    )
    # A WARNING (not ERROR) was logged.
    assert any(r.levelname == "WARNING" for r in caplog.records)
    assert not any(r.levelname == "ERROR" for r in caplog.records)


# ----------------------- redaction per capture toggle -----------------------


def _wifi_record_with_probes() -> dict:
    """Wi-Fi AP record carrying the probed-SSID nest the toggle gates."""
    record = _kismet_record()
    record["dot11.device"] = {
        "dot11.device.last_probed_ssid_csum_map": {
            "0xdeadbeef": {"dot11.probedssid.ssid": "HomeNet-5G"},
            "0xcafef00d": {"dot11.probedssid.ssid": "AirportFreeWiFi"},
        }
    }
    return record


def _ble_record_with_friendly_names() -> dict:
    """BLE record carrying the friendly-name fields the toggle gates."""
    return {
        "kismet.device.base.macaddr": "06:aa:bb:cc:dd:ee",
        "kismet.device.base.type": "BTLE",
        "kismet.device.base.first_time": 1699999300,
        "kismet.device.base.last_time": 1700000300,
        "kismet.device.base.name": "John's iPhone",
        "btle": {
            "btle.device.name": "John's iPhone",
            "btle.advertised.name": "John's iPhone (BLE adv)",
        },
    }


def test_capture_redacts_probe_ssids_when_toggle_disabled(db, alert_id):
    record = _wifi_record_with_probes()
    rid = capture_evidence(db, alert_id, MAC, record, capture=CaptureConfig(probe_ssids=False))
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    blob = row["kismet_record_json"]
    # The csum-map key and the nested per-record SSID key must both be gone.
    assert "dot11.device.last_probed_ssid_csum_map" not in blob
    assert "dot11.probedssid.ssid" not in blob
    assert "HomeNet-5G" not in blob
    assert "AirportFreeWiFi" not in blob


def test_capture_redacts_ble_friendly_names_when_toggle_disabled(db, alert_id):
    record = _ble_record_with_friendly_names()
    rid = capture_evidence(
        db,
        alert_id,
        MAC,
        record,
        capture=CaptureConfig(probe_ssids=False, ble_friendly_names=False),
    )
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    blob = row["kismet_record_json"]
    decoded = json.loads(blob)
    assert "kismet.device.base.name" not in decoded
    assert "btle.device.name" not in blob
    assert "btle.advertised.name" not in blob
    assert "John's iPhone" not in blob


# Every Kismet device-type string whose kismet.device.base.name carries a
# Bluetooth friendly name rather than a Wi-Fi SSID, DERIVED from the ingest
# layer's own map rather than transcribed. The redactor must cover the whole
# family: a hand-copied subset is how "BR/EDR" was missed, and a hand-copied
# subset here would be blind to the same mistake made again.
_BLUETOOTH_KISMET_TYPES = frozenset(
    kismet_type
    for kismet_type, family in _TYPE_MAP.items()
    if family in {"ble", "bt_classic"}
)


def test_bluetooth_type_derivation_is_not_vacuous():
    """The parametrised sweep below is only a guard if its universe is real.

    An empty or one-element derived set would make every case pass while
    proving nothing, so pin the floor AND the specific string that was
    missing: Kismet emits "BR/EDR" for Bluetooth Classic depending on
    version and datasource (kismet.py documents it as live in the Parrot-OS
    probe's device-type frequency table).
    """
    assert len(_BLUETOOTH_KISMET_TYPES) >= 3
    assert "BR/EDR" in _BLUETOOTH_KISMET_TYPES
    assert "BTLE" in _BLUETOOTH_KISMET_TYPES
    assert "Bluetooth" in _BLUETOOTH_KISMET_TYPES
    # And it must NOT swallow the Wi-Fi family, whose base.name is an SSID
    # the operator needs for triage.
    assert "Wi-Fi AP" not in _BLUETOOTH_KISMET_TYPES


@pytest.mark.parametrize("kismet_type", sorted(_BLUETOOTH_KISMET_TYPES))
def test_capture_redacts_friendly_name_for_every_bluetooth_type(db, alert_id, kismet_type):
    """ble_friendly_names=False must strip base.name for the WHOLE family.

    The operator opted out of storing Bluetooth friendly names. Honouring
    that for "BTLE" alone still writes "John's iPhone" to disk for a device
    Kismet happened to type "BR/EDR".
    """
    record = _ble_record_with_friendly_names()
    record["kismet.device.base.type"] = kismet_type
    rid = capture_evidence(
        db,
        alert_id,
        MAC,
        record,
        capture=CaptureConfig(probe_ssids=False, ble_friendly_names=False),
    )
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    blob = row["kismet_record_json"]
    assert "kismet.device.base.name" not in json.loads(blob)
    assert "John's iPhone" not in blob


def test_capture_keeps_wifi_ssid_in_base_name_when_ble_names_disabled(db, alert_id):
    """The CONTROL for the sweep above: opting out of Bluetooth friendly
    names must not strip a Wi-Fi SSID out of the same key. Without this, a
    fix that stripped base.name unconditionally would pass every case."""
    record = _kismet_record()
    record["kismet.device.base.name"] = "Hendricks_Home"
    rid = capture_evidence(
        db,
        alert_id,
        MAC,
        record,
        capture=CaptureConfig(probe_ssids=False, ble_friendly_names=False),
    )
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    assert json.loads(row["kismet_record_json"])["kismet.device.base.name"] == "Hendricks_Home"


# The probe-SSID opt-out, checked against REAL Kismet output rather than
# against a fixture that encodes our belief about its shape. That distinction
# is not academic here: the hand-built fixture above nests the probed SSIDs in
# a DICT under `dot11.device.last_probed_ssid_csum_map`, and real Kismet
# 2025.09 emits a LIST under `dot11.device.probed_ssid_map`. The redactor named
# the fixture's key, the parser named Kismet's, and the existing test passed
# because it was testing the fixture.
_REAL_CAPTURE = Path(__file__).parent / "fixtures" / "kismet_devices_real_2025_09.json"


def _real_record_with_probes() -> dict:
    devices = json.loads(_REAL_CAPTURE.read_text(encoding="utf-8"))
    for device in devices:
        dot11 = device.get("dot11.device")
        if isinstance(dot11, dict) and dot11.get("dot11.device.probed_ssid_map"):
            return device
    raise AssertionError(
        "the real-capture fixture no longer contains a probed-SSID map; this "
        "test is now vacuous and needs a fixture that does"
    )


def test_the_redactor_covers_every_probe_key_the_parser_reads():
    """Derived, not transcribed. Two lists of Kismet key names drifting apart
    is what put `dot11.device.last_probed_ssid_csum_map` -- a key Kismet does
    not emit -- in the redactor while the parser read a different one."""
    assert _PROBED_SSID_MAP_FIELD in _PROBE_SSID_KEYS
    assert _PROBED_SSID_RECORD_FIELD in _PROBE_SSID_KEYS


def test_the_real_probed_ssid_names_do_not_survive_the_opt_out(db, alert_id):
    """⭐ Against real Kismet output. The operator said do not keep these."""
    record = _real_record_with_probes()
    probed = record["dot11.device"]["dot11.device.probed_ssid_map"]
    names = [e.get("dot11.probedssid.ssid") for e in probed]
    names = [n for n in names if n]
    assert names, "the fixture's probed records carry no SSID string — vacuous"

    rid = capture_evidence(
        db, alert_id, MAC, record, capture=CaptureConfig(probe_ssids=False)
    )
    assert rid is not None
    blob = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()["kismet_record_json"]

    for name in names:
        assert name not in blob, f"probed SSID {name!r} survived probe_ssids=False"
    # And the container itself is gone, not merely emptied of its leaf keys.
    assert "dot11.device.probed_ssid_map" not in json.loads(blob).get("dot11.device", {})


def test_the_real_probed_ssids_ARE_kept_when_the_operator_opted_in(db, alert_id):
    """The CONTROL. Redaction that always fires is not redaction, it is loss —
    and this data is the point of the capture for an operator who wants it."""
    record = _real_record_with_probes()
    names = [
        e.get("dot11.probedssid.ssid")
        for e in record["dot11.device"]["dot11.device.probed_ssid_map"]
    ]
    names = [n for n in names if n]

    rid = capture_evidence(
        db, alert_id, MAC, record, capture=CaptureConfig(probe_ssids=True)
    )
    blob = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()["kismet_record_json"]
    for name in names:
        assert name in blob, f"probed SSID {name!r} was dropped despite opt-IN"


def test_capture_does_not_mutate_upstream_record(db, alert_id):
    record = _wifi_record_with_probes()
    record_before = json.dumps(record, sort_keys=True)
    capture_evidence(db, alert_id, MAC, record, capture=CaptureConfig(probe_ssids=False))
    record_after = json.dumps(record, sort_keys=True)
    assert record_before == record_after


def test_capture_with_both_toggles_on_keeps_all_fields(db, alert_id):
    record = _wifi_record_with_probes()
    rid = capture_evidence(
        db,
        alert_id,
        MAC,
        record,
        capture=CaptureConfig(probe_ssids=True, ble_friendly_names=True),
    )
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    decoded = json.loads(row["kismet_record_json"])
    assert "dot11.device" in decoded
    assert "dot11.device.last_probed_ssid_csum_map" in decoded["dot11.device"]
    assert (
        decoded["dot11.device"]["dot11.device.last_probed_ssid_csum_map"]["0xdeadbeef"][
            "dot11.probedssid.ssid"
        ]
        == "HomeNet-5G"
    )


def test_capture_keeps_wifi_ssid_even_when_ble_names_disabled(db, alert_id):
    """kismet.device.base.name is the SSID for Wi-Fi devices; BLE-name
    redaction must not strip it for non-BLE device types."""
    record = _kismet_record()
    record["kismet.device.base.name"] = "HomeNet"
    rid = capture_evidence(
        db,
        alert_id,
        MAC,
        record,
        capture=CaptureConfig(probe_ssids=False, ble_friendly_names=False),
    )
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    decoded = json.loads(row["kismet_record_json"])
    assert decoded.get("kismet.device.base.name") == "HomeNet"


# --------------------------- evidence_store_gps -----------------------------


def test_capture_omits_gps_when_evidence_store_gps_false(db, alert_id):
    """Default behaviour: GPS columns stay NULL even when the record has
    a location block. The geopoint Kismet emits is the OPERATOR's GPS
    fix; storing it by default would be a privacy regression."""
    rid = capture_evidence(db, alert_id, MAC, _kismet_record(), store_gps=False)
    assert rid is not None
    row = db._conn.execute(
        "SELECT gps_lat, gps_lon, gps_alt, gps_captured_at FROM evidence_snapshots WHERE id = ?",
        (rid,),
    ).fetchone()
    assert row["gps_lat"] is None
    assert row["gps_lon"] is None
    assert row["gps_alt"] is None
    assert row["gps_captured_at"] is None


def test_capture_includes_gps_when_evidence_store_gps_true(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record(), store_gps=True)
    assert rid is not None
    row = db._conn.execute(
        "SELECT gps_lat, gps_lon, gps_alt, gps_captured_at FROM evidence_snapshots WHERE id = ?",
        (rid,),
    ).fetchone()
    assert row["gps_lat"] == pytest.approx(37.7749)
    assert row["gps_lon"] == pytest.approx(-122.4194)
    assert row["gps_alt"] == pytest.approx(52.0)
    assert row["gps_captured_at"] == 1700000095


def test_capture_strips_location_from_record_json_when_store_gps_false(db, alert_id):
    """The four gps_* columns were NULLed but the same fix was stored verbatim
    inside kismet_record_json (and rendered on /alerts/{id}), including the
    per-source copy under seenby. Blind review 2026-12-12."""
    record = _kismet_record()
    record["kismet.device.base.seenby"] = [
        {
            "kismet.common.seenby.uuid": "src-1",
            "kismet.common.seenby.location": {
                "kismet.common.location.geopoint": [-122.4194, 37.7749],
            },
        }
    ]
    rid = capture_evidence(db, alert_id, MAC, record, store_gps=False)
    stored = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()["kismet_record_json"]
    assert "37.7749" not in stored
    assert "122.4194" not in stored
    assert "kismet.device.base.location" not in stored
    assert "src-1" in stored  # only the location is stripped, not the source


def test_capture_keeps_location_in_record_json_when_store_gps_true(db, alert_id):
    rid = capture_evidence(db, alert_id, MAC, _kismet_record(), store_gps=True)
    stored = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()["kismet_record_json"]
    assert "37.7749" in stored


def test_config_evidence_store_gps_defaults_false():
    assert Config().evidence_store_gps is False


def test_poll_path_omits_gps_by_default(db_path):
    """Integration: even with a fixture that has location data, the
    poll path must not populate GPS columns when evidence_store_gps is
    at its default (False)."""
    cfg = Config(
        kismet_fixture_path=str(FIXTURE_PATH),
        db_path=db_path,
        location_id="testloc",
        location_label="Test",
    )
    db = Database(db_path)
    client = FakeKismetClient(str(FIXTURE_PATH))
    poll_once(client, db, cfg, 1700001000, ruleset=_ruleset_for_fixture_mac())
    rows = db._conn.execute(
        "SELECT gps_lat, gps_lon, gps_alt, gps_captured_at FROM evidence_snapshots"
    ).fetchall()
    db.close()
    assert len(rows) >= 1
    for row in rows:
        assert row["gps_lat"] is None
        assert row["gps_lon"] is None
        assert row["gps_alt"] is None
        assert row["gps_captured_at"] is None


# ----------------------- bytes-safe JSON serialization ---------------------


def test_capture_handles_bytes_in_record(db, alert_id):
    """REGRESSION: a raw bytes field anywhere in a Kismet record must
    not lose the entire snapshot. json.dumps' default=str path is *not*
    consulted for bytes — the encoder rejects them outright with
    TypeError before falling through. The custom default hex-encodes
    bytes so the snapshot survives."""
    record = _kismet_record()
    record["dot11.device.bssid_bytes"] = b"\xff\xfe\x12\x34"
    rid = capture_evidence(db, alert_id, MAC, record)
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    decoded = json.loads(row["kismet_record_json"])
    assert decoded["dot11.device.bssid_bytes"] == "fffe1234"


def test_capture_handles_bytearray_in_record(db, alert_id):
    record = _kismet_record()
    record["dot11.ssid.raw"] = bytearray(b"\x00\x01\x02\xff")
    rid = capture_evidence(db, alert_id, MAC, record)
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    decoded = json.loads(row["kismet_record_json"])
    assert decoded["dot11.ssid.raw"] == "000102ff"


# ----------------------- non-finite float sanitization ---------------------


def _reject_constant(c):
    raise ValueError(f"non-finite token in JSON: {c}")


def _strict_loads(blob: str):
    """json.loads that rejects Infinity / NaN tokens.

    Default json.loads accepts non-standard "Infinity"/"NaN" tokens and
    decodes them into Python floats — which is exactly what FOIA-export
    or journalist-tool consumers using strict JSON parsers will choke
    on. parse_constant is invoked for those tokens; raising here turns
    them into a hard test failure if they ever leak through."""
    return json.loads(blob, parse_constant=_reject_constant)


def test_capture_handles_inf_in_rrd(db, alert_id):
    """REGRESSION: inf in a signal RRD slot must serialize as null,
    not the non-standard "Infinity" token. The captured row must
    round-trip through a strict JSON parser."""
    record = _kismet_record(minute_vec=[float("inf"), -50, -55] + [-60] * 57)
    rid = capture_evidence(db, alert_id, MAC, record)
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json, rssi_history_json FROM evidence_snapshots WHERE id = ?",
        (rid,),
    ).fetchone()
    # Strict round-trip — Infinity / NaN tokens would raise here.
    decoded = _strict_loads(row["kismet_record_json"])
    history = _strict_loads(row["rssi_history_json"])
    # The inf value is now null in both encodings.
    minute_vec = decoded["kismet.device.base.signal"]["kismet.common.signal.signal_rrd"][
        "kismet.common.rrd.minute_vec"
    ]
    assert None in minute_vec
    assert any(entry["rssi"] is None for entry in history)


def test_capture_handles_nan_in_signal(db, alert_id):
    record = _kismet_record()
    record["kismet.device.base.signal"]["kismet.common.signal.last_signal"] = float("nan")
    rid = capture_evidence(db, alert_id, MAC, record)
    assert rid is not None
    row = db._conn.execute(
        "SELECT kismet_record_json FROM evidence_snapshots WHERE id = ?", (rid,)
    ).fetchone()
    decoded = _strict_loads(row["kismet_record_json"])
    assert decoded["kismet.device.base.signal"]["kismet.common.signal.last_signal"] is None


# -------------------- log sanitization on capture failure ------------------


class _LeakyValue:
    """A value whose serialization path raises with a sensitive payload
    embedded in the exception text. Drives the "exception body echoes
    field content" leakage path that H-7 closes."""

    def __repr__(self) -> str:
        return "<redacted-repr>"

    def __str__(self) -> str:
        # Mimics what real Kismet plugin extensions can do: a stringify
        # path that raises with offending content embedded. Our
        # custom json default falls back to str(obj), so this surfaces
        # inside json.dumps and the exception text carries the sensitive
        # name verbatim.
        raise RuntimeError("encoding failure for value: John's iPhone")


def test_capture_failure_log_does_not_leak_exception_repr(db, alert_id, caplog):
    """REGRESSION: when json.dumps fails, the exception's formatted body
    can echo offending field values from the record (e.g. a BLE
    friendly name "John's iPhone" surfacing in the RuntimeError text).
    The WARNING log line must include only the exception type name so
    journalctl never sees per-record content; full context is reserved
    for explicit DEBUG mode."""
    bad = _kismet_record()
    bad["plugin.extension.value"] = _LeakyValue()

    with caplog.at_level(logging.WARNING, logger="lynceus.evidence"):
        result = capture_evidence(db, alert_id, MAC, bad)

    assert result is None
    warning_messages = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert warning_messages, "expected a WARNING log line"
    joined = " ".join(warning_messages)
    # The exception type name IS allowed in the WARNING.
    assert "RuntimeError" in joined
    # The sensitive field value MUST NOT be.
    assert "John's iPhone" not in joined


def test_capture_failure_debug_mode_logs_full_traceback(db, alert_id, caplog):
    """Operators who explicitly raise the log level to DEBUG accept the
    leakage in exchange for full diagnostic context. The DEBUG record
    carries exc_info so the traceback (and any embedded values) are
    available for triage when the operator opted in."""
    bad = _kismet_record()
    bad["plugin.extension.value"] = _LeakyValue()

    with caplog.at_level(logging.DEBUG, logger="lynceus.evidence"):
        capture_evidence(db, alert_id, MAC, bad)

    debug_records = [r for r in caplog.records if r.levelname == "DEBUG"]
    assert any(r.exc_info is not None for r in debug_records)


# ------------------------------ prune wiring --------------------------------
#
# ⭐ A prune function nothing calls is the failure mode this codebase keeps
# meeting: complete, unit-tested, and unreachable. maybe_prune_evidence was
# exactly that shape -- its own wiring into poll_once had no test at all, which
# tests/test_sightings_retention.py noted in a comment while pinning the
# sightings twin and leaving this one open.
#
# These are a TAKE-EFFECT PAIR on purpose. One test that only proves rows get
# deleted would pass just as happily against code that always prunes and
# ignores the setting entirely; one that only proves rows survive would pass
# against code that never prunes at all. Two settings, one input, opposite
# outcomes -- no fixed behaviour satisfies both.


def _poll_once_with(db, tmp_path, **config_kwargs):
    from lynceus.config import Config
    from lynceus.kismet import FakeKismetClient
    from lynceus.poller import poll_once

    fixture = tmp_path / "empty.json"
    fixture.write_text("[]", encoding="utf-8")
    config = Config(
        db_path=str(tmp_path / "unused.db"),
        kismet_fixture_path=str(fixture),
        **config_kwargs,
    )
    poll_once(FakeKismetClient(str(fixture)), db, config, now_ts=1700000000)


def _backdate(db, row_id, days):
    with db._conn:
        db._conn.execute(
            "UPDATE evidence_snapshots SET captured_at = ? WHERE id = ?",
            (1700000000 - days * 86400, row_id),
        )


def _evidence_ids(db):
    return [r["id"] for r in db._conn.execute("SELECT id FROM evidence_snapshots ORDER BY id")]


def test_poll_once_prunes_evidence_past_the_configured_retention(db, alert_id, tmp_path):
    """The tick must actually reach the prune, not merely be able to."""
    fresh = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    stale = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    _backdate(db, stale, 100)

    _poll_once_with(db, tmp_path, evidence_retention_days=10)

    assert _evidence_ids(db) == [fresh], "poll_once did not reach the evidence prune"


def test_poll_once_keeps_evidence_inside_the_configured_retention(db, alert_id, tmp_path):
    """The other half of the pair: the SAME 100-day-old row must survive when
    the operator's retention window is wide enough to cover it. A prune that
    ignored the setting and always deleted would pass the test above and fail
    this one."""
    fresh = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    stale = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    _backdate(db, stale, 100)

    _poll_once_with(db, tmp_path, evidence_retention_days=3650)

    assert _evidence_ids(db) == [fresh, stale], "poll_once pruned inside the retention window"


def test_poll_once_evidence_prune_respects_the_daily_throttle(db, alert_id, tmp_path):
    """maybe_prune_evidence is throttled to once per ~24h via poller_state, and
    the throttle is what makes it cheap to call from every tick. If poll_once
    bypassed it -- calling prune_old_evidence directly, say -- every tick would
    scan the table and this would go unnoticed, because the rows would look
    exactly the same either way."""
    from lynceus.evidence import STATE_KEY_LAST_EVIDENCE_PRUNE

    stale = capture_evidence(db, alert_id, MAC, _kismet_record(), now_ts=1700000000)
    _backdate(db, stale, 100)
    # Record a prune from one hour ago, so the throttle is still closed.
    db.set_state(STATE_KEY_LAST_EVIDENCE_PRUNE, str(1700000000 - 3600))

    _poll_once_with(db, tmp_path, evidence_retention_days=10)

    assert _evidence_ids(db) == [stale], (
        "poll_once pruned despite a prune one hour ago; the daily throttle is bypassed"
    )
