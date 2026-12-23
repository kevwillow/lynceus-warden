"""Coverage for the transactionally populated mesh outbox."""

from __future__ import annotations

import sqlite3

import pytest

from lynceus.db import Database

MAC = "02:00:00:00:00:01"
SSID = "test-ssid"


@pytest.fixture
def db(tmp_path):
    database = Database(str(tmp_path / "lynceus.db"))
    yield database
    database.close()


def _add_alert(db: Database, *, ts: int, rule_name: str = "mesh-rule") -> int:
    db.upsert_device(MAC, "wifi", None, 0, ts)
    return db.add_alert(
        ts=ts,
        rule_name=rule_name,
        mac=MAC,
        message="mesh alert",
        severity="high",
        rule_type="watchlist_mac",
    )


def _add_watchful_entry(db: Database) -> int:
    with db._conn:
        cur = db._conn.execute(
            """
            INSERT INTO watchful_recurrence(
                mac, created_at, first_seen_at, last_seen_at, sighting_count
            ) VALUES (?, 1, 1, 1, 1)
            """,
            (MAC,),
        )
    return int(cur.lastrowid)


def test_fresh_database_has_disabled_mesh_settings_and_install_id(db):
    row = db._conn.execute(
        "SELECT enabled, install_id FROM mesh_settings WHERE id = 1"
    ).fetchone()

    assert row is not None
    assert row["enabled"] == 0
    assert db.get_mesh_install_id() == row["install_id"]
    assert len(db.get_mesh_install_id()) == 8


def test_disabled_mesh_does_not_enqueue_alerts(db):
    _add_alert(db, ts=100)

    assert db.mesh_outbox_counts() == {"queued": 0, "sent": 0, "acked": 0, "expired": 0}


def test_enabled_mesh_enqueues_every_alert_insert_path(db):
    db.set_mesh_enabled(True)
    alert_id = _add_alert(db, ts=100, rule_name="ordinary")
    conditional_id = db.add_alert_if_none_since(
        ts=200,
        rule_name="conditional",
        mac=MAC,
        message="conditional mesh alert",
        severity="high",
        matched_watchlist_id=None,
        rule_type="watchlist_mac",
        since_ts=0,
    )
    watchful_id = db.add_watchful_escalation_alert(
        _add_watchful_entry(db),
        0,
        ts=300,
        mac=MAC,
        message="watchful mesh alert",
        severity="high",
    )

    assert conditional_id is not None
    assert watchful_id is not None
    rows = db._conn.execute(
        "SELECT alert_id, created_ts FROM mesh_outbox ORDER BY id"
    ).fetchall()
    assert [tuple(row) for row in rows] == [
        (alert_id, 100),
        (conditional_id, 200),
        (watchful_id, 300),
    ]


def test_alert_and_its_outbox_row_roll_back_together(db):
    db.set_mesh_enabled(True)
    db.upsert_device(MAC, "wifi", None, 0, 100)

    # This duplicate insert fails after the trigger has made its outbox row;
    # the enclosing transaction must then remove both writes.
    with pytest.raises(sqlite3.IntegrityError):
        with db._lock, db._conn:
            alert_id = db._insert_alert_row(
                ts=100,
                rule_name="atomic",
                mac=MAC,
                message="atomic mesh alert",
                severity="high",
                matched_watchlist_id=None,
                rule_type="watchlist_mac",
            )
            db._conn.execute(
                "INSERT INTO mesh_outbox(alert_id, created_ts) VALUES (?, 100)",
                (alert_id,),
            )

    assert db._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0
    assert db.mesh_outbox_counts() == {"queued": 0, "sent": 0, "acked": 0, "expired": 0}


def test_mesh_outbox_state_machine_and_counts(db):
    db.set_mesh_enabled(True)
    alert_id = _add_alert(db, ts=100)
    row = db.next_mesh_outbox_row(now_ts=1000, ack_timeout_s=60)

    assert row == {
        "id": 1,
        "alert_id": alert_id,
        "created_ts": 100,
        "state": "queued",
        "attempts": 0,
        "last_attempt_ts": None,
    }
    db.mark_mesh_outbox_sent(row["id"], now_ts=1000)
    assert db.next_mesh_outbox_row(now_ts=1059, ack_timeout_s=60) is None
    assert db.next_mesh_outbox_row(now_ts=1061, ack_timeout_s=60) == {
        **row,
        "state": "sent",
        "attempts": 1,
        "last_attempt_ts": 1000,
    }
    assert db.mark_mesh_outbox_acked(alert_id, now_ts=1070) is True
    assert db.mark_mesh_outbox_acked(alert_id, now_ts=1080) is False

    expired_alert_id = _add_alert(db, ts=200, rule_name="expired")
    expired_row = db.next_mesh_outbox_row(now_ts=1100, ack_timeout_s=60)
    assert expired_row is not None
    assert expired_row["alert_id"] == expired_alert_id
    db.mark_mesh_outbox_expired(expired_row["id"], now_ts=1100)

    assert db.next_mesh_outbox_row(now_ts=1200, ack_timeout_s=60) is None
    assert db.mesh_outbox_counts() == {"queued": 0, "sent": 0, "acked": 1, "expired": 1}


def test_future_dated_sent_row_is_due_after_a_backwards_clock_step(db):
    """⛔ A clock that moved BACKWARDS must not stall a sent row forever.

    `last_attempt_ts` is stamped from the bridge's live clock. If that clock
    was ahead when the send happened (no RTC, NTP correcting later), the plain
    `last_attempt_ts < now - timeout` test would stay false until real time
    caught up, and the alert would sit undelivered and un-retried. Same guard
    shape as the heartbeat reads (#69): a future value counts as due.
    """
    now = 1_000_000
    db.set_mesh_enabled(True)
    _add_alert(db, ts=now - 10)
    row = db.next_mesh_outbox_row(now_ts=now, ack_timeout_s=60)
    db.mark_mesh_outbox_sent(row["id"], now_ts=now + 86_400)

    due = db.next_mesh_outbox_row(now_ts=now, ack_timeout_s=60)

    assert due is not None
    assert due["id"] == row["id"]
    assert due["state"] == "sent"
    assert due["last_attempt_ts"] == now + 86_400


def test_mesh_alert_fields_exclude_sensitive_alert_content(db):
    with db._conn:
        watchlist_id = db._conn.execute(
            "INSERT INTO watchlist(pattern, pattern_type, severity) VALUES (?, 'mac', 'high')",
            (MAC,),
        ).lastrowid
        db._conn.execute(
            """
            INSERT INTO watchlist_metadata(watchlist_id, argus_record_id, device_category)
            VALUES (?, 'synthetic-record', 'synthetic-category')
            """,
            (watchlist_id,),
        )
    db.upsert_device(MAC, "wifi", None, 0, 100)
    alert_id = db.add_alert(
        100,
        "mesh-fields",
        MAC,
        f"seen {MAC} on {SSID}",
        "high",
        matched_watchlist_id=watchlist_id,
        rule_type="watchlist_mac",
    )
    unlinked_alert_id = db.add_alert(
        200,
        "mesh-fields-unlinked",
        MAC,
        "unlinked mesh alert",
        "med",
        rule_type="watchlist_mac",
    )

    fields = db.get_mesh_alert_fields(alert_id)
    assert fields == {
        "e": alert_id,
        "t": 100,
        "rt": "watchlist_mac",
        "s": "high",
        "a": "synthetic-record",
    }
    assert MAC not in str(fields.values())
    assert SSID not in str(fields.values())
    assert db.get_mesh_alert_fields(unlinked_alert_id) == {
        "e": unlinked_alert_id,
        "t": 200,
        "rt": "watchlist_mac",
        "s": "med",
        "a": None,
    }


def test_mesh_migration_rolls_back_to_29_and_reapplies(db):
    assert db.rollback_to(29) == [30]
    assert 30 not in db.applied_versions()
    assert db._conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'mesh_outbox'"
    ).fetchone() is None

    db._apply_migrations()

    assert 30 in db.applied_versions()
    assert len(db.get_mesh_install_id()) == 8
