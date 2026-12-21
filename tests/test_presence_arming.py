"""Home presence arming: schedule windows, overrides, and the stored config."""

from __future__ import annotations

import datetime as dt
import json
import time

import pytest
from pydantic import ValidationError

from lynceus import presence
from lynceus.db import Database


def _local_ts(hh: int, mm: int, day: int = 15) -> int:
    """A local-time timestamp on a fixed day, so the tests mean the same thing in any TZ."""
    return int(dt.datetime(2026, 6, day, hh, mm).timestamp())


def _minute(ts: int) -> int:
    t = time.localtime(ts)
    return t.tm_hour * 60 + t.tm_min


# ---- parse_window ---------------------------------------------------------


def test_parse_window_crossing_midnight():
    assert presence.parse_window("22:00-06:00") == (1320, 360)


def test_parse_window_tolerates_spaces():
    assert presence.parse_window(" 08:30 - 17:45 ") == (510, 1065)


@pytest.mark.parametrize(
    "bad", ["25:00-06:00", "22:00-22:00", "2200-0600", "", "22:60-01:00", "ab"]
)
def test_parse_window_rejects(bad):
    with pytest.raises(ValueError):
        presence.parse_window(bad)


# ---- in_schedule ----------------------------------------------------------


def test_in_schedule_crossing_midnight():
    w = [presence.parse_window("22:00-06:00")]
    assert presence.in_schedule(w, 23 * 60 + 59)
    assert presence.in_schedule(w, 0)
    assert presence.in_schedule(w, 22 * 60)  # start inclusive
    assert not presence.in_schedule(w, 6 * 60)  # end exclusive
    assert not presence.in_schedule(w, 12 * 60)


def test_in_schedule_same_day_window():
    w = [presence.parse_window("09:00-17:00")]
    assert presence.in_schedule(w, 9 * 60)
    assert not presence.in_schedule(w, 17 * 60)
    assert not presence.in_schedule(w, 8 * 60 + 59)


def test_in_schedule_empty_is_never():
    assert not presence.in_schedule([], 600)


# ---- next_boundary_ts -----------------------------------------------------


def test_next_boundary_is_the_next_start_or_end():
    w = [presence.parse_window("22:00-06:00")]
    now = _local_ts(12, 0)
    nb = presence.next_boundary_ts(w, now)
    assert nb == _local_ts(22, 0)
    nb2 = presence.next_boundary_ts(w, _local_ts(23, 0))
    assert nb2 == _local_ts(6, 0, day=16)


def test_next_boundary_none_without_schedule():
    assert presence.next_boundary_ts([], _local_ts(12, 0)) is None


# ---- is_armed -------------------------------------------------------------


def test_schedule_arms_inside_window():
    w = [presence.parse_window("22:00-06:00")]
    assert presence.is_armed(w, None, _local_ts(23, 0)) == (True, "schedule")
    assert presence.is_armed(w, None, _local_ts(12, 0)) == (False, "schedule")


def test_no_schedule_no_override_is_off():
    assert presence.is_armed([], None, _local_ts(12, 0)) == (False, "off")


def test_override_beats_schedule_until_it_expires():
    w = [presence.parse_window("22:00-06:00")]
    now = _local_ts(12, 0)
    ov = {"armed": True, "until": now + 60}
    assert presence.is_armed(w, ov, now) == (True, "override")
    assert presence.is_armed(w, ov, now + 61) == (False, "schedule")


def test_override_with_null_until_holds():
    ov = {"armed": True, "until": None}
    assert presence.is_armed([], ov, _local_ts(12, 0)) == (True, "override")
    assert presence.is_armed([], ov, _local_ts(12, 0) + 10**6) == (True, "override")


def test_malformed_override_falls_back_to_schedule_never_armed(caplog):
    w = [presence.parse_window("22:00-06:00")]
    for bad in (
        {"armed": "yes"},
        {"armed": "yes", "until": None},  # only `armed` is wrong: a truthy string must not arm
        {"armed": 1, "until": None},
        {"until": 5},
        "junk",
        {"armed": True, "until": "x"},
        {"armed": True, "until": True},
    ):
        assert presence.is_armed(w, bad, _local_ts(12, 0)) == (False, "schedule")


def test_untrusted_clock_does_not_expire_an_override():
    """A clock jump forward at boot must not silently cancel a manual arm or disarm."""
    now = _local_ts(12, 0)
    ov = {"armed": False, "until": now + 60}
    w = [presence.parse_window("00:00-23:59")]
    assert presence.is_armed(w, ov, now + 3600, clock_trusted=False) == (False, "override")
    assert presence.is_armed(w, ov, now + 3600, clock_trusted=True) == (True, "schedule")


# ---- PresenceConfig -------------------------------------------------------


def test_config_defaults_are_off_and_test_mode():
    c = presence.PresenceConfig()
    assert c.enabled is False
    assert c.mode == "test"
    assert c.min_rssi_wifi == -60
    assert c.min_rssi_ble is None
    assert c.cooldown_seconds == 300


def test_config_enabled_needs_a_threshold():
    with pytest.raises(ValidationError):
        presence.PresenceConfig(enabled=True, min_rssi_wifi=None, min_rssi_ble=None)


@pytest.mark.parametrize("v", [0, 1, -121])
def test_config_rejects_out_of_range_rssi(v):
    with pytest.raises(ValidationError):
        presence.PresenceConfig(min_rssi_wifi=v)
    with pytest.raises(ValidationError):
        presence.PresenceConfig(min_rssi_ble=v)


def test_config_rejects_bad_schedule_and_cooldown():
    with pytest.raises(ValidationError):
        presence.PresenceConfig(schedule=["22:00-22:00"])
    with pytest.raises(ValidationError):
        presence.PresenceConfig(cooldown_seconds=-1)


def test_config_normalizes_home_bssids():
    c = presence.PresenceConfig(home_bssids=["0A-00-00-00-00-01"])
    assert c.home_bssids == ["0a:00:00:00:00:01"]
    with pytest.raises(ValidationError):
        presence.PresenceConfig(home_bssids=["not a mac"])


# ---- storage --------------------------------------------------------------


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "p.db"))
    yield d
    d.close()


def test_config_round_trips_through_the_db(db):
    assert presence.load_config(db) is None
    cfg = presence.PresenceConfig(enabled=True, mode="live", schedule=["22:00-06:00"])
    presence.save_config(db, cfg)
    assert presence.load_config(db) == cfg


def test_corrupt_stored_config_reads_as_none_not_armed(db, caplog):
    db.set_state(presence.CONFIG_KEY, "{not json")
    assert presence.load_config(db) is None
    db.set_state(presence.CONFIG_KEY, json.dumps({"enabled": True, "min_rssi_wifi": 5}))
    assert presence.load_config(db) is None
    assert "home presence config" in caplog.text


def test_set_override_until_next_boundary(db):
    cfg = presence.PresenceConfig(schedule=["22:00-06:00"])
    now = _local_ts(12, 0)
    presence.set_override(db, cfg, armed=True, now_ts=now)
    ov = presence.load_override(db)
    assert ov == {"armed": True, "until": _local_ts(22, 0)}


def test_set_override_without_schedule_holds(db):
    presence.set_override(db, presence.PresenceConfig(), armed=False, now_ts=_local_ts(12, 0))
    assert presence.load_override(db) == {"armed": False, "until": None}


def test_second_override_overwrites_the_first(db):
    cfg = presence.PresenceConfig()
    presence.set_override(db, cfg, armed=True, now_ts=_local_ts(12, 0))
    presence.set_override(db, cfg, armed=False, now_ts=_local_ts(12, 1))
    assert presence.load_override(db)["armed"] is False


def test_current_state_reads_config_and_override(db):
    cfg = presence.PresenceConfig(enabled=True, schedule=["22:00-06:00"])
    presence.save_config(db, cfg)
    st = presence.current_state(db, _local_ts(23, 0))
    assert st.config == cfg
    assert (st.armed, st.source) == (True, "schedule")
    assert _minute(_local_ts(23, 0)) == 23 * 60


def test_next_boundary_skips_a_handover_between_overlapping_windows():
    w = [presence.parse_window("22:00-06:00"), presence.parse_window("05:00-07:00")]
    assert presence.next_boundary_ts(w, _local_ts(23, 0)) == _local_ts(7, 0, day=16)


def test_next_boundary_skips_touching_windows():
    w = [presence.parse_window("22:00-02:00"), presence.parse_window("02:00-06:00")]
    assert presence.next_boundary_ts(w, _local_ts(23, 0)) == _local_ts(6, 0, day=16)


def test_next_boundary_none_when_the_schedule_never_changes():
    w = [presence.parse_window("00:00-12:00"), presence.parse_window("12:00-00:00")]
    assert presence.next_boundary_ts(w, _local_ts(9, 0)) is None


def test_next_boundary_is_where_the_armed_state_really_flips_across_dst():
    """2026-03-08 in New York: 02:00 jumps to 03:00, so 02:30 never happens."""
    import os

    orig = os.environ.get("TZ")
    os.environ["TZ"] = "America/New_York"
    time.tzset()
    try:
        w = [presence.parse_window("00:00-02:30")]
        now = int(dt.datetime(2026, 3, 8, 1, 0).timestamp())
        nb = presence.next_boundary_ts(w, now)
        assert nb is not None
        assert presence.is_armed(w, None, nb - 60) == (True, "schedule")
        assert presence.is_armed(w, None, nb) == (False, "schedule")
        assert nb - now == 3600  # 03:00 EDT, one real hour after 01:00 EST
    finally:
        if orig is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = orig
        time.tzset()


def test_arm_now_while_the_schedule_is_already_armed_holds_past_its_end():
    """Arm now at 05:45 under 22:00-06:00 must not lapse 15 minutes later."""
    cfg = presence.PresenceConfig(schedule=["22:00-06:00"])
    now = _local_ts(5, 45)
    assert presence.override_until(cfg, armed=True, now_ts=now) == _local_ts(22, 0)
    assert presence.override_until(cfg, armed=False, now_ts=now) == _local_ts(6, 0)


def test_disarm_now_while_already_disarmed_holds_through_the_next_window():
    cfg = presence.PresenceConfig(schedule=["22:00-06:00"])
    now = _local_ts(21, 45)
    assert presence.override_until(cfg, armed=False, now_ts=now) == _local_ts(6, 0, day=16)
    assert presence.override_until(cfg, armed=True, now_ts=now) == _local_ts(22, 0)
