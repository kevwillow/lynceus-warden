"""The /presence page: set up and run home presence from the browser alone."""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from lynceus import presence
from lynceus.config import Config
from lynceus.db import Database
from lynceus.webui.app import create_app
from lynceus.webui.auth import hash_password
from lynceus.webui.credentials import write_credentials
from lynceus.webui.csrf import CSRF_COOKIE_NAME, CSRF_FORM_FIELD

REPO_ROOT = Path(__file__).resolve().parents[1]
MAC = "0a:00:00:00:00:01"
WEAK_MAC = "0a:00:00:00:00:02"
PASSWORD = "correct-horse-battery-staple"

FULL_FORM = {
    "enabled": "on",
    "mode": "live",
    "min_rssi_wifi": "-55",
    "min_rssi_ble": "",
    "window_start_0": "22:00",
    "window_end_0": "06:00",
    "window_start_1": "",
    "window_end_1": "",
    "cooldown_minutes": "10",
    "severity": "med",
    "home_bssids": "0A-00-00-00-00-AA\n\n 0a:00:00:00:00:bb \n",
}


def _make(td, *, allowlist=True, auth=False):
    al = Path(td) / "allowlist.yaml"
    al.write_text("entries: []\n", encoding="utf-8")
    cfg = Config(
        db_path=td + "/s.db",
        rules_path=str(REPO_ROOT / "config" / "rules.yaml"),
        allowlist_path=str(al) if allowlist else None,
    )
    if auth:
        write_credentials(cfg.resolved_ui_auth_path(), hash_password(PASSWORD))
    db = Database(cfg.db_path)
    db.ensure_location("default", "Default")
    return cfg, db


@pytest.fixture()
def env():
    cfg, db = _make(tempfile.mkdtemp())
    client = TestClient(create_app(cfg, db), follow_redirects=False)
    client.get("/presence")
    yield client, db, cfg
    db.close()


def _post(client, path, data=None):
    body = dict(data or {})
    body[CSRF_FORM_FIELD] = client.cookies.get(CSRF_COOKIE_NAME)
    return client.post(path, data=body)


def _sighting(db, mac, rssi, ts, device_type="wifi"):
    db.upsert_device(mac=mac, device_type=device_type, oui_vendor=None, is_randomized=1,
                     now_ts=ts)
    db.insert_sighting(mac=mac, ts=ts, rssi=rssi, ssid=None, location_id="default")


# ---- page and setup form --------------------------------------------------


def test_page_renders_unconfigured_with_the_warning(env):
    client, _, _ = env
    r = client.get("/presence")
    assert r.status_code == 200
    assert "Home presence is off" in r.text
    assert "alerts on any device" in r.text
    assert 'href="/presence"' in r.text  # in the nav


def test_saving_the_form_stores_a_valid_config(env):
    client, db, _ = env
    r = _post(client, "/presence/config", FULL_FORM)
    assert r.status_code == 303
    assert r.headers["location"] == "/presence?success=saved"
    cfg = presence.load_config(db)
    assert cfg == presence.PresenceConfig(
        enabled=True, mode="live", min_rssi_wifi=-55, min_rssi_ble=None,
        schedule=["22:00-06:00"], cooldown_seconds=600, severity="med",
        home_bssids=["0a:00:00:00:00:aa", "0a:00:00:00:00:bb"],
    )
    page = client.get("/presence").text
    assert 'value="-55"' in page
    assert "22:00" in page


def test_unchecked_enabled_saves_off(env):
    client, db, _ = env
    form = dict(FULL_FORM)
    del form["enabled"]
    _post(client, "/presence/config", form)
    assert presence.load_config(db).enabled is False


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("min_rssi_wifi", "5", "between -120 and -1"),
        ("min_rssi_wifi", "loud", "whole number"),
        ("window_end_0", "22:00", "same time"),
        ("cooldown_minutes", "-3", "cooldown"),
        ("home_bssids", "not-a-mac", "home network"),
        ("severity", "extreme", "severity"),
        ("mode", "yolo", "mode"),
    ],
)
def test_bad_input_is_refused_with_a_reason_and_nothing_is_saved(env, field, value, message):
    client, db, _ = env
    form = dict(FULL_FORM, **{field: value})
    r = _post(client, "/presence/config", form)
    assert r.status_code == 400
    assert message in r.text
    assert presence.load_config(db) is None
    # the operator's other input survives the round trip
    assert "22:00" in r.text or field.startswith("window")


def test_enabled_without_any_threshold_is_refused(env):
    client, db, _ = env
    r = _post(client, "/presence/config", dict(FULL_FORM, min_rssi_wifi=""))
    assert r.status_code == 400
    assert "threshold" in r.text
    assert presence.load_config(db) is None


def test_half_filled_window_is_refused(env):
    client, db, _ = env
    r = _post(client, "/presence/config", dict(FULL_FORM, window_end_0=""))
    assert r.status_code == 400
    assert presence.load_config(db) is None


# ---- arm / disarm ---------------------------------------------------------


def test_arm_and_disarm_need_a_saved_config(env):
    client, _, _ = env
    assert _post(client, "/presence/arm").status_code == 404
    assert _post(client, "/presence/disarm").status_code == 404


@pytest.mark.parametrize(
    ("hour", "schedule_armed"),
    [(12, False), (3, True)],  # schedule is 22:00-06:00 local
)
def test_arm_stores_an_override_until_the_right_schedule_change(
    env, monkeypatch, hour, schedule_armed
):
    """Arm against the schedule lasts to the next flip; Arm that agrees with
    it lasts through the next flip (to the one after). Pinned clock: an
    earlier version read the wall clock and failed when CI ran at 03:30."""
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    now = int(time.mktime((2026, 12, 15, hour, 0, 0, 0, 0, -1)))
    monkeypatch.setattr(time, "time", lambda: float(now))
    cfg = presence.load_config(db)
    assert presence.in_schedule(cfg.windows(), hour * 60) is schedule_armed
    r = _post(client, "/presence/arm")
    assert r.status_code == 303
    ov = presence.load_override(db)
    assert ov["armed"] is True
    first = presence.next_boundary_ts(cfg.windows(), now)
    expected = presence.next_boundary_ts(cfg.windows(), first) if schedule_armed else first
    assert ov["until"] == expected
    assert "Armed" in client.get("/presence").text


def test_second_post_overwrites_the_first(env):
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    _post(client, "/presence/arm")
    _post(client, "/presence/disarm")
    assert presence.load_override(db)["armed"] is False


def test_resume_schedule_clears_the_override(env):
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    _post(client, "/presence/arm")
    r = _post(client, "/presence/resume")
    assert r.status_code == 303
    assert presence.current_state(db, int(time.time())).override is None


def test_post_without_csrf_is_refused(env):
    client, db, _ = env
    r = client.post("/presence/config", data=FULL_FORM)
    assert r.status_code == 403
    assert presence.load_config(db) is None


def test_unauthenticated_post_is_refused_when_a_password_is_set():
    td = tempfile.mkdtemp()
    cfg, db = _make(td, auth=True)
    try:
        client = TestClient(create_app(cfg, db), follow_redirects=False)
        client.get("/login")
        r = _post(client, "/presence/config", FULL_FORM)
        assert r.status_code in (303, 401)
        if r.status_code == 303:
            assert r.headers["location"].startswith("/login")
        assert presence.load_config(db) is None
        assert client.get("/presence").status_code in (303, 401)
    finally:
        db.close()


# ---- walk test, household devices, test mode -----------------------------


def test_walk_test_lists_strongest_first_and_flags_what_would_alert(env):
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    now = int(time.time())
    _sighting(db, WEAK_MAC, -80, now - 10)
    _sighting(db, MAC, -70, now - 5)
    _sighting(db, MAC, -50, now - 1)
    r = client.get("/presence/walk")
    assert r.status_code == 200
    body = r.text
    assert body.index(MAC) < body.index(WEAK_MAC)
    assert "-50" in body
    assert "would alert" in body
    assert 'http-equiv="refresh"' in body


def test_walk_test_shows_the_latest_reading_not_the_peak(env):
    """Walking away from the scanner must show the signal dropping."""
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    now = int(time.time())
    _sighting(db, MAC, -40, now - 20)
    _sighting(db, MAC, -72, now - 1)
    body = client.get("/presence/walk").text
    assert ">-72<" in body
    assert ">-40<" not in body
    assert "would alert" not in body


def test_walk_test_says_over_threshold_not_would_alert_while_off(env):
    client, db, _ = env
    form = dict(FULL_FORM)
    del form["enabled"]
    _post(client, "/presence/config", form)
    _sighting(db, MAC, -40, int(time.time()))
    body = client.get("/presence/walk").text
    assert "over threshold" in body
    assert "would alert" not in body


def test_walk_test_ignores_old_and_no_reading_sightings(env):
    client, db, _ = env
    now = int(time.time())
    _sighting(db, MAC, -50, now - 3600)
    _sighting(db, WEAK_MAC, 0, now)
    body = client.get("/presence/walk").text
    assert MAC not in body
    assert WEAK_MAC not in body
    assert "Nothing heard" in body


def test_mark_household_writes_a_mac_allowlist_entry(env):
    client, db, cfg = env
    r = _post(client, "/presence/household", {"mac": MAC.upper()})
    assert r.status_code == 303
    assert r.headers["location"].startswith("/presence")
    ui_file = Path(cfg.resolved_ui_allowlist_path())
    assert MAC in ui_file.read_text()
    now = int(time.time())
    _sighting(db, MAC, -50, now)
    assert "household" in client.get("/presence/walk").text


def test_mark_household_rejects_a_bad_mac(env):
    client, _, _ = env
    assert _post(client, "/presence/household", {"mac": "nope"}).status_code == 400


def test_mark_household_without_an_allowlist_file_explains(tmp_path):
    cfg, db = _make(str(tmp_path), allowlist=False)
    try:
        client = TestClient(create_app(cfg, db), follow_redirects=False)
        client.get("/presence")
        r = _post(client, "/presence/household", {"mac": MAC})
        assert r.status_code == 400
        assert "allowlist" in r.text
    finally:
        db.close()


def test_test_mode_histogram_shows_and_resets(env):
    client, db, _ = env
    _post(client, "/presence/config", dict(FULL_FORM, mode="test"))
    db.set_state(presence.TEST_SINCE_KEY, str(int(time.time()) - 3600))
    db.set_state("presence_test:wifi:-60", "7")
    page = client.get("/presence").text
    assert "-60" in page and ">7<" in page
    r = _post(client, "/presence/test-reset")
    assert r.status_code == 303
    assert presence.counts_by_bucket(db) == {"wifi": {}, "ble": {}}
    assert db.get_state(presence.TEST_SINCE_KEY) is None


def test_home_networks_report_whether_kismet_sends_the_field(env):
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    assert "has not reported" in client.get("/presence").text
    db.set_state(presence.BSSID_SEEN_KEY, str(int(time.time())))
    assert "has not reported" not in client.get("/presence").text


def test_settings_links_to_presence(env):
    client, db, _ = env
    page = client.get("/settings").text
    assert 'href="/presence"' in page


def test_corrupt_stored_config_still_renders(env):
    client, db, _ = env
    db.set_state(presence.CONFIG_KEY, json.dumps({"enabled": True, "min_rssi_wifi": 9}))
    r = client.get("/presence")
    assert r.status_code == 200
    assert "could not be read" in r.text


def test_changing_the_schedule_cancels_a_manual_override(env):
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    _post(client, "/presence/arm")
    assert presence.current_state(db, int(time.time())).override is not None
    r = _post(client, "/presence/config", dict(FULL_FORM, window_start_0="12:05",
                                                window_end_0="12:10"))
    assert r.headers["location"] == "/presence?success=saved_resumed"
    assert presence.current_state(db, int(time.time())).override is None


def test_saving_without_a_schedule_change_keeps_the_override(env):
    client, db, _ = env
    _post(client, "/presence/config", FULL_FORM)
    _post(client, "/presence/arm")
    r = _post(client, "/presence/config", dict(FULL_FORM, min_rssi_wifi="-58"))
    assert r.headers["location"] == "/presence?success=saved"
    assert presence.current_state(db, int(time.time())).override is not None


def test_a_wifi_threshold_below_the_global_floor_is_refused(tmp_path):
    al = tmp_path / "allow.yaml"
    al.write_text("entries: []\n")
    cfg = Config(
        db_path=str(tmp_path / "s.db"),
        rules_path=str(REPO_ROOT / "config" / "rules.yaml"),
        allowlist_path=str(al),
        min_rssi=-50,
    )
    db = Database(cfg.db_path)
    try:
        client = TestClient(create_app(cfg, db), follow_redirects=False)
        client.get("/presence")
        r = _post(client, "/presence/config", dict(FULL_FORM, min_rssi_wifi="-60"))
        assert r.status_code == 400
        assert "could never fire" in r.text
        assert presence.load_config(db) is None
        assert _post(client, "/presence/config",
                     dict(FULL_FORM, min_rssi_wifi="-50")).status_code == 303
    finally:
        db.close()


def test_saving_while_off_says_it_is_still_off(env):
    client, db, _ = env
    form = dict(FULL_FORM)
    del form["enabled"]
    r = _post(client, "/presence/config", form)
    assert r.headers["location"] == "/presence?success=saved_off"
    assert "still off" in client.get(r.headers["location"]).text


def test_changing_a_threshold_clears_the_test_counts(env):
    client, db, _ = env
    _post(client, "/presence/config", dict(FULL_FORM, mode="test"))
    db.set_state("presence_test:wifi:-55", "3")
    _post(client, "/presence/config", dict(FULL_FORM, mode="test", cooldown_minutes="7"))
    assert db.get_state("presence_test:wifi:-55") == "3"
    _post(client, "/presence/config", dict(FULL_FORM, mode="test", min_rssi_wifi="-50"))
    assert db.get_state("presence_test:wifi:-55") is None


def test_armed_in_test_mode_does_not_look_like_live_protection(env):
    client, db, _ = env
    _post(client, "/presence/config", dict(FULL_FORM, mode="test"))
    _post(client, "/presence/arm")
    page = client.get("/presence?success=armed").text
    assert "Armed, test only" in page
    assert "nothing will alert" in page


def test_no_allowlist_hides_the_mark_button_and_says_why(tmp_path):
    cfg, db = _make(str(tmp_path), allowlist=False)
    try:
        client = TestClient(create_app(cfg, db), follow_redirects=False)
        _sighting(db, MAC, -50, int(time.time()))
        body = client.get("/presence/walk").text
        assert "This is ours" not in body
        assert "allowlist_path" in body
    finally:
        db.close()


def test_walk_test_says_would_count_in_test_mode(env):
    client, db, _ = env
    _post(client, "/presence/config", dict(FULL_FORM, mode="test"))
    _sighting(db, MAC, -40, int(time.time()))
    body = client.get("/presence/walk").text
    assert "would count" in body
    assert "would alert" not in body
