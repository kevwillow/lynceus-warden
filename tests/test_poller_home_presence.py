"""Home presence end to end through ``poller.process_observation``."""

from __future__ import annotations

import textwrap

import pytest

from lynceus import presence
from lynceus.allowlist import load_allowlist
from lynceus.config import Config
from lynceus.db import Database
from lynceus.kismet import DeviceObservation
from lynceus.poller import process_observation
from lynceus.rules import load_ruleset

MAC_A = "0a:00:00:00:00:01"
MAC_B = "0a:00:00:00:00:02"
T0 = 1_750_000_000


class _Recorder:
    def __init__(self, ok=True):
        self.sent = []
        self.ok = ok

    def send(self, *a, **k):
        self.sent.append((a, k))
        return self.ok


@pytest.fixture
def env(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules: []\n")
    allow = tmp_path / "allow.yaml"
    allow.write_text("entries: []\n")
    cfg = Config(
        db_path=str(tmp_path / "p.db"),
        rules_path=str(rules),
        allowlist_path=str(allow),
        evidence_capture_enabled=False,
        kismet_health_check_on_startup=False,
    )
    db = Database(cfg.db_path)
    db.ensure_location("default", "Default")
    yield cfg, db, allow
    db.close()


def _arm(db, **cfg_over):
    c = presence.PresenceConfig(**{"enabled": True, "mode": "live", **cfg_over})
    presence.save_config(db, c)
    db.set_state(presence.OVERRIDE_KEY, '{"armed": true, "until": null}')
    return c


def _obs(mac=MAC_A, rssi=-50, device_type="wifi", ts=T0, name=None):
    return DeviceObservation(
        mac=mac, device_type=device_type, first_seen=ts, last_seen=ts, rssi=rssi,
        ssid=None, oui_vendor=None, is_randomized=True, ble_local_name=name,
    )


def _run(env, obs, now, notifier=None, allow_body=None):
    cfg, db, allow = env
    if allow_body is not None:
        allow.write_text(textwrap.dedent(allow_body))
    notifier = notifier or _Recorder()
    process_observation(
        obs, db, cfg, now,
        effective_location_id="default", effective_location_label="Default",
        ensured_locations=set(), processed_counter=[0], admitted_counter=[0],
        ruleset=load_ruleset(cfg.rules_path), allowlist=load_allowlist(cfg.allowlist_path),
        notifier=notifier, clock_trusted=True,
    )
    return notifier


def _alerts(db):
    return [dict(r) for r in db._conn.execute(
        "SELECT rule_name, rule_type, mac, severity, matched_watchlist_id FROM alerts ORDER BY id"
    )]


def test_armed_live_strong_device_alerts_and_notifies(env):
    _, db, _ = env
    _arm(db)
    n = _run(env, _obs(), T0)
    assert _alerts(db) == [{
        "rule_name": "home_presence", "rule_type": "home_presence", "mac": MAC_A,
        "severity": "high", "matched_watchlist_id": None,
    }]
    assert len(n.sent) == 1


def test_weak_device_does_not_alert(env):
    _, db, _ = env
    _arm(db)
    _run(env, _obs(rssi=-75), T0)
    assert _alerts(db) == []


def test_not_configured_disabled_or_disarmed_does_not_alert(env):
    _, db, _ = env
    _run(env, _obs(), T0)  # nothing stored
    assert _alerts(db) == []
    _arm(db, enabled=False)
    _run(env, _obs(), T0)
    assert _alerts(db) == []
    _arm(db)
    db.set_state(presence.OVERRIDE_KEY, '{"armed": false, "until": null}')
    _run(env, _obs(), T0)
    assert _alerts(db) == []


def test_cooldown_two_macs_within_300s_is_one_alert(env):
    _, db, _ = env
    _arm(db)
    _run(env, _obs(MAC_A), T0)
    _run(env, _obs(MAC_B, ts=T0 + 300), T0 + 300)
    assert [a["mac"] for a in _alerts(db)] == [MAC_A]


def test_cooldown_two_macs_301s_apart_is_two_alerts(env):
    _, db, _ = env
    _arm(db)
    _run(env, _obs(MAC_A), T0)
    _run(env, _obs(MAC_B, ts=T0 + 301), T0 + 301)
    assert [a["mac"] for a in _alerts(db)] == [MAC_A, MAC_B]


def test_cooldown_zero_means_no_cooldown(env):
    _, db, _ = env
    _arm(db, cooldown_seconds=0)
    _run(env, _obs(MAC_A), T0)
    _run(env, _obs(MAC_B, ts=T0 + 1), T0 + 1)
    assert len(_alerts(db)) == 2


def test_undelivered_alert_is_retried_inside_the_cooldown(env):
    _, db, _ = env
    _arm(db)
    failing = _run(env, _obs(MAC_A), T0, notifier=_Recorder(ok=False))
    assert len(failing.sent) == 1
    retry = _run(env, _obs(MAC_A, ts=T0 + 60), T0 + 60)
    assert len(retry.sent) == 1, "the cooldown blocked a retry of an undelivered alert"
    assert len(_alerts(db)) == 1


def test_test_mode_counts_a_bucket_and_never_alerts(env):
    _, db, _ = env
    _arm(db, mode="test")
    n = _run(env, _obs(rssi=-56), T0)
    assert _alerts(db) == []
    assert n.sent == []
    assert db.get_state("presence_test:wifi:-60") == "1"
    assert db.get_state(presence.TEST_SINCE_KEY) == str(T0)
    _run(env, _obs(MAC_B, rssi=-57), T0 + 1)
    assert presence.counts_by_bucket(db) == {"wifi": {-60: 2}, "ble": {}}


def test_hard_allowlist_entry_silences_presence(env):
    _, db, _ = env
    _arm(db)
    _run(env, _obs(), T0, allow_body=f"""
        entries:
          - pattern: "{MAC_A}"
            pattern_type: mac
            note: my phone
        """)
    assert _alerts(db) == []


def test_soft_allowlist_entry_also_silences_presence(env):
    """Presence is ambient noise control, like new_non_randomized_device, not a watchlist hit."""
    _, db, _ = env
    _arm(db, min_rssi_ble=-65)
    _run(env, _obs(device_type="ble", name="AcmeBuds"), T0, allow_body="""
        entries:
          - pattern: "AcmeBuds"
            pattern_type: ble_local_name
            note: my headphones
        """)
    assert _alerts(db) == []


def test_ble_observation_alerts_on_its_own_threshold(env):
    _, db, _ = env
    _arm(db, min_rssi_ble=-65)
    _run(env, _obs(device_type="ble", rssi=-60), T0)
    assert [a["rule_type"] for a in _alerts(db)] == ["home_presence"]


def test_corrupt_config_does_not_alert_or_raise(env):
    _, db, _ = env
    db.set_state(presence.CONFIG_KEY, "{broken")
    db.set_state(presence.OVERRIDE_KEY, '{"armed": true, "until": null}')
    _run(env, _obs(), T0)
    assert _alerts(db) == []


def test_a_presence_failure_does_not_stop_watchlist_alerts(env, monkeypatch):
    cfg, db, _ = env
    db.add_watchlist(pattern=MAC_A, pattern_type="mac", severity="high")
    rules = cfg.rules_path
    open(rules, "w").write(
        "rules:\n  - name: wl\n    rule_type: watchlist_mac\n    severity: high\n"
    )

    def boom(*a, **k):
        raise RuntimeError("presence bug")

    monkeypatch.setattr(presence, "current_state", boom)
    _run(env, _obs(), T0)
    assert [a["rule_name"] for a in _alerts(db)] == ["wl"]


def test_startup_warns_loudly_when_live(env, caplog):
    from lynceus.poller import _log_home_presence_at_startup

    _, db, _ = env
    _arm(db)
    with caplog.at_level("INFO"):
        _log_home_presence_at_startup(db)
    assert "alerting on ANY unknown device at or above Wi-Fi -60 / BLE off dBm" in caplog.text
    assert any(r.levelname == "WARNING" for r in caplog.records)


def test_cooldown_is_enforced_inside_the_insert_across_connections(tmp_path):
    """The poll loop and the BLE thread write on separate connections; the
    cooldown must hold even when neither has seen the other's row before writing."""
    path = str(tmp_path / "race.db")
    a, b = Database(path), Database(path)
    try:
        for m in (MAC_A, MAC_B):
            a.upsert_device(mac=m, device_type="wifi", oui_vendor=None, is_randomized=1,
                            now_ts=T0)
        kw = dict(message="m", severity="high", matched_watchlist_id=None,
                  rule_type="home_presence", rule_name="home_presence")
        first = a.add_alert_if_none_since(ts=T0, mac=MAC_A, since_ts=T0 - 3600,
                                          rule_quiet_since=T0 - 300, **kw)
        second = b.add_alert_if_none_since(ts=T0, mac=MAC_B, since_ts=T0 - 3600,
                                           rule_quiet_since=T0 - 300, **kw)
        later = b.add_alert_if_none_since(ts=T0 + 301, mac=MAC_B, since_ts=T0 + 301 - 3600,
                                          rule_quiet_since=T0 + 1, **kw)
        assert first is not None
        assert second is None
        assert later is not None
    finally:
        a.close()
        b.close()


def test_rule_quiet_since_none_changes_nothing_for_other_rules(tmp_path):
    db = Database(str(tmp_path / "x.db"))
    try:
        for m in (MAC_A, MAC_B):
            db.upsert_device(mac=m, device_type="wifi", oui_vendor=None, is_randomized=1,
                             now_ts=T0)
        kw = dict(message="m", severity="high", matched_watchlist_id=None, rule_type=None,
                  rule_name="r", since_ts=T0 - 3600)
        assert db.add_alert_if_none_since(ts=T0, mac=MAC_A, **kw) is not None
        assert db.add_alert_if_none_since(ts=T0, mac=MAC_B, **kw) is not None
    finally:
        db.close()


def test_soft_allowlist_silences_presence_even_when_a_watchlist_hit_overrides_it(env):
    """A soft (spoofable) allowlist entry cannot silence a watchlist hit, so the
    pipeline continues; presence must still treat the device as allowlisted."""
    cfg, db, _ = env
    _arm(db, min_rssi_ble=-65)
    db.add_watchlist(pattern=MAC_A, pattern_type="mac", severity="high")
    open(cfg.rules_path, "w").write(
        "rules:\n  - name: wl\n    rule_type: watchlist_mac\n    severity: high\n"
    )
    _run(env, _obs(device_type="ble", name="AcmeBuds"), T0, allow_body="""
        entries:
          - pattern: "AcmeBuds"
            pattern_type: ble_local_name
            note: my headphones
        """)
    assert [a["rule_name"] for a in _alerts(db)] == ["wl"]


class _KwargsClient:
    def __init__(self):
        self.kwargs = {}

    def get_devices_since(self, since_ts, **kwargs):
        self.kwargs = kwargs
        return []


@pytest.mark.parametrize(
    ("cfg_over", "expected"),
    [
        (None, False),
        ({"enabled": False, "home_bssids": ["0a:00:00:00:00:aa"]}, False),
        ({"home_bssids": []}, False),
        ({"home_bssids": ["0a:00:00:00:00:aa"]}, True),
    ],
)
def test_poll_reads_last_bssid_only_when_home_networks_are_set(env, cfg_over, expected):
    """The parser reads a client's joined AP only when presence needs it."""
    from lynceus.poller import poll_once

    cfg, db, _ = env
    if cfg_over is not None:
        _arm(db, **cfg_over)
    client = _KwargsClient()
    poll_once(client, db, cfg, T0)
    assert client.kwargs["capture_associated_bssid"] is expected
