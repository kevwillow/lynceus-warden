"""Home presence matcher: what counts as an unknown device near the house."""

from __future__ import annotations

from lynceus import presence
from lynceus.kismet import DeviceObservation

RANDOM_MAC = "0a:00:00:00:00:01"  # locally administered = randomized
FIXED_MAC = "00:00:00:00:00:01"  # reserved prefix, not randomized
HOME_AP = "0a:00:00:00:00:aa"


def _obs(rssi, *, device_type="wifi", mac=RANDOM_MAC, bssid=None):
    return DeviceObservation(
        mac=mac,
        device_type=device_type,
        first_seen=1_700_000_000,
        last_seen=1_700_000_000,
        rssi=rssi,
        ssid=None,
        oui_vendor=None,
        is_randomized=mac == RANDOM_MAC,
        associated_bssid=bssid,
    )


CFG = presence.PresenceConfig(enabled=True, mode="live", min_rssi_wifi=-60, min_rssi_ble=-65)


def test_strong_wifi_while_armed_hits():
    hit = presence.match(CFG, _obs(-50), armed=True)
    assert hit is not None
    assert hit.rule_name == "home_presence"
    assert hit.rule_type == "home_presence"
    assert hit.severity == "high"
    assert hit.mac == RANDOM_MAC
    assert hit.message == "home presence: unknown Wi-Fi device at -50 dBm (threshold -60)"


def test_threshold_is_inclusive():
    assert presence.match(CFG, _obs(-60), armed=True) is not None
    assert presence.match(CFG, _obs(-61), armed=True) is None


def test_no_rssi_or_bogus_zero_never_hits():
    assert presence.match(CFG, _obs(None), armed=True) is None
    assert presence.match(CFG, _obs(0), armed=True) is None


def test_disarmed_never_hits():
    assert presence.match(CFG, _obs(-30), armed=False) is None


def test_disabled_never_hits():
    off = CFG.model_copy(update={"enabled": False})
    assert presence.match(off, _obs(-30), armed=True) is None


def test_randomized_and_fixed_macs_both_hit():
    assert presence.match(CFG, _obs(-50, mac=RANDOM_MAC), armed=True) is not None
    assert presence.match(CFG, _obs(-50, mac=FIXED_MAC), armed=True) is not None


def test_ble_uses_its_own_threshold():
    assert presence.match(CFG, _obs(-64, device_type="ble"), armed=True) is not None
    assert presence.match(CFG, _obs(-70, device_type="ble"), armed=True) is None
    hit = presence.match(CFG, _obs(-64, device_type="ble"), armed=True)
    assert "BLE" in hit.message


def test_radio_with_unset_threshold_is_not_watched():
    wifi_only = CFG.model_copy(update={"min_rssi_ble": None})
    assert presence.match(wifi_only, _obs(-20, device_type="ble"), armed=True) is None


def test_other_radios_never_hit():
    for t in ("bt_classic", "remote_id"):
        assert presence.match(CFG, _obs(-20, device_type=t), armed=True) is None


def test_client_of_a_home_network_is_ignored_case_insensitive():
    cfg = CFG.model_copy(update={"home_bssids": [HOME_AP]})
    assert presence.match(cfg, _obs(-40, bssid=HOME_AP), armed=True) is None
    assert presence.match(cfg, _obs(-40, bssid="0a:00:00:00:00:bb"), armed=True) is not None
    assert presence.match(cfg, _obs(-40, bssid=None), armed=True) is not None


def test_severity_comes_from_config():
    cfg = CFG.model_copy(update={"severity": "low"})
    assert presence.match(cfg, _obs(-50), armed=True).severity == "low"


def test_bucket_floors_to_five():
    assert presence.bucket(-55) == -55
    assert presence.bucket(-56) == -60
    assert presence.bucket(-1) == -5
