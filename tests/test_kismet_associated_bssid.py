"""dot11.device.last_bssid -> DeviceObservation.associated_bssid (home presence)."""

from __future__ import annotations

from lynceus.kismet import parse_kismet_device as _parse_kismet_device


def parse_kismet_device(raw):
    return _parse_kismet_device(raw, capture_associated_bssid=True)

BASE = {
    "kismet.device.base.macaddr": "0a:00:00:00:00:01",
    "kismet.device.base.type": "Wi-Fi Client",
    "kismet.device.base.first_time": 1_700_000_000,
    "kismet.device.base.last_time": 1_700_000_100,
}


def _rec(last_bssid=..., dtype="Wi-Fi Client"):
    r = dict(BASE, **{"kismet.device.base.type": dtype})
    if last_bssid is not ...:
        r["dot11.device"] = {"dot11.device.last_bssid": last_bssid}
    return r


def test_bssid_is_normalized():
    assert parse_kismet_device(_rec("0A:00:00:00:00:AA")).associated_bssid == "0a:00:00:00:00:aa"


def test_all_zeros_is_none():
    assert parse_kismet_device(_rec("00:00:00:00:00:00")).associated_bssid is None


def test_missing_is_none():
    assert parse_kismet_device(_rec()).associated_bssid is None


def test_non_string_or_malformed_is_none_without_raising():
    for v in (12345, None, ["x"], "garbage"):
        obs = parse_kismet_device(_rec(v))
        assert obs is not None
        assert obs.associated_bssid is None


def test_ble_record_is_none():
    obs = parse_kismet_device(_rec("0a:00:00:00:00:aa", dtype="BTLE"))
    assert obs is not None
    assert obs.device_type == "ble"
    assert obs.associated_bssid is None


class _TrackingDict(dict):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.accessed: list[str] = []

    def get(self, key, default=None):
        self.accessed.append(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self.accessed.append(key)
        return super().__getitem__(key)


def test_flag_off_never_reads_the_dot11_subtree():
    """Privacy: the AP a phone joined says where its owner lives or works.
    Unless home presence asked for it, the parser must not look."""
    raw = _TrackingDict(_rec("0a:00:00:00:00:aa"))
    obs = _parse_kismet_device(raw)
    assert obs is not None
    assert obs.associated_bssid is None
    assert "dot11.device" not in raw.accessed
