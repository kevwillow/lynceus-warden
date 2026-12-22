"""A dropped Kismet record is logged without the device's MAC.

The records dropped here belong to whatever was nearby, usually bystanders,
and the daemon's journal keeps them. The MAC added nothing a reader needs to
fix the cause (the missing field or the unknown type is the diagnostic), so it
is no longer logged. CodeQL #1313 and #1314, 2026-12-14.
"""

from __future__ import annotations

import logging

from lynceus import kismet

MAC = "c6:aa:bb:cc:dd:01"
BASE = {
    "kismet.device.base.macaddr": MAC,
    "kismet.device.base.type": "Wi-Fi Client",
    "kismet.device.base.first_time": 1,
    "kismet.device.base.last_time": 2,
}


def _log_of(raw, caplog):
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="lynceus.kismet"):
        assert kismet.parse_kismet_device(raw) is None
    return caplog.text


def test_a_record_missing_a_field_is_logged_without_its_mac(caplog):
    text = _log_of({**BASE, "kismet.device.base.last_time": None}, caplog)
    assert "missing required field" in text
    assert MAC not in text


def test_a_record_of_unknown_type_is_logged_without_its_mac(caplog):
    text = _log_of({**BASE, "kismet.device.base.type": "Toaster"}, caplog)
    assert "unrecognized type" in text and "Toaster" in text
    assert MAC not in text


def test_a_device_kismet_calls_a_tracker_is_kept():
    """⛔ Kismet 2026-10-R1 types every tag it recognises ``BTLE Tracker``.

    It typed them ``BTLE`` before. Unmapped, each one was dropped here with a
    DEBUG line, so upgrading Kismet made this path lose the trackers and keep
    everything else. The string is from that release's ``phy_btle.cc`` (lines 214
    and 1013), not from a live capture.
    """
    kept = kismet.parse_kismet_device({**BASE, "kismet.device.base.type": "BTLE Tracker"})
    assert kept is not None
    assert (kept.mac, kept.device_type) == (MAC, "ble")
