"""Adverts from one MAC inside a flush window are merged, not overwritten.

A device sends several kinds of advert and a scan response inside one window.
The buffer kept only the latest, so a Find My "separated" advert followed by a
plain one lost its class before the flush, and a scan response without UUIDs
wiped the UUIDs. Blind review 2026-12-12 (glm finding 10).
"""

from __future__ import annotations

import pytest

from lynceus.allowlist import Allowlist
from lynceus.ble_continuity import CLASS_FIND_MY_SEPARATED
from lynceus.bridges.ble import BleBridge
from lynceus.config import Config
from lynceus.db import Database
from lynceus.notify import NullNotifier
from lynceus.rules import Ruleset

_APPLE = 0x004C
SEPARATED = {_APPLE: bytes([0x12, 0x19]) + bytes(25)}  # Find My, separated form
MAC = "c2:ff:ee:5e:aa:11"
UUID_A = "0000fd5a-0000-1000-8000-00805f9b34fb"


@pytest.fixture
def bridge(tmp_path):
    db = Database(":memory:")
    b = BleBridge(
        db=db,
        config=Config(db_path=str(tmp_path / "lynceus.db")),
        ruleset=Ruleset(),
        allowlist_provider=lambda: Allowlist(),
        notifier=NullNotifier(),
        severity_overrides=None,
        location_id="default",
        location_label="Default Location",
        adapter="hci1",
        flush_interval=60,
    )
    yield b
    db.close()


def _advert(b, *, rssi=-60, manufacturer_data=None, service_uuids=()):
    b._record_advert(
        mac_raw=MAC,
        rssi=rssi,
        manufacturer_data=manufacturer_data or {},
        service_uuids=service_uuids,
        service_data={},
    )


def test_a_later_plain_advert_does_not_erase_the_find_my_class(bridge):
    _advert(bridge, manufacturer_data=SEPARATED)
    _advert(bridge, manufacturer_data={})
    assert bridge._buffer[MAC].device_class == CLASS_FIND_MY_SEPARATED


def test_a_scan_response_without_uuids_does_not_wipe_them(bridge):
    _advert(bridge, service_uuids=(UUID_A,))
    _advert(bridge, service_uuids=())
    assert bridge._buffer[MAC].service_uuids == (UUID_A,)


def test_manufacturer_ids_accumulate_across_the_window(bridge):
    _advert(bridge, manufacturer_data={_APPLE: b"\x10\x00"})
    _advert(bridge, manufacturer_data={0x0006: b"\x01"})
    assert set(bridge._buffer[MAC].manufacturer_ids) == {_APPLE, 0x0006}


def test_the_strongest_rssi_in_the_window_is_kept(bridge):
    """The flush reports how close the device came, not where its last packet was."""
    _advert(bridge, rssi=-80)
    _advert(bridge, rssi=-45)
    _advert(bridge, rssi=-70)
    _advert(bridge, rssi=None)
    assert bridge._buffer[MAC].rssi == -45


def test_new_addresses_over_the_window_cap_are_dropped_and_counted(bridge, monkeypatch):
    """A transmitter spamming random addresses grew the buffer without bound
    inside one flush window. Audit 2026-12-12."""
    import lynceus.bridges.ble as ble_mod

    monkeypatch.setattr(ble_mod, "MAX_BUFFERED_ADDRESSES", 3)
    for i in range(5):
        bridge._record_advert(
            mac_raw=f"02:00:00:00:00:{i:02x}",
            rssi=-60,
            manufacturer_data={},
            service_uuids=(),
            service_data={},
        )
    assert len(bridge._buffer) == 3
    assert bridge._dropped_over_cap == 2
    # An address already buffered still updates.
    bridge._record_advert(
        mac_raw="02:00:00:00:00:00",
        rssi=-30,
        manufacturer_data={},
        service_uuids=(),
        service_data={},
    )
    assert bridge._buffer["02:00:00:00:00:00"].rssi == -30
