"""is_randomized comes from BlueZ's AddressType, not a guess from the address bits.

For a PUBLIC address the top two bits are just part of the OUI, so the bit
heuristic called about half of public devices randomized (they never raised
new_non_randomized_device) and called a non-resolvable random address (top bits
00) non-randomized (it raised one). bleak's BlueZ backend hands over the
Device1 props, whose AddressType is "public" or "random" (bleak
backends/bluezdbus/scanner.py). Cold review 2026-12-12.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from lynceus.allowlist import Allowlist
from lynceus.bridges.ble import BleBridge
from lynceus.config import Config
from lynceus.db import Database
from lynceus.notify import NullNotifier
from lynceus.rules import Ruleset

PUBLIC_WITH_HIGH_BITS = "c6:aa:bb:cc:dd:01"  # top bits 11: the guess says "random"
RANDOM_WITH_LOW_BITS = "3a:aa:bb:cc:dd:02"  # top bits 00 (an NRPA): the guess says "public"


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


def _detect(b, mac, address_type):
    props = {"Address": mac.upper()}
    if address_type is not None:
        props["AddressType"] = address_type
    device = SimpleNamespace(address=mac.upper(), details={"path": "/x", "props": props})
    adv = SimpleNamespace(
        rssi=-60, manufacturer_data={}, service_uuids=[], service_data={}, local_name=None
    )
    b._detection_callback(device, adv)
    return b._build_observation(mac, b._buffer[mac]).is_randomized


def test_a_public_address_is_not_randomized_whatever_its_top_bits(bridge):
    assert _detect(bridge, PUBLIC_WITH_HIGH_BITS, "public") is False


def test_a_random_address_is_randomized_whatever_its_top_bits(bridge):
    assert _detect(bridge, RANDOM_WITH_LOW_BITS, "random") is True


def test_without_an_address_type_the_bit_heuristic_still_applies(bridge):
    assert _detect(bridge, PUBLIC_WITH_HIGH_BITS, None) is True
    assert _detect(bridge, RANDOM_WITH_LOW_BITS, None) is False
