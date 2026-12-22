"""A tracker away from its owner has to come out as an alert, on every network.

The sibling of ``test_find_my_alerting.py``, for the trackers Apple does not
make. Nothing is mocked: the real ``config/rules.yaml``, the real bridge seam,
the real pipeline and database, and the RecordingNotifier.

Three questions, because each has a way of failing in silence:

1. Would BlueZ hand the advert over at all? A passive scan only delivers what
   matches one of the monitor's patterns, so a decoder for a frame no pattern
   matches is dead code that logs nothing. That is how 88% of drones went
   unheard until 2026-08-03.
2. Does the separated form raise exactly one alert, saying what it is?
3. Does everything else stay quiet? A rule that fires on a passer-by's keys is
   itself surveillance of bystanders.
"""

from __future__ import annotations

import time
import types
from pathlib import Path

import pytest

from lynceus.allowlist import Allowlist
from lynceus.ble_classes import (
    NEAR_OWNER_CLASSES,
    OTHER_CLASSES,
    SEPARATED_CLASSES,
    UNKNOWN_STATE_CLASSES,
)
from lynceus.ble_trackers import (
    CHIPOLO_SERVICE_UUID,
    DULT_SERVICE_UUID,
    EDDYSTONE_SERVICE_UUID,
    SMARTTAG_SERVICE_UUID,
    TILE_SERVICE_UUID,
)
from lynceus.bridges.ble import BleBridge, _or_pattern_specs
from lynceus.config import Config
from lynceus.db import Database
from lynceus.notify import RecordingNotifier
from lynceus.rules import load_ruleset

RULES_PATH = Path(__file__).resolve().parents[1] / "config" / "rules.yaml"

# Locally administered, so it belongs to nobody (scripts/check_identifier_hygiene.py).
MAC = "c2:ff:ee:7a:91:0d"

SMARTTAG_REST = b"\x56\x34\x12" + bytes(range(8)) + b"\x03" + bytes(7)

#: network -> (service data, class, the rule that must fire)
SEPARATED = {
    "samsung": (
        {SMARTTAG_SERVICE_UUID: b"\x12" + SMARTTAG_REST},
        "smarttag_separated",
        "samsung_smarttag",
    ),
    "samsung, over a day": (
        {SMARTTAG_SERVICE_UUID: b"\x13" + SMARTTAG_REST},
        "smarttag_separated",
        "samsung_smarttag",
    ),
    "google": (
        {EDDYSTONE_SERVICE_UUID: b"\x41" + bytes(20) + b"\x5c"},
        "find_hub_separated",
        "google_find_hub",
    ),
    "shared standard": (
        {DULT_SERVICE_UUID: b"\x02\x00" + bytes(6)},
        "dult_separated",
        "shared_standard_tracker",
    ),
}

#: Everything a street full of other people's keys sends all day.
BYSTANDERS = {
    "samsung, connected": (
        {SMARTTAG_SERVICE_UUID: b"\x14" + SMARTTAG_REST},
        "smarttag_connected",
    ),
    "samsung, just out of range": ({SMARTTAG_SERVICE_UUID: b"\x11" + SMARTTAG_REST}, "smarttag"),
    "google, mode off": ({EDDYSTONE_SERVICE_UUID: b"\x40" + bytes(20) + b"\x5c"}, "find_hub"),
    "shared standard, with its owner": (
        {DULT_SERVICE_UUID: b"\x02\x01" + bytes(6)},
        "dult_near_owner",
    ),
    "tile": ({TILE_SERVICE_UUID: b"\x02\x00" + bytes(8)}, "tile"),
    "chipolo": ({CHIPOLO_SERVICE_UUID: bytes(10)}, "chipolo"),
    "eddystone beacon": ({EDDYSTONE_SERVICE_UUID: b"\x00" + bytes(19)}, None),
}


@pytest.fixture
def bridge(tmp_path):
    db = Database(str(tmp_path / "ble.db"))
    config = Config(db_path=str(tmp_path / "ble.db"))
    notifier = RecordingNotifier()
    b = BleBridge(
        db=db,
        config=config,
        ruleset=load_ruleset(str(RULES_PATH)),
        allowlist_provider=Allowlist,
        notifier=notifier,
        severity_overrides=None,
        location_id=config.location_id,
        location_label=config.location_label,
        adapter="hci0",
        flush_interval=1.0,
    )
    yield b, db, notifier
    db.close()


def _hear(b, service_data, *, manufacturer_data=None):
    b._record_advert(
        mac_raw=MAC,
        rssi=-55,
        manufacturer_data=manufacturer_data or {},
        service_uuids=tuple(service_data),
        service_data=service_data,
        address_type="random",
    )


def _scan(b, **advert):
    """One advert the way bleak hands it over, through the callback bleak calls.

    ⛔ ``_hear`` starts one layer lower. That callback picks each field out by
    name and has dropped one twice, which looks exactly like a quiet street.
    """
    fields = {"manufacturer_data": {}, "service_data": {}, "service_uuids": [], "local_name": None}
    b._detection_callback(
        types.SimpleNamespace(address=MAC.upper(), details={"props": {"AddressType": "random"}}),
        types.SimpleNamespace(rssi=-55, **{**fields, **advert}),
    )


@pytest.mark.parametrize(
    ("advert", "label", "rules"),
    [
        pytest.param(
            {"manufacturer_data": {0x004C: b"\x12\x19" + bytes(25)}},
            "find_my_separated", ["apple_find_my"], id="apple",
        ),
        pytest.param(
            {
                "service_data": {SMARTTAG_SERVICE_UUID: b"\x12" + SMARTTAG_REST},
                "service_uuids": [SMARTTAG_SERVICE_UUID],
            },
            "smarttag_separated", ["samsung_smarttag"], id="samsung",
        ),
        pytest.param(
            {"service_uuids": [CHIPOLO_SERVICE_UUID]}, "chipolo", [], id="named by uuid alone"
        ),
    ],
)
def test_an_advert_reaches_the_database_through_the_scan_callback(bridge, advert, label, rules):
    b, db, _notifier = bridge
    _scan(b, **advert)
    assert b._flush(int(time.time())) == 1
    assert db.get_device(MAC)["ble_device_class"] == label
    assert [a["rule_name"] for a in db.list_alerts()] == rules
    assert db.list_recent_sightings(0)[0]["rssi"] == -55


# --- 2. the separated form alerts ------------------------------------------


@pytest.mark.parametrize("network", SEPARATED)
def test_a_separated_tracker_raises_one_alert_and_one_notification(bridge, network):
    b, db, notifier = bridge
    service_data, label, rule = SEPARATED[network]
    _hear(b, service_data)
    assert b._flush(int(time.time())) == 1

    alerts = db.list_alerts()
    assert [a["rule_name"] for a in alerts] == [rule]
    assert alerts[0]["severity"] == "med"
    assert alerts[0]["mac"] == MAC
    assert label in alerts[0]["message"]
    assert "away from its owner" in alerts[0]["message"]
    # Google's network sets this state from outside, and has been logged setting
    # it on tags at home with their owner, so the alert must not state it flat.
    assert ("flagged as" in alerts[0]["message"]) == (network == "google")
    assert len(notifier.calls) == 1
    assert db.get_device(MAC)["ble_device_class"] == label


def test_the_alert_says_what_was_found_before_it_says_the_class():
    """The alerts list shows 22 characters of the message.

    The class name used to come first, so four different trackers all read
    "BLE device class ..." and the words that told them apart were cut off.
    """
    from lynceus.kismet import DeviceObservation
    from lynceus.rules import evaluate

    ruleset = load_ruleset(str(RULES_PATH))
    openings = {}
    for label in SEPARATED_CLASSES:
        obs = DeviceObservation(
            device_type="ble",
            mac=MAC,
            first_seen=1,
            last_seen=2,
            rssi=-50,
            ssid=None,
            oui_vendor=None,
            is_randomized=True,
            ble_device_class=label,
        )
        (hit,) = evaluate(ruleset, obs, is_new_device=False)
        rule = next(r for r in ruleset.rules if r.name == hit.rule_name)
        assert hit.message.startswith(rule.description)
        assert label in hit.message
        openings[label] = hit.message[:24]
    assert len(set(openings.values())) == len(SEPARATED_CLASSES), openings


# --- 3. everybody else stays quiet -----------------------------------------


@pytest.mark.parametrize("what", BYSTANDERS)
def test_a_bystanders_tracker_is_recorded_and_alerts_nobody(bridge, what):
    """The row is asserted too: ingesting nothing would also raise no alert."""
    b, db, notifier = bridge
    service_data, label = BYSTANDERS[what]
    _hear(b, service_data)
    assert b._flush(int(time.time())) == 1
    assert db.get_device(MAC)["ble_device_class"] == label
    assert db.list_alerts() == []
    assert notifier.calls == []


def test_the_shipped_rules_alert_on_the_separated_classes_and_no_near_owner_ones():
    """Read from the file an operator gets, not from the table that writes it."""
    alerting = {
        pattern
        for rule in load_ruleset(str(RULES_PATH)).rules
        if rule.rule_type == "ble_device_class" and rule.enabled and not rule.shadow
        for pattern in rule.patterns
    }
    assert set(SEPARATED_CLASSES) <= alerting
    assert not alerting & set(NEAR_OWNER_CLASSES + OTHER_CLASSES)
    # Apple's unread form is the one deliberate exception; rules.yaml says why.
    assert alerting & set(UNKNOWN_STATE_CLASSES) == {"find_my"}


def test_a_tracker_that_only_lists_its_uuid_is_still_named(bridge):
    """BlueZ hands over that list separately from service data."""
    b, db, _notifier = bridge
    b._record_advert(
        mac_raw=MAC,
        rssi=-55,
        manufacturer_data={},
        service_uuids=(CHIPOLO_SERVICE_UUID,),
        service_data={},
    )
    b._flush(int(time.time()))
    assert db.get_device(MAC)["ble_device_class"] == "chipolo"
    assert db.list_alerts() == []


def test_a_later_plain_advert_does_not_erase_the_separated_class(bridge):
    """A tag interleaves frames, and most of them carry no state."""
    b, _db, _notifier = bridge
    _hear(b, SEPARATED["google"][0])
    _hear(b, {})
    _hear(b, BYSTANDERS["google, mode off"][0])
    assert b._buffer[MAC].device_class == "find_hub_separated"


def test_a_separated_tag_is_not_hidden_by_an_apple_message_from_the_same_address(bridge):
    b, _db, _notifier = bridge
    _hear(b, SEPARATED["shared standard"][0], manufacturer_data={0x004C: b"\x10\x01\x05"})
    assert b._buffer[MAC].device_class == "dult_separated"


# --- 1. the scan would deliver it ------------------------------------------


def _elements(advert: bytes) -> list[tuple[int, bytes]]:
    """``(ad_type, data)`` for each AD element of a raw advertising payload."""
    found, i = [], 0
    while i < len(advert) and advert[i]:
        length = advert[i]
        found.append((advert[i + 1], advert[i + 2 : i + 1 + length]))
        i += 1 + length
    return found


_SERVICE_DATA_16 = 0x16


def _monitor_delivers(advert: bytes, *, offload: bool) -> bool:
    """Whether any shipped pattern matches, the way BlueZ matches them.

    A pattern names an AD type, a start position inside that element's DATA,
    and the bytes that must sit there. ⛔ There are two matchers and they
    disagree about service data. An adapter with hardware filtering compares
    the raw element, UUID first. Without it BlueZ compares in software, against
    a copy it has already taken the UUID off (``match_service``, src/shared/ad.c,
    the same in 5.72 and 5.88). Which one runs depends on the adapter, so a
    tracker has to get through both.
    """
    for start, ad_type, content in _or_pattern_specs():
        for element_type, data in _elements(advert):
            if element_type != ad_type:
                continue
            if ad_type == _SERVICE_DATA_16 and not offload:
                data = data[2:]
            if data[start : start + len(content)] == content:
                return True
    return False


BOTH_MATCHERS = pytest.mark.parametrize("offload", [True, False], ids=["offload", "software"])


def _advert(service_data: dict[str, bytes], *, flags: int | None) -> bytes:
    """The raw payload a tag would transmit for one service-data value."""
    ((uuid, value),) = service_data.items()
    data = int(uuid[4:8], 16).to_bytes(2, "little") + value
    head = b"" if flags is None else bytes([0x02, 0x01, flags])
    return head + bytes([1 + len(data), 0x16]) + data


@BOTH_MATCHERS
def test_googles_documented_frame_matches_a_scan_pattern(offload):
    """Tables 16 and 17 fix the Flags byte at 0x06, which the monitor holds."""
    advert = _advert(SEPARATED["google"][0], flags=0x06)
    assert advert[:3] == b"\x02\x01\x06"
    assert _monitor_delivers(advert, offload=offload)


@BOTH_MATCHERS
def test_a_smarttags_published_advert_matches_a_scan_pattern(offload):
    """31 bytes: Flags 0x04, the UUID list, then the service data.

    ⚠️ The Flags value rests on ONE drawn figure, for a SmartTag2 (AirCatch,
    arXiv 2602.07656, figure 8c), not on a raw capture. 0x04 is in the monitor's
    set, so this holds if the figure is right. ``BACKLOG.md`` tracks the check.
    """
    element = _advert(SEPARATED["samsung"][0], flags=None)
    advert = b"\x02\x01\x04" + b"\x03\x02\x5a\xfd" + element
    assert len(advert) == 31, "does not fill a legacy advert the way the figure does"
    assert _monitor_delivers(advert, offload=offload)


@BOTH_MATCHERS
def test_a_separated_airtag_is_delivered_by_its_apple_frame(offload):
    """Either generation: the 31-byte Apple element, no Flags, no service data."""
    advert = b"\x1e\xff\x4c\x00\x12\x19" + bytes(25)
    assert len(advert) == 31
    assert _monitor_delivers(advert, offload=offload)


@BOTH_MATCHERS
def test_the_matcher_can_say_no(offload):
    """The control. Without it the assertions around it would prove nothing."""
    assert not _monitor_delivers(_advert(SEPARATED["google"][0], flags=None), offload=offload)
    assert not _monitor_delivers(b"\x02\x01\x07", offload=offload)


@BOTH_MATCHERS
def test_a_shared_standard_advert_without_flags_is_not_delivered(offload):
    """⛔ A KNOWN GAP, pinned so nobody can call it covered.

    The standard makes the Flags element optional, and the second-generation
    AirTag leaves it out. A tag that does so matches nothing in the monitor, and
    the set is already at the seven-pattern ceiling
    (``test_ble_scan_or_patterns``), so there is no slot to add one.

    What that costs today is small: a separated AirTag 2 also sends Apple's own
    frame (FindMy.py pull request 287, one tag), which IS delivered and alerts
    as ``find_my_separated``. It would cost
    a whole tag if another maker shipped the standard alone and without Flags.
    If this fails because the gap closed, delete it and the ``BACKLOG.md`` note.
    """
    with_flags = _advert(SEPARATED["shared standard"][0], flags=0x06)
    without = _advert(SEPARATED["shared standard"][0], flags=None)
    assert _monitor_delivers(with_flags, offload=offload)
    assert not _monitor_delivers(without, offload=offload)
