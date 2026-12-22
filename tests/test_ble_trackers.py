"""The service-data tracker decoder: Samsung, Google, the shared standard, others.

⚠️ **Only the frames in the two ``PUBLISHED_`` tables came off a radio**, and not
off ours: the SmartTag ones are printed in a paper's arXiv version, the AirTag ones
in a public bug report. Every other frame is built here, byte by byte, from the
layouts named in ``ble_trackers``'s docstring, so a reader can check it against
the table it came from. That proves the decoder reads those layouts. It cannot
prove that a tag in the street follows them; ``BACKLOG.md`` tracks that.
"""

from __future__ import annotations

import pytest

from lynceus.ble_classes import ALL_CLASSES
from lynceus.ble_trackers import (
    CHIPOLO_ALT_SERVICE_UUID,
    CHIPOLO_SERVICE_UUID,
    CLASS_CHIPOLO,
    CLASS_DULT_NEAR_OWNER,
    CLASS_DULT_SEPARATED,
    CLASS_FIND_HUB,
    CLASS_FIND_HUB_SEPARATED,
    CLASS_SMARTTAG,
    CLASS_SMARTTAG_CONNECTED,
    CLASS_SMARTTAG_SEPARATED,
    CLASS_TILE,
    DULT_SERVICE_UUID,
    EDDYSTONE_SERVICE_UUID,
    SMARTTAG_SERVICE_UUID,
    TILE_SERVICE_UUID,
    classify_service_data,
    classify_service_uuids,
)

#: Service-data values one real SmartTag sent on 29 to 31 August 2022, as it
#: lost its owner's phone and stayed lost. Yu et al., arXiv 2210.14702,
#: appendix C.5.1. The paper prints them with the UUID in front (``5afd``).
PUBLISHED_SMARTTAG_FRAMES = (
    # 23:11:09.529, still connected
    ("15b42701f28460644c761a8ec30000000a929287", CLASS_SMARTTAG_CONNECTED),
    # 23:11:09.530, the phone goes away
    ("11b42701f28460644c761a8ec30000000308f1f4", CLASS_SMARTTAG),
    # 23:26:39, fifteen minutes later
    ("12b5270103afe98bade09c39c300000067f200f7", CLASS_SMARTTAG_SEPARATED),
    # 23:28:18 the next day
    ("131528017b0084443ee917d7c3000000475cb028", CLASS_SMARTTAG_SEPARATED),
    # and a day after that
    ("137528017b0084443ee917d7c300000058d57cef", CLASS_SMARTTAG_SEPARATED),
)


#: Two second-generation AirTags at home with their owner, firmware 3.0.49.
#: FindMy.py issue 272, 2026-09-13, printed there as whole service-data elements
#: (``07 16 b2 fc 01 01 10 03``); these are the values after the UUID.
PUBLISHED_AIRTAG_2_FRAMES = ("01011003", "01011400")


def heard(element: str) -> dict[str, bytes]:
    """What BlueZ hands over for one raw service-data element, ``5afd...``.

    ⛔ Builds the key from the bytes on the air and never from this module's
    constants. Every other test here borrows ``SMARTTAG_SERVICE_UUID`` and its
    siblings from the decoder it is checking, so all six could be wrong together
    and those tests would still pass. A wrong UUID, sitting in the source
    looking right, is the defect this whole change started from.
    """
    raw = bytes.fromhex(element)
    return {f"0000{raw[1]:02x}{raw[0]:02x}-0000-1000-8000-00805f9b34fb": raw[2:]}


@pytest.mark.parametrize(
    ("element", "label"),
    [
        ("5afd" + PUBLISHED_SMARTTAG_FRAMES[2][0], CLASS_SMARTTAG_SEPARATED),
        ("b2fc" + PUBLISHED_AIRTAG_2_FRAMES[0], CLASS_DULT_NEAR_OWNER),
        ("aafe" + "41" + "00" * 21, CLASS_FIND_HUB_SEPARATED),
        ("edfe" + "0200" + "00" * 8, CLASS_TILE),
        ("33fe" + "00" * 8, CLASS_CHIPOLO),
        ("65fe" + "00" * 8, CLASS_CHIPOLO),
    ],
    ids=["fd5a", "fcb2", "feaa", "feed", "fe33", "fe65"],
)
def test_each_network_is_recognised_from_the_bytes_on_the_air(element, label):
    assert classify_service_data(heard(element)) == label


@pytest.mark.parametrize("element", ["59fd", "69fd", "43fd", "44fd", "ecfe", "84fd", "25fa"])
def test_neighbouring_uuids_are_not_mistaken_for_a_tracker(element):
    """Unregistered SmartTags, Galaxy phones, Apple's others, idle Tiles, FA25."""
    assert classify_service_data(heard(element + "12" + "00" * 21)) is None


def smarttag(first_byte: int) -> bytes:
    """A 20-byte SmartTag service-data value: state, aging counter, id, rest."""
    return bytes([first_byte]) + b"\x56\x34\x12" + bytes(range(8)) + b"\x03" + bytes(7)


def find_hub(frame_type: int, eid_len: int = 20, *, hashed_flags: bool = True) -> bytes:
    """A Find Hub frame: type, rotating identifier, optional hashed flags."""
    return bytes([frame_type]) + bytes(eid_len) + (b"\x5c" if hashed_flags else b"")


def dult(near_owner_byte: int, network_id: int = 0x01, extra: int = 0) -> bytes:
    """The shared standard's payload: network id, near-owner byte, vendor bytes."""
    return bytes([network_id, near_owner_byte]) + bytes(extra)


# --- Samsung SmartTag ------------------------------------------------------


@pytest.mark.parametrize(("frame", "label"), PUBLISHED_SMARTTAG_FRAMES)
def test_a_real_smarttag_is_followed_from_its_owners_hand_to_lost(frame, label):
    """One tag, two days, every state it passed through."""
    payload = bytes.fromhex(frame)
    assert len(payload) == 20
    assert classify_service_data({SMARTTAG_SERVICE_UUID: payload}) == label


@pytest.mark.parametrize("state", [2, 3])
def test_a_smarttag_that_lost_its_owner_is_separated(state):
    data = {SMARTTAG_SERVICE_UUID: smarttag(0x10 | state)}
    assert classify_service_data(data) == CLASS_SMARTTAG_SEPARATED


def test_a_smarttag_that_only_just_lost_its_phone_is_not_called_separated():
    """⛔ State 1 lasts 15 minutes and starts whenever an owner walks away.

    Calling it separated would alert on a neighbour taking out the bins. It is
    not a connected state either, so it gets the unqualified class.
    """
    assert classify_service_data({SMARTTAG_SERVICE_UUID: smarttag(0x11)}) == CLASS_SMARTTAG


@pytest.mark.parametrize("state", [4, 5, 6])
def test_a_connected_smarttag_is_only_called_connected(state):
    data = {SMARTTAG_SERVICE_UUID: smarttag(0x10 | state)}
    assert classify_service_data(data) == CLASS_SMARTTAG_CONNECTED


@pytest.mark.parametrize("state", [0, 7])
def test_an_undefined_smarttag_state_is_unknown_not_benign(state):
    data = {SMARTTAG_SERVICE_UUID: smarttag(0x10 | state)}
    assert classify_service_data(data) == CLASS_SMARTTAG


def test_an_undocumented_samsung_frame_gets_no_class():
    """Only version 1 with the advert-type bit clear has a published meaning.

    Anything else yields no class instead of a state decoded from bits that may
    mean something else.
    """
    for first in range(256):
        result = classify_service_data({SMARTTAG_SERVICE_UUID: smarttag(first)})
        assert (result is not None) == (first & 0xF8 == 0x10), hex(first)


def test_a_smarttag_frame_shorter_than_its_documented_header_is_refused():
    whole = smarttag(0x13)
    for length in range(13):
        assert classify_service_data({SMARTTAG_SERVICE_UUID: whole[:length]}) is None
    assert (
        classify_service_data({SMARTTAG_SERVICE_UUID: whole[:13]}) == CLASS_SMARTTAG_SEPARATED
    )


# --- Google Find Hub -------------------------------------------------------


@pytest.mark.parametrize("eid_len", [20, 32])
@pytest.mark.parametrize("hashed_flags", [True, False])
def test_unwanted_tracking_mode_is_the_separated_state(eid_len, hashed_flags):
    data = {EDDYSTONE_SERVICE_UUID: find_hub(0x41, eid_len, hashed_flags=hashed_flags)}
    assert classify_service_data(data) == CLASS_FIND_HUB_SEPARATED


def test_the_ordinary_find_hub_frame_does_not_claim_the_owner_is_near():
    """⛔ 0x40 means nobody has switched the mode on, not that all is well.

    Google's network turns it on by relaying a request to the tag, so a tag that
    was separated an hour ago can still be sending 0x40. Reporting it as near
    its owner would be the benign answer for a state nobody measured.
    """
    assert classify_service_data({EDDYSTONE_SERVICE_UUID: find_hub(0x40)}) == CLASS_FIND_HUB


@pytest.mark.parametrize("frame_type", [0x00, 0x10, 0x20, 0x30])
def test_eddystone_beacons_on_the_same_uuid_are_not_trackers(frame_type):
    """UID, URL, telemetry and ephemeral-id beacons share the UUID in shops."""
    for eid_len in (0, 13, 17, 20):
        data = {EDDYSTONE_SERVICE_UUID: find_hub(frame_type, eid_len)}
        assert classify_service_data(data) is None


def test_a_find_hub_type_byte_on_the_wrong_length_is_not_trusted():
    """Type byte, 20 or 32 bytes of identifier, and one optional byte. No others."""
    accepted = {
        length
        for length in range(64)
        if classify_service_data({EDDYSTONE_SERVICE_UUID: (b"\x41" + bytes(63))[:length]})
    }
    assert accepted == {21, 22, 33, 34}


# --- the shared Apple and Google standard (DULT) ---------------------------


def test_the_near_owner_bit_is_not_read_upside_down():
    """⛔ 1 is NEAR the owner, 0 is separated.

    Backwards, this alerts on every passer-by's keys and says nothing about the
    tag in someone's car.
    """
    assert classify_service_data({DULT_SERVICE_UUID: dult(0x01)}) == CLASS_DULT_NEAR_OWNER
    assert classify_service_data({DULT_SERVICE_UUID: dult(0x00)}) == CLASS_DULT_SEPARATED


@pytest.mark.parametrize("frame", PUBLISHED_AIRTAG_2_FRAMES)
def test_a_real_airtag_2_with_its_owner_reads_as_near(frame):
    """The polarity, checked against tags whose owner was in the room."""
    payload = bytes.fromhex(frame)
    assert classify_service_data({DULT_SERVICE_UUID: payload}) == CLASS_DULT_NEAR_OWNER


def test_only_the_lowest_bit_carries_the_state():
    """The other seven are reserved, so a future revision may set them."""
    for value in range(256):
        expected = CLASS_DULT_NEAR_OWNER if value & 1 else CLASS_DULT_SEPARATED
        assert classify_service_data({DULT_SERVICE_UUID: dult(value)}) == expected


@pytest.mark.parametrize("extra", [0, 6, 22])
def test_the_vendor_payload_is_optional_and_any_length(extra):
    data = {DULT_SERVICE_UUID: dult(0x00, extra=extra)}
    assert classify_service_data(data) == CLASS_DULT_SEPARATED


# --- trackers that never say where their owner is --------------------------


@pytest.mark.parametrize(
    ("uuid", "label"),
    [
        (TILE_SERVICE_UUID, CLASS_TILE),
        (CHIPOLO_SERVICE_UUID, CLASS_CHIPOLO),
        (CHIPOLO_ALT_SERVICE_UUID, CLASS_CHIPOLO),
    ],
)
def test_a_tracker_with_no_state_in_its_advert_is_named_and_nothing_more(uuid, label):
    assert classify_service_data({uuid: bytes(10)}) == label


@pytest.mark.parametrize(
    ("uuid", "label"),
    [
        (TILE_SERVICE_UUID, CLASS_TILE),
        (CHIPOLO_SERVICE_UUID, CLASS_CHIPOLO),
        (CHIPOLO_ALT_SERVICE_UUID.upper(), CLASS_CHIPOLO),
    ],
)
def test_a_listed_uuid_is_enough_to_name_the_trackers_that_only_have_a_name(uuid, label):
    assert classify_service_uuids(("0000180f-0000-1000-8000-00805f9b34fb", uuid)) == label


@pytest.mark.parametrize(
    "uuid", [SMARTTAG_SERVICE_UUID, EDDYSTONE_SERVICE_UUID, DULT_SERVICE_UUID]
)
def test_a_listed_uuid_never_stands_in_for_a_state_that_was_not_read(uuid):
    """A SmartTag's list says "SmartTag". Only its state byte says "lost"."""
    assert classify_service_uuids((uuid,)) is None


@pytest.mark.parametrize("value", [None, (), 7, (None, 7, b"\x00")])
def test_junk_in_the_uuid_list_yields_none(value):
    assert classify_service_uuids(value) is None


# --- shapes a hostile or broken transmitter can send -----------------------


@pytest.mark.parametrize("payload", [b"", b"\x12", None])
@pytest.mark.parametrize(
    "uuid", [SMARTTAG_SERVICE_UUID, EDDYSTONE_SERVICE_UUID, DULT_SERVICE_UUID]
)
def test_a_truncated_payload_never_reads_as_separated(uuid, payload):
    """A state byte that is not there must not decode to a state."""
    result = classify_service_data({uuid: payload})
    assert result not in (
        CLASS_SMARTTAG_SEPARATED,
        CLASS_FIND_HUB_SEPARATED,
        CLASS_DULT_SEPARATED,
    )


@pytest.mark.parametrize("value", [None, (), ("a", "b"), 7, "text"])
def test_a_non_mapping_yields_none(value):
    """Some call sites pass a bare tuple of UUIDs. Same contract as ble_odid."""
    assert classify_service_data(value) is None


def test_junk_keys_and_values_are_skipped_not_raised():
    data = {None: b"\x00", 0xFD5A: b"\x12", DULT_SERVICE_UUID: "not bytes"}
    assert classify_service_data(data) is None


def test_the_uuid_match_ignores_case():
    data = {SMARTTAG_SERVICE_UUID.upper(): smarttag(0x12)}
    assert classify_service_data(data) == CLASS_SMARTTAG_SEPARATED


def test_an_unrelated_service_is_not_a_tracker():
    assert classify_service_data({"0000180f-0000-1000-8000-00805f9b34fb": b"\x64"}) is None


def test_the_strongest_class_wins_when_one_advert_carries_two():
    data = {
        TILE_SERVICE_UUID: bytes(10),
        DULT_SERVICE_UUID: dult(0x00),
        SMARTTAG_SERVICE_UUID: smarttag(0x14),
    }
    assert classify_service_data(data) == CLASS_DULT_SEPARATED
    assert classify_service_data(dict(reversed(data.items()))) == CLASS_DULT_SEPARATED


def test_only_a_known_label_ever_comes_back():
    """⛔ PRIVACY. The return value is a fixed word, never anything from the air.

    Every one of these payloads carries a rotating identifier. If any part of
    one could reach the return value it would reach the database.
    """
    uuids = (
        SMARTTAG_SERVICE_UUID,
        EDDYSTONE_SERVICE_UUID,
        DULT_SERVICE_UUID,
        TILE_SERVICE_UUID,
        CHIPOLO_SERVICE_UUID,
    )
    for uuid in uuids:
        for first in range(256):
            for length in (1, 2, 13, 20, 21, 22, 33, 34):
                payload = (bytes([first]) + b"\xab" * 40)[:length]
                assert classify_service_data({uuid: payload}) in (None, *ALL_CLASSES)
