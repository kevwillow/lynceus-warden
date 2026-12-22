"""Item-tracker decoder for BLE service data: pure, stdlib-only.

Apple's trackers speak in manufacturer data, which ``ble_continuity`` reads.
Every other tracker network speaks in SERVICE DATA, and until this module
existed nothing here looked at it for trackers: a Samsung SmartTag, a Google
Find Hub tag and a Tile all reached the bridge, were buffered, and came out
with no class. The tool recognised one vendor's tracker and was silent about
the rest. Apple uses service data now as well. A second-generation AirTag near
its owner sends the shared standard's frame for stretches at a time in place of
Apple's own, and away from its owner it sends both.

This is the third module that reads raw advertisement payload bytes and it
keeps the same contract as the other two: it returns one fixed label and
nothing else. Every payload here carries a rotating identifier. None of it is
stored, logged or returned.

WIRE LAYOUTS. Offsets count from the first byte AFTER the 16-bit UUID, because
BlueZ strips the UUID before handing the value over.

Samsung SmartTag, UUID 0xFD5A::

    0       version 1 in the upper 4 bits, an advert-type bit, then the tag
            state in the lower 3: 1 premature lost, 2 lost, 3 overmature lost,
            4 to 6 connected
    1..3    aging counter
    4..11   privacy id
    12      battery and UWB flags

Google Find Hub network, UUID 0xFEAA, which it shares with Eddystone::

    0       0x40, or 0x41 while unwanted tracking protection mode is on
    1..     ephemeral identifier, 20 bytes or 32
    last    hashed flags, optional

The shared Apple and Google standard (IETF DULT), UUID 0xFCB2::

    0       network id (1 on Apple's tags)
    1       bit 0 is the near-owner bit: 1 NEAR the owner, 0 separated
    2..     vendor payload, optional

Tile, UUID 0xFEED, and Chipolo, UUIDs 0xFE33 and 0xFE65: recognised by UUID
alone, whether it labels service data or only appears in the advert's list of
services. A Tile sends the same thing whether or not its owner is there. Some
older Chipolo firmware did carry an owner bit, but telling which firmware means
guessing from the address, so it is not read.

Not recognised: Pebblebee's own network. Its UUID, 0xFA25, is registered to
nobody, so any device may send it, and there is no service data to check.
Current Pebblebee tags use Apple's or Google's network and are found there.

Sources, read 2026-12-21:

- Google, "Find Hub Network Accessory Specification", tables 16 and 17 for the
  frame, "Unwanted tracking protection mode" for what 0x41 means, and
  "Unwanted tracking prevention" for its mapping to DULT's separated state.
- draft-ietf-dult-accessory-protocol-01 (2026-10-27), table 1 for the payload
  and table 3 for the polarity of the near-owner bit.
- Yu, Henderson, Tiu and Haines, "Security and Privacy Analysis of Samsung's
  Crowd-Sourced Bluetooth Location Tracking System", USENIX Security 2024 and
  arXiv 2210.14702: section 3.3 and table 1 for the states and their timing,
  section 4.4 for address rotation, appendix C.5.1 for captured frames.
- Kumar and others on Tile, USENIX Security 2026, section 5.4: no difference
  between a lost tag and a connected one.
- AirGuard 3.1.4, Chipolo.kt and PebbleBee.kt, for those two.
- FindMy.py issue 272 (2026-09-13), raw captures of two second-generation
  AirTags near their owner, and pull request 287 for the separated case, which
  rests on one tag. AirGuard's maintainers say the same (AirGuard issue 238).
- GoogleFindMy-HA issue 210, for 0x41 appearing while the owner is at home.
- Bluetooth SIG assigned numbers, member_uuids.yaml, for who owns each UUID.
- Kismet's own decoder (bluetooth_parsers/btle_tracker.h, merged 2026-10-26).
  It is an independent implementation, so agreeing with it is evidence, and it
  agrees on every offset, mask, length and on the polarity of the near-owner
  bit. ⚠️ It differs on two judgements. It counts SmartTag state 1 as separated,
  which this module deliberately does not. And it does not read Google's 0x41 as
  saying where the owner is; this module follows Google's own mapping, and the
  shipped rule says "flagged as". No code was taken from it.
"""

from __future__ import annotations

from collections.abc import Callable


def _sig_uuid(short: int) -> str:
    """A 16-bit Bluetooth SIG UUID in the 128-bit form BlueZ keys by."""
    return f"0000{short:04x}-0000-1000-8000-00805f9b34fb"


SMARTTAG_SERVICE_UUID = _sig_uuid(0xFD5A)
EDDYSTONE_SERVICE_UUID = _sig_uuid(0xFEAA)
DULT_SERVICE_UUID = _sig_uuid(0xFCB2)
TILE_SERVICE_UUID = _sig_uuid(0xFEED)
CHIPOLO_SERVICE_UUID = _sig_uuid(0xFE33)
CHIPOLO_ALT_SERVICE_UUID = _sig_uuid(0xFE65)

CLASS_SMARTTAG_SEPARATED = "smarttag_separated"
CLASS_SMARTTAG = "smarttag"
# "Connected", not "paired" or "near its owner": sources disagree on whether
# state 5 can mean a phone that is not the owner's, so the label claims only
# what the advert does.
CLASS_SMARTTAG_CONNECTED = "smarttag_connected"
CLASS_FIND_HUB_SEPARATED = "find_hub_separated"
CLASS_FIND_HUB = "find_hub"
CLASS_DULT_SEPARATED = "dult_separated"
CLASS_DULT_NEAR_OWNER = "dult_near_owner"
CLASS_TILE = "tile"
CLASS_CHIPOLO = "chipolo"

# Strongest first, for one advert carrying service data for two networks. The
# order across BOTH decoders is ble_classes.ALL_CLASSES, and a test fails if
# this one disagrees with it.
_PRIORITY = (
    CLASS_DULT_SEPARATED,
    CLASS_FIND_HUB_SEPARATED,
    CLASS_SMARTTAG_SEPARATED,
    CLASS_FIND_HUB,
    CLASS_SMARTTAG,
    CLASS_TILE,
    CLASS_CHIPOLO,
    CLASS_DULT_NEAR_OWNER,
    CLASS_SMARTTAG_CONNECTED,
)

# Version 1 with the advert-type bit clear, as in every published frame. What
# that bit means when set is not documented anywhere we found, so such a frame
# gets no class rather than a state read from bits that may mean something else.
_SMARTTAG_FRAME_ID = 0x10
_SMARTTAG_FRAME_MASK = 0xF8
_SMARTTAG_STATE_MASK = 0x07
# Through the flags byte, the last field with a published meaning. A shorter
# value is not a SmartTag frame, whatever its first byte says.
_SMARTTAG_MIN_LENGTH = 13
# State 1, "premature lost", is deliberately in neither set. It begins the
# moment a tag drops its phone, or reboots, and lasts 15 minutes, so every owner
# who walks out of range produces it and it is not evidence of a tag left with
# somebody. It is not a connected state either, and an unsettled state must
# never be reported as the benign one. State 2 starts at 15 minutes and state 3
# a further 24 hours on.
#
# ⚠️ Byte 0 is sent in the clear and anyone can forge it. The paper's authors
# built a tag that claims whatever state they choose, so "connected" is what the
# advert says and never proof that a tag is harmless.
_SMARTTAG_SEPARATED_STATES = frozenset({2, 3})
_SMARTTAG_CONNECTED_STATES = frozenset({4, 5, 6})

_FIND_HUB_FRAME = 0x40
_FIND_HUB_FRAME_SEPARATED = 0x41
# Frame type, then a 20 or 32 byte identifier, then optional hashed flags.
# Checked exactly, because this UUID belongs to every Eddystone beacon in every
# shop and the frame-type byte alone is a thin thing to alert on. The 32-byte
# form only arrives on BlueZ 5.76 or later: before that it drops service data
# longer than 27 bytes, and the tag comes through with no class.
_FIND_HUB_LENGTHS = frozenset({1 + 20, 1 + 20 + 1, 1 + 32, 1 + 32 + 1})

_DULT_NEAR_OWNER_BIT = 0x01


def _classify_smarttag(payload: bytes) -> str | None:
    if len(payload) < _SMARTTAG_MIN_LENGTH:
        return None
    if payload[0] & _SMARTTAG_FRAME_MASK != _SMARTTAG_FRAME_ID:
        return None
    state = payload[0] & _SMARTTAG_STATE_MASK
    if state in _SMARTTAG_SEPARATED_STATES:
        return CLASS_SMARTTAG_SEPARATED
    if state in _SMARTTAG_CONNECTED_STATES:
        return CLASS_SMARTTAG_CONNECTED
    return CLASS_SMARTTAG


def _classify_find_hub(payload: bytes) -> str | None:
    """⛔ 0x40 is NOT "near its owner", and must not be labelled so.

    The mode behind 0x41 is switched on by Google's network relaying a request
    to the tag through a phone near it. Until one does, a tag away from its owner
    goes on sending 0x40, so 0x40 says only that nobody has asked yet.
    """
    if len(payload) not in _FIND_HUB_LENGTHS:
        return None
    if payload[0] == _FIND_HUB_FRAME_SEPARATED:
        return CLASS_FIND_HUB_SEPARATED
    if payload[0] == _FIND_HUB_FRAME:
        return CLASS_FIND_HUB
    return None


def _classify_dult(payload: bytes) -> str | None:
    if len(payload) < 2:
        return None
    return CLASS_DULT_NEAR_OWNER if payload[1] & _DULT_NEAR_OWNER_BIT else CLASS_DULT_SEPARATED


# Tile and Chipolo name themselves and say nothing about their owner, so there
# is nothing to decode and no separated class to give them. An empty value is
# still a sighting of the UUID. See also _NAMED_BY_UUID.
_DECODERS: dict[str, Callable[[bytes], str | None]] = {
    SMARTTAG_SERVICE_UUID: _classify_smarttag,
    EDDYSTONE_SERVICE_UUID: _classify_find_hub,
    DULT_SERVICE_UUID: _classify_dult,
    TILE_SERVICE_UUID: lambda _payload: CLASS_TILE,
    CHIPOLO_SERVICE_UUID: lambda _payload: CLASS_CHIPOLO,
    CHIPOLO_ALT_SERVICE_UUID: lambda _payload: CLASS_CHIPOLO,
}


#: Trackers whose UUID is enough to name them, because it is all they say. A
#: UUID on its own carries no state, so none of the others belong here: naming a
#: SmartTag from its UUID would put a class on it that its own state byte should.
_NAMED_BY_UUID: dict[str, str] = {
    TILE_SERVICE_UUID: CLASS_TILE,
    CHIPOLO_SERVICE_UUID: CLASS_CHIPOLO,
    CHIPOLO_ALT_SERVICE_UUID: CLASS_CHIPOLO,
}


def classify_service_uuids(service_uuids) -> str | None:
    """The tracker class an advert's list of service UUIDs gives away, or None.

    BlueZ reports that list separately from service data, and other detectors
    find Chipolo in the list. Never raises, for the same reason as below.
    """
    try:
        listed = {u.lower() for u in service_uuids or () if isinstance(u, str)}
    except TypeError:
        return None
    for uuid, label in _NAMED_BY_UUID.items():
        if uuid in listed:
            return label
    return None


def classify_service_data(service_data) -> str | None:
    """The strongest tracker class in a bleak ``{uuid: payload}`` mapping.

    Never raises: it runs inside the scan callback on bytes any transmitter in
    range controls. A non-mapping yields None, as in ``ble_odid``.
    """
    items = getattr(service_data, "items", None)
    if items is None:
        return None
    best: str | None = None
    for uuid, value in items():
        decode = _DECODERS.get(uuid.lower()) if isinstance(uuid, str) else None
        if decode is None:
            continue
        try:
            label = decode(bytes(value or b""))
        except (TypeError, ValueError):
            continue
        if label is None:
            continue
        if best is None or _PRIORITY.index(label) < _PRIORITY.index(best):
            best = label
    return best
