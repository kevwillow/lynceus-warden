"""The one ranked list of every value ``devices.ble_device_class`` can hold.

Two decoders write that column from two different parts of an advert:
``ble_continuity`` reads Apple manufacturer data and ``ble_trackers`` reads
service data. One MAC can produce labels from both inside a single flush
window, so something has to say which label survives, and that something must
not be two lists that drift apart.
"""

from __future__ import annotations

import itertools

import pytest

from lynceus import ble_classes, ble_continuity, ble_trackers
from lynceus.ble_classes import classify_advert
from lynceus.ble_trackers import (
    CHIPOLO_SERVICE_UUID,
    SMARTTAG_SERVICE_UUID,
    TILE_SERVICE_UUID,
)


def _labels(module) -> set[str]:
    """Every CLASS_* constant a decoder module declares."""
    return {
        value
        for name, value in vars(module).items()
        if name.startswith("CLASS_") and isinstance(value, str)
    }


def test_every_label_either_decoder_can_return_is_ranked_exactly_once():
    """⛔ An unranked label raises inside the bleak callback and loses the advert.

    Derived from the decoders' own constants, so adding a label without
    deciding where it ranks fails here instead of on the air.
    """
    declared = _labels(ble_continuity) | _labels(ble_trackers)
    assert declared, "found no CLASS_* constants; this check would be vacuous"
    assert set(ble_classes.ALL_CLASSES) == declared
    assert len(ble_classes.ALL_CLASSES) == len(set(ble_classes.ALL_CLASSES))


def test_the_groups_partition_the_ranking():
    groups = (
        ble_classes.SEPARATED_CLASSES
        + ble_classes.UNKNOWN_STATE_CLASSES
        + ble_classes.NEAR_OWNER_CLASSES
        + ble_classes.OTHER_CLASSES
    )
    assert groups == ble_classes.ALL_CLASSES


def test_each_label_is_in_the_group_its_name_promises():
    """Written out, because every other test here reads the groups themselves.

    Moving ``find_hub`` or ``tile`` to the near-owner group would report a tag
    nobody has heard from as one whose owner is close, and nothing else noticed.
    """
    assert set(ble_classes.SEPARATED_CLASSES) == {
        "find_my_separated",
        "dult_separated",
        "find_hub_separated",
        "smarttag_separated",
    }
    assert set(ble_classes.UNKNOWN_STATE_CLASSES) == {
        "find_my",
        "find_hub",
        "smarttag",
        "tile",
        "chipolo",
    }
    assert set(ble_classes.NEAR_OWNER_CLASSES) == {
        "find_my_paired",
        "dult_near_owner",
        "smarttag_connected",
    }


@pytest.mark.parametrize("separated", ble_classes.SEPARATED_CLASSES)
def test_a_separated_tracker_is_never_masked_by_anything_else(separated):
    """Whichever decoder produced it, and whichever order the adverts arrived."""
    others = [c for c in ble_classes.ALL_CLASSES if c not in ble_classes.SEPARATED_CLASSES]
    assert others
    for other in others:
        assert ble_classes.stronger_class(separated, other) == separated
        assert ble_classes.stronger_class(other, separated) == separated


def test_unknown_separation_outranks_a_known_near_owner_state():
    """An unmeasured state must never be reported as the benign one."""
    for unknown, near in itertools.product(
        ble_classes.UNKNOWN_STATE_CLASSES, ble_classes.NEAR_OWNER_CLASSES
    ):
        assert ble_classes.stronger_class(unknown, near) == unknown
        assert ble_classes.stronger_class(near, unknown) == unknown


def test_none_never_wins_over_a_class():
    for label in ble_classes.ALL_CLASSES:
        assert ble_classes.stronger_class(None, label) == label
        assert ble_classes.stronger_class(label, None) == label
    assert ble_classes.stronger_class(None, None) is None


def test_the_shared_ranking_agrees_with_the_apple_decoders_own():
    """``ble_continuity`` ranks the messages inside ONE payload by itself.

    If the two orders disagreed, the same Apple device would get a different
    label depending on whether its messages came in one advert or in two.
    """
    apple = [c for c in ble_classes.ALL_CLASSES if c in ble_continuity._PRIORITY]
    assert tuple(apple) == ble_continuity._PRIORITY


def test_the_shared_ranking_agrees_with_the_tracker_decoders_own():
    """Same property, for two service-data entries in ONE advert."""
    trackers = [c for c in ble_classes.ALL_CLASSES if c in ble_trackers._PRIORITY]
    assert tuple(trackers) == ble_trackers._PRIORITY
    assert set(ble_trackers._PRIORITY) == _labels(ble_trackers)


def test_classify_advert_reads_both_halves_of_an_advert():
    apple_paired = {0x004C: bytes([0x12, 0x02, 0x00, 0x00])}
    assert (
        ble_classes.classify_advert(apple_paired, None) == ble_continuity.CLASS_FIND_MY_PAIRED
    )
    separated = {ble_trackers.DULT_SERVICE_UUID: b"\x01\x00"}
    assert (
        ble_classes.classify_advert(None, separated) == ble_trackers.CLASS_DULT_SEPARATED
    )
    # A tag on two networks at once: the half that says "separated" wins.
    assert (
        ble_classes.classify_advert(apple_paired, separated)
        == ble_trackers.CLASS_DULT_SEPARATED
    )
    assert ble_classes.classify_advert(None, None) is None
    assert ble_classes.classify_advert({}, {}) is None



@pytest.mark.parametrize("named", [TILE_SERVICE_UUID, CHIPOLO_SERVICE_UUID])
def test_a_listed_name_does_not_hide_that_the_tag_is_away_from_its_owner(named):
    """⛔ A Chipolo on Apple's network lists Chipolo's UUID and sends Apple's frame.

    ``chipolo`` alerts on nothing, so letting the name win would lose the tag.
    """
    apple = {0x004C: b"\x12\x19" + bytes(25)}
    assert classify_advert(apple, {}, (named,)) == "find_my_separated"
    samsung = {SMARTTAG_SERVICE_UUID: b"\x12" + bytes(19)}
    assert classify_advert({}, samsung, (named, SMARTTAG_SERVICE_UUID)) == "smarttag_separated"
