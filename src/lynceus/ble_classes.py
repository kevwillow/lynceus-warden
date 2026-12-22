"""Every value ``devices.ble_device_class`` can hold, ranked in one place.

Two decoders write that column from two different parts of an advertisement:
``ble_continuity`` reads Apple manufacturer data, and ``ble_trackers`` reads
the service data every other tracker network uses. One device can produce a
label from both inside a single flush window, so the order that decides which
one survives lives here and nowhere else. ``tests/test_ble_classes.py`` fails
if either decoder grows a label this file does not rank.

⛔ **The groups are the point, not the order inside them.** A tracker that says
it is away from its owner must never be hidden behind anything else the same
device sent. A tracker whose state we could not read comes next: an unmeasured
state must never be reported as the benign one.
"""

from __future__ import annotations

from dataclasses import dataclass

from .ble_continuity import (
    CLASS_AIRPODS,
    CLASS_APPLE_UNKNOWN,
    CLASS_FIND_MY,
    CLASS_FIND_MY_PAIRED,
    CLASS_FIND_MY_SEPARATED,
    CLASS_NEARBY,
    classify_manufacturer_data,
)
from .ble_trackers import (
    CLASS_CHIPOLO,
    CLASS_DULT_NEAR_OWNER,
    CLASS_DULT_SEPARATED,
    CLASS_FIND_HUB,
    CLASS_FIND_HUB_SEPARATED,
    CLASS_SMARTTAG,
    CLASS_SMARTTAG_CONNECTED,
    CLASS_SMARTTAG_SEPARATED,
    CLASS_TILE,
    classify_service_data,
    classify_service_uuids,
)

#: The advert says the tracker is away from its owner. These are the classes
#: worth waking someone for, and the ones the shipped rules alert on.
SEPARATED_CLASSES: tuple[str, ...] = (
    CLASS_FIND_MY_SEPARATED,
    CLASS_DULT_SEPARATED,
    CLASS_FIND_HUB_SEPARATED,
    CLASS_SMARTTAG_SEPARATED,
)

#: A tracker whose advert does not say whether its owner is near, or says it
#: in a form nobody here has seen. Not a clean bill of health.
UNKNOWN_STATE_CLASSES: tuple[str, ...] = (
    CLASS_FIND_MY,
    CLASS_FIND_HUB,
    CLASS_SMARTTAG,
    CLASS_TILE,
    CLASS_CHIPOLO,
)

#: The advert says the owner is near, or that a phone is connected. Every
#: passer-by's own keys look like this. ⚠️ It is what the advert SAYS: a cloned
#: tag can claim it for ever, so none of these is proof a tag is harmless.
NEAR_OWNER_CLASSES: tuple[str, ...] = (
    CLASS_FIND_MY_PAIRED,
    CLASS_DULT_NEAR_OWNER,
    CLASS_SMARTTAG_CONNECTED,
)

#: Decoded, and not an item tracker.
OTHER_CLASSES: tuple[str, ...] = (
    CLASS_AIRPODS,
    CLASS_NEARBY,
    CLASS_APPLE_UNKNOWN,
)

#: Strongest first.
ALL_CLASSES: tuple[str, ...] = (
    SEPARATED_CLASSES + UNKNOWN_STATE_CLASSES + NEAR_OWNER_CLASSES + OTHER_CLASSES
)


def stronger_class(a: str | None, b: str | None) -> str | None:
    """The higher-ranked of two classes; None never wins over a class."""
    if a is None:
        return b
    if b is None:
        return a
    return a if ALL_CLASSES.index(a) <= ALL_CLASSES.index(b) else b


def classify_advert(manufacturer_data, service_data, service_uuids=()) -> str | None:
    """The strongest class either decoder finds in one advertisement."""
    decoded = stronger_class(
        classify_manufacturer_data(manufacturer_data),
        classify_service_data(service_data),
    )
    return stronger_class(decoded, classify_service_uuids(service_uuids))


@dataclass(frozen=True)
class TrackerRule:
    """One shipped ``ble_device_class`` rule."""

    name: str
    patterns: tuple[str, ...]
    description: str
    severity: str = "med"

    def yaml_lines(self, prefix: str = "  ") -> list[str]:
        """The rule as it sits under ``rules:`` in a rules file."""
        return [
            f"{prefix}- name: {self.name}",
            f"{prefix}  rule_type: ble_device_class",
            f"{prefix}  severity: {self.severity}",
            f"{prefix}  patterns: [{', '.join(self.patterns)}]",
            f'{prefix}  description: "{self.description}"',
        ]


#: One rule per tracker network that can say it is away from its owner.
#:
#: ⛔ One EACH, never one rule listing them all: an alert is named after the rule
#: that raised it, and the name is what tells somebody which tag to look for.
#: The setup wizard writes these, /settings hands them to an operator whose
#: rules file predates them, and a test holds ``config/rules.yaml`` to them.
TRACKER_RULES: tuple[TrackerRule, ...] = (
    TrackerRule(
        "apple_find_my",
        (CLASS_FIND_MY_SEPARATED, CLASS_FIND_MY),
        "Apple Find My device that may be away from its owner",
    ),
    TrackerRule(
        "samsung_smarttag",
        (CLASS_SMARTTAG_SEPARATED,),
        "Samsung SmartTag away from its owner",
    ),
    # "Flagged as", because that is all the frame says. Google's network turns
    # the mode on, and tags at home with their owner have been logged going into
    # it for seconds to hours (GoogleFindMy-HA issue 210).
    TrackerRule(
        "google_find_hub",
        (CLASS_FIND_HUB_SEPARATED,),
        "Google Find Hub tracker flagged as away from its owner",
    ),
    TrackerRule(
        "shared_standard_tracker",
        (CLASS_DULT_SEPARATED,),
        "Item tracker away from its owner (shared Apple and Google standard)",
    ),
)
