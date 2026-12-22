"""Known BLE service UUIDs associated with trackers and surveillance devices.

Conservative list — users should review for their threat model.

⛔ **There is no AirTag here, on purpose.** A first-generation AirTag away from
its owner fills its whole 31-byte advertisement with Apple manufacturer data and
sends no service UUID at all. The second generation also sends FCB2, which any
maker's tag may send and which it sends with its owner beside it, so a match
would say very little. AirTags are found by the ``apple_find_my`` rule
(``rule_type: ble_device_class``), which decodes the manufacturer data and needs
the passive BLE bridge.

⚠️ A UUID says what KIND of tag is near and nothing about its owner. These rows
match a tag on its owner's own keys just as well as one left in a stranger's
car. The ``ble_device_class`` rules read that difference where the tag states
it.

Trackers change their Bluetooth address, some of them every 15 minutes, so one
tag appears as many MACs over time. That is why these match on the UUID.
"""

from __future__ import annotations

TRACKER_UUIDS: list[dict] = [
    {
        "pattern": "0000fd5a-0000-1000-8000-00805f9b34fb",
        "severity": "med",
        "description": "Samsung SmartTag service (matches tags with their owner too)",
    },
    {
        "pattern": "0000feed-0000-1000-8000-00805f9b34fb",
        "severity": "med",
        "description": "Tile tracker service",
    },
    {
        "pattern": "0000fd6f-0000-1000-8000-00805f9b34fb",
        "severity": "low",
        "description": (
            "Exposure Notification (Google/Apple) — informational, often present in public"
        ),
    },
]

#: ``(severity, description)`` this list once wrote for a pattern and got wrong.
#:
#: The seeder skips a pattern that is already present, so fixing the entry above
#: would only ever reach new installs. ``corrections.correct_shipped_labels``
#: rewrites a row that still carries this description, at daemon start and
#: whenever the seeder runs, and leaves one the operator reworded alone.
#:
#: FD5A is registered to Samsung (Bluetooth SIG, member_uuids.yaml). It was
#: listed here as Apple's from v0.2 through 1.6.0, at severity high.
SHIPPED_WRONG_LABELS: dict[str, tuple[str, str]] = {
    "0000fd5a-0000-1000-8000-00805f9b34fb": ("high", "Apple Find My / AirTag service"),
}
