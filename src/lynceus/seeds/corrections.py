"""Repair watchlist rows that still carry words this project shipped wrong."""

from __future__ import annotations

import logging

from .ble_uuids import SHIPPED_WRONG_LABELS, TRACKER_UUIDS

logger = logging.getLogger(__name__)


def correct_shipped_labels(db) -> int:
    """Fix every such row and return how many changed. Safe to run every time.

    The daemon runs this when it starts, because nobody re-runs a seeder on
    account of having upgraded, and the wrong words show on /watchlist and in its
    CSV export. A label the operator wrote is never touched; see
    ``Database.correct_shipped_watchlist_label``.
    """
    changed = 0
    for entry in TRACKER_UUIDS:
        shipped = SHIPPED_WRONG_LABELS.get(entry["pattern"])
        if shipped is None:
            continue
        had = db.correct_shipped_watchlist_label(
            pattern=entry["pattern"],
            pattern_type="ble_uuid",
            shipped=shipped,
            corrected=(entry["severity"], entry["description"]),
        )
        if had is None:
            continue
        changed += 1
        lowered = had == shipped[0] and had != entry["severity"]
        # ⛔ WARNING, not INFO. The operator was told this row meant something it
        # does not, and may be relying on it.
        logger.warning(
            "corrected the watchlist label on BLE UUID %s: an earlier version of "
            "lynceus called it %r, which was wrong. It is now %r%s.",
            entry["pattern"],
            shipped[1],
            entry["description"],
            f", and its severity goes from {had} to {entry['severity']}" if lowered else "",
        )
    return changed
