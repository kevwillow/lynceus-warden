"""The "Record GPS with every sighting" switch.

Kept in ``poller_state`` so the web UI can turn it on and off without a
restart; the poller reads it once per poll. Off unless the stored value is
exactly "1".

The coordinates are the scanner's own position, so turning this on builds a
log of the operator's movements, kept as long as the sightings themselves
(``sightings_retention_days``). ``clear_coordinates`` removes them all.
"""

from __future__ import annotations

from .db import SIGHTING_GPS_KEY, Database

KEY = SIGHTING_GPS_KEY


def is_enabled(db: Database) -> bool:
    return db.get_state(KEY) == "1"


def set_enabled(db: Database, on: bool) -> None:
    db.set_state(KEY, "1" if on else "0")


def clear_coordinates(db: Database) -> tuple[int, bool]:
    """Blank every stored sighting coordinate: (rows that had one, gone from disk)."""
    return db.clear_sighting_gps()
