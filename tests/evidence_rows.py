"""Save an evidence row for a test, from the row ``capture_evidence`` builds.

The running program saves it inside the alert's own transaction
(``Database.add_alert(evidence=...)``). These tests want a row under an alert
that already exists.
"""

from __future__ import annotations

from lynceus import db as db_module
from lynceus.db import Database
from lynceus.evidence import capture_evidence


def save_evidence(db: Database, alert_id: int, mac: str, record, **kwargs) -> int | None:
    """The new row id, or None when the capture failed."""
    row = capture_evidence(mac, record, **kwargs)
    if row is None:
        return None
    with db.transaction() as conn:
        return db_module.insert_evidence_row(conn, alert_id, row)
