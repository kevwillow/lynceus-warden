"""CLI tool to seed the lynceus watchlist table.

Sources entries from built-in threat lists or YAML files. Idempotent — safe to
re-run.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import sqlite3
import sys

import yaml

from ..db import Database
from ..patterns import normalize_pattern
from ..seeds.ble_uuids import TRACKER_UUIDS
from ..seeds.threat_ouis import THREAT_OUIS
from ..yaml_duplicates import warn_duplicate_keys

# Frozen at migration 001 until 2026-08-14: this listed 4 of the 10 types the
# schema admits, so the YAML seeder silently skipped rows of the other 6.
# Derived from the single source of truth now -- see Database._WATCHLIST_PATTERN_TYPES.
VALID_PATTERN_TYPES = set(Database._WATCHLIST_PATTERN_TYPES)
VALID_SEVERITIES = {"low", "med", "high"}

# Metadata block — mirrors the watchlist_metadata table's allowed columns.
# argus_record_id is optional in YAML (synthetic ID generated when absent);
# device_category is the only required field when a metadata block is present.
METADATA_REQUIRED_FIELDS = frozenset({"device_category"})
METADATA_OPTIONAL_FIELDS = frozenset(
    {
        "argus_record_id",
        "confidence",
        "vendor",
        "source",
        "source_url",
        "source_excerpt",
        "fcc_id",
        "geographic_scope",
        "first_seen",
        "last_verified",
        "notes",
    }
)
METADATA_ALLOWED_FIELDS = METADATA_REQUIRED_FIELDS | METADATA_OPTIONAL_FIELDS

# SQLite's whole message when another row has the id. Any other broken rule of
# the database ends the run.
_TAKEN_RECORD_ID = "UNIQUE constraint failed: watchlist_metadata.argus_record_id"

logger = logging.getLogger(__name__)


def _synthetic_argus_record_id(pattern: str, pattern_type: str) -> str:
    """Stable synthetic ID for hand-seeded YAML entries lacking an explicit one.

    Same (pattern, pattern_type) always yields the same ID, so re-seeding the
    same YAML stays idempotent. The ``yaml-`` prefix visually distinguishes
    these from Argus-imported records.
    """
    digest = hashlib.sha256(f"{pattern}:{pattern_type}".encode()).hexdigest()
    return f"yaml-{digest[:16]}"


def _validate_metadata(metadata: object) -> str | None:
    """Returns an error string if metadata is invalid, or None if valid."""
    if not isinstance(metadata, dict):
        return f"metadata must be a mapping, got {type(metadata).__name__}"
    unknown = set(metadata) - METADATA_ALLOWED_FIELDS
    if unknown:
        return f"unknown metadata keys (typo?): {sorted(unknown)}"
    if not metadata.get("device_category"):
        return "metadata block requires device_category"
    confidence = metadata.get("confidence")
    if confidence is not None:
        if isinstance(confidence, bool) or not isinstance(confidence, int):
            return f"metadata.confidence must be int 0..100, got {confidence!r}"
        if confidence < 0 or confidence > 100:
            return f"metadata.confidence must be in [0, 100], got {confidence}"
    return None


def _entry_already_present(db: Database, pattern: str, pattern_type: str) -> bool:
    row = db._conn.execute(
        "SELECT 1 FROM watchlist WHERE pattern = ? AND pattern_type = ? LIMIT 1",
        (pattern, pattern_type),
    ).fetchone()
    return row is not None


def _insert_entry(
    db: Database,
    pattern: str,
    pattern_type: str,
    severity: str,
    description: str | None,
) -> None:
    # ⛔ Delegates to ``Database.add_watchlist`` rather than issuing its own
    # INSERT. This was the SECOND copy of that SQL in this file; #84 removed the
    # first after it had drifted (it never learned to populate the derived
    # mac_range columns the indexed lookup reads, so every seeded mac_range row
    # was inert). This copy survived because it is only used for `oui` and
    # `ble_uuid`, which need no derived columns -- but it also bypasses every
    # validation `add_watchlist` performs, including the reserved-OUI refusal
    # added alongside this change. A second writer that skips validation is the
    # same defect as a second writer that skips a column.
    db.add_watchlist(
        pattern=pattern,
        pattern_type=pattern_type,
        severity=severity,
        description=description,
    )


def _get_or_insert_watchlist_id(
    db: Database,
    pattern: str,
    pattern_type: str,
    severity: str,
    description: str | None,
    metadata: dict | None,
) -> tuple[int, bool]:
    """Return (watchlist_id, was_inserted). Inserts only when row absent.

    ``metadata`` is saved with the row, or neither is.

    Delegates to ``Database.add_watchlist`` rather than issuing its own INSERT.
    This was a byte-for-byte duplicate of that method's SQL, and the two had
    already drifted in the way that matters: ``add_watchlist`` learned to
    populate the derived ``mac_range_prefix`` columns that the indexed lookup
    reads, and this copy did not -- so every mac_range row seeded from YAML was
    stored, reported as "inserted", and could never match. Callers here have
    already validated pattern_type and severity, so the extra validation in
    ``add_watchlist`` is a no-op on this path.
    """
    return db.add_watchlist(
        pattern=pattern,
        pattern_type=pattern_type,
        severity=severity,
        description=description,
        metadata=metadata,
    )


def seed_threat_ouis(db: Database) -> tuple[int, int]:
    """Returns (inserted, skipped) counts. Idempotent."""
    inserted = 0
    skipped = 0
    for entry in THREAT_OUIS:
        pattern = entry["pattern"]
        if _entry_already_present(db, pattern, "oui"):
            logger.debug("skipping existing OUI %s", pattern)
            skipped += 1
            continue
        _insert_entry(db, pattern, "oui", entry["severity"], entry["description"])
        logger.info("inserted threat OUI %s (%s)", pattern, entry["severity"])
        inserted += 1
    return inserted, skipped


def seed_ble_uuids(db: Database) -> tuple[int, int]:
    """Returns (inserted, skipped) counts. Idempotent."""
    inserted = 0
    skipped = 0
    for entry in TRACKER_UUIDS:
        pattern = entry["pattern"]
        if _entry_already_present(db, pattern, "ble_uuid"):
            logger.debug("skipping existing BLE UUID %s", pattern)
            skipped += 1
            continue
        _insert_entry(db, pattern, "ble_uuid", entry["severity"], entry["description"])
        logger.info("inserted BLE UUID %s (%s)", pattern, entry["severity"])
        inserted += 1
    return inserted, skipped


def seed_from_yaml(
    db: Database, yaml_path: str, refused: list[str] | None = None
) -> tuple[int, int]:
    """Load a YAML file and seed entries.

    Top-level shape: ``{entries: [{pattern, pattern_type, severity, description,
    metadata?}]}``. The optional ``metadata`` block routes to the
    ``watchlist_metadata`` side table; entries without it remain v0.2-shaped.

    An entry whose ``argus_record_id`` another row has is not saved. It is
    logged, added to ``refused`` and left out of both counts.
    """
    with open(yaml_path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    # A duplicate `pattern:` inside a seed entry writes a watchlist row for a
    # device nobody named -- the same shape as the allowlist defect #122 fixed,
    # pointed the other way: there it silenced a device, here it watches one.
    warn_duplicate_keys(yaml_path, logger=logger, subject="watchlist seed file")
    entries = data.get("entries", []) or []

    inserted = 0
    skipped = 0
    rejected_for_normalization = 0
    for raw in entries:
        pattern = raw.get("pattern")
        pattern_type = raw.get("pattern_type")
        severity = raw.get("severity")
        description = raw.get("description")
        metadata = raw.get("metadata")

        if not isinstance(pattern, str) or not pattern.strip():
            logger.warning("skipping entry with empty/invalid pattern: %r", raw)
            skipped += 1
            continue
        if pattern_type not in VALID_PATTERN_TYPES:
            logger.warning("skipping entry with invalid pattern_type %r: %r", pattern_type, raw)
            skipped += 1
            continue
        if severity not in VALID_SEVERITIES:
            logger.warning("skipping entry with invalid severity %r: %r", severity, raw)
            skipped += 1
            continue

        # Normalize at write time (L-RULES-1). The poller normalizes its
        # observation MAC before the DB equality lookup, so a row stored
        # in non-canonical form silently never matches.
        try:
            pattern = normalize_pattern(pattern_type, pattern)
        except ValueError as exc:
            logger.warning(
                "skipping entry %s/%s: rejected for normalization: %s",
                pattern_type,
                raw.get("pattern"),
                exc,
            )
            skipped += 1
            rejected_for_normalization += 1
            continue

        if metadata is not None:
            err = _validate_metadata(metadata)
            if err is not None:
                logger.warning("skipping entry %s/%s: %s", pattern_type, pattern, err)
                skipped += 1
                continue

        md_fields = None
        if metadata is not None:
            md_fields = {k: v for k, v in metadata.items() if k in METADATA_ALLOWED_FIELDS}
            if not md_fields.get("argus_record_id"):
                md_fields["argus_record_id"] = _synthetic_argus_record_id(pattern, pattern_type)

        try:
            _, was_inserted = _get_or_insert_watchlist_id(
                db, pattern, pattern_type, severity, description, md_fields
            )
        except ValueError as exc:
            # add_watchlist now refuses a mac_range pattern it cannot derive
            # matchable columns from. Skip it the same way this loop skips
            # every other unusable entry, rather than aborting the whole seed
            # run over one bad line in an operator's YAML.
            logger.warning("skipping entry %s/%s: %s", pattern_type, pattern, exc)
            skipped += 1
            continue
        except sqlite3.IntegrityError as exc:
            if str(exc) != _TAKEN_RECORD_ID:
                raise
            record_id = md_fields["argus_record_id"]
            holder = db._conn.execute(
                "SELECT w.id, w.pattern_type, w.pattern FROM watchlist_metadata m "
                "JOIN watchlist w ON w.id = m.watchlist_id WHERE m.argus_record_id = ?",
                (record_id,),
            ).fetchone()
            if holder is None:
                raise
            logger.warning(
                "skipping entry %s/%r: argus_record_id %r already belongs to "
                "watchlist row %d (%s/%r); nothing from this entry was saved",
                pattern_type,
                pattern,
                record_id,
                holder["id"],
                holder["pattern_type"],
                holder["pattern"],
            )
            if refused is not None:
                refused.append(f"{pattern_type}/{pattern}")
            continue
        if was_inserted:
            logger.info("inserted %s/%s (%s)", pattern_type, pattern, severity)
            inserted += 1
        else:
            logger.debug("skipping existing entry %s/%s", pattern_type, pattern)
            skipped += 1

        if md_fields is not None:
            logger.info(
                "upserted metadata for %s/%s (argus_record_id=%s)",
                pattern_type,
                pattern,
                md_fields["argus_record_id"],
            )

    if rejected_for_normalization:
        logger.warning(
            "Seed from YAML: %d rejected for normalization (see WARNING lines above)",
            rejected_for_normalization,
        )

    return inserted, skipped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lynceus-seed-watchlist")
    parser.add_argument("--db", required=True, help="path to lynceus sqlite database")
    parser.add_argument(
        "--threat-ouis",
        action="store_true",
        help="seed the built-in threat OUI list",
    )
    parser.add_argument(
        "--ble-uuids",
        action="store_true",
        help="seed the built-in BLE tracker UUID list",
    )
    parser.add_argument("--yaml", help="path to a YAML file with watchlist entries")
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = parser.parse_args(argv)

    if not args.threat_ouis and not args.ble_uuids and not args.yaml:
        print(
            "error: at least one of --threat-ouis, --ble-uuids, or --yaml is required",
            file=sys.stderr,
        )
        return 2

    logging.basicConfig(level=args.log_level)

    try:
        db = Database(args.db)
        try:
            total_inserted = 0
            total_skipped = 0
            refused: list[str] = []
            if args.threat_ouis:
                ins, skp = seed_threat_ouis(db)
                total_inserted += ins
                total_skipped += skp
            if args.ble_uuids:
                ins, skp = seed_ble_uuids(db)
                total_inserted += ins
                total_skipped += skp
            if args.yaml:
                ins, skp = seed_from_yaml(db, args.yaml, refused)
                total_inserted += ins
                total_skipped += skp
        finally:
            db.close()
    except Exception:
        logger.exception("seed failed")
        return 1

    if refused:
        logger.error(
            "Seed INCOMPLETE: %d inserted, %d skipped, %d refused "
            "(argus_record_id taken; see the WARNING lines above)",
            total_inserted,
            total_skipped,
            len(refused),
        )
        return 1
    logger.info("Seed complete: %d inserted, %d skipped", total_inserted, total_skipped)
    return 0
