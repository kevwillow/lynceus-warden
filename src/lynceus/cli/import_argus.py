"""CLI tool to import Argus surveillance-equipment CSV exports into the
v0.3 watchlist + watchlist_metadata side table.

Idempotent on ``argus_record_id``. Supports operator overrides for vendor
and category severity, geographic filtering, and a confidence-based severity
downgrade. ``--dry-run`` parses + reports without writing.
"""

from __future__ import annotations

import argparse
import csv
import datetime as _dt
import logging
import os
import re
import sqlite3
import sys
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests
import yaml

from .. import paths
from ..db import Database, insert_watchlist_if_absent
from ..patterns import (
    canonicalize_mac_range_pattern,
    normalize_pattern,
    parse_mac_range_pattern,
)
from ..rules import normalize_override_key
from ..yaml_duplicates import warn_duplicate_keys

logger = logging.getLogger(__name__)

EXPECTED_HEADER: list[str] = [
    "argus_record_id",
    "id",
    "identifier",
    "identifier_type",
    "device_category",
    "manufacturer",
    "model",
    "confidence",
    "source_type",
    "source_url",
    "source_excerpt",
    "geographic_scope",
    "description",
    "first_seen",
    "last_verified",
    "notes",
]

# Argus identifier_type -> Lynceus watchlist.pattern_type.
#
# ``ble_company_id`` and ``ble_service_uuid`` are normalization-variant
# aliases (per docs/ARGUS_RESIDUALS.md): semantically the same surface as
# ``ble_manufacturer_id`` and ``ble_uuid`` respectively, separated only by
# the type label Argus emits and the input shape the canonicalizer accepts.
# The alias is one-way at import — the canonical pattern_type stored in
# watchlist.pattern_type is the Lynceus side of the map, never the Argus
# alias, and downstream (rules, poller, webui) sees only the Lynceus type.
#: Characters that mean an identifier was written as a REGEX rather than as
#: a literal needle. `.` is excluded deliberately: it is legal and common
#: inside a literal hostname or product string, so flagging it would be
#: noise on rows that are perfectly fine.
_REGEX_SHAPED = re.compile(r"[\[\]\(\)\*\+\?\{\}\|\\^$]")

IDENTIFIER_TYPE_MAP: dict[str, str] = {
    "mac": "mac",
    "oui": "oui",
    "ssid_exact": "ssid",
    "ssid_pattern": "ssid_pattern",
    "ble_uuid": "ble_uuid",
    "ble_service": "ble_uuid",
    "ble_service_uuid": "ble_uuid",
    "mac_range": "mac_range",
    "ble_manufacturer_id": "ble_manufacturer_id",
    "ble_company_id": "ble_manufacturer_id",
    "drone_id_prefix": "drone_id_prefix",
    # Bluetooth Core Spec §4.5.2 Complete Local Name. Verified
    # against Argus v1.4.0 (3 rows) + v1.4.1 (20 rows handoff
    # signal). Equality-shape admission: the canonicalizer in
    # patterns._normalize_ble_local_name does defensive validation
    # only, mirroring the SSID pass-through shape. Coordinated
    # release boundary with Argus v1.4.2's
    # IDENTIFIER_TYPE_TO_PATTERN_TYPE promotion.
    "ble_local_name": "ble_local_name",
    # Forward-compat structural slot for Argus v1.5.0 (mig-0027 CP33).
    # IMEI TAC (Type Allocation Code, first 8 digits of an IMEI) is
    # populated via regulatory channels — there is no Kismet-observable
    # surface, so no matcher, no device_category, and no severity
    # default ship in this cycle. Admission-only: with migration 021
    # extending the watchlist.pattern_type CHECK, the importer accepts
    # imei_tac rows the moment Argus starts emitting them (v1.5.0
    # ships 0 rows; v1.5.x backfills land cleanly). 1:1 self-map per
    # ble_local_name precedent.
    "imei_tac": "imei_tac",
}

# Argus identifier types that are known NOT to be observable over passive
# RF, and are therefore dropped by design rather than by oversight.
#
# Argus is a broader intelligence corpus than Lynceus's matcher surface:
# it carries hostnames, cloud endpoints, certificate hashes, firmware
# strings, and regulatory codes that identify surveillance equipment but
# cannot be recovered from a Kismet sighting or a BLE advertisement. The
# bundled snapshot is ~43% such rows (17,952 of 41,518 at
# schema_version=31), so a bare "dropped 17952 unknown_type" line reads
# as breakage when it is in fact the expected split.
#
# The point of naming them is the inverse case. An Argus release that
# adds a genuinely RF-observable identifier type Lynceus has not mapped
# would otherwise land in the same silent bucket and quietly shrink
# detection coverage with no operator-visible signal. Types dropped here
# log at DEBUG and are reported as expected; anything dropped that is
# NOT listed here raises a WARNING naming the type, because that is the
# case where a map entry is probably missing.
#
# Keep in sync with IDENTIFIER_TYPE_MAP: a type promoted to a real
# matcher must be REMOVED from this set when it is added to the map.
NON_RF_IDENTIFIER_TYPES: frozenset[str] = frozenset(
    {
        # Network / cloud identifiers — resolved over IP, not over the air.
        "vendor_controlled_hostname",
        "vendor_controlled_hostname_deprecated",
        "network_endpoint",
        "vendor_cloud_endpoint_url",
        "network_discovery_protocol_pattern",
        # Firmware and build provenance — recovered by teardown or by
        # decompiling a vendor app, never broadcast.
        "firmware_branded_string",
        "firmware_build_string",
        "firmware_sha256_hash",
        "firmware_build_uuid",
        "firmware_image_variant",
        "gpt_partition_uuid",
        "x509_cert_sha256_prefix",
        # Regulatory / catalogue codes — paperwork, not emissions.
        "fcc_grantee_code",
        "equipment_class_code",
        "product_family_codename",
        "chipset_codename",
        "qualcomm_chip_format_id",
        "alpr_model",
        "device_class_id",
        "operator_profile",
        "device_fingerprint",
        # Windows registration artifacts — host-side, not RF.
        "windows_installer_productcode_vendor_registered",
        "windows_com_clsid_vendor_registered",
        "vendor_document_uuid_cloud_reference",
        # RF *parameters* rather than RF *identifiers*. These describe how
        # a device transmits (band, channel, dwell) and would match far too
        # broadly to be a detection; Lynceus matches identity, not physics.
        "frequency_band",
        "rf_channel",
        "bandwidth_mhz",
        "rf_burst_duration",
        "rf_protocol_constant",
        "ble_adv_interval",
        "ble_payload_offset",
        "ble_protocol_byte",
        "ble_protocol_byte_table",
        "ble_characteristic",
        # Drone protocol structure / enums. Distinct from
        # ``drone_id_prefix``, which IS mapped: these describe the message
        # encoding, not the broadcast serial that identifies an airframe.
        "asdstan_enum_value",
        "asdstan_message_type",
        "dji_protocol_struct_format",
        "icao_24bit_address",
    }
)

# Per-spec built-in severity defaults. Categories not listed default to "low".
DEFAULT_CATEGORY_SEVERITIES: dict[str, str] = {
    "imsi_catcher": "high",
    "alpr": "high",
    "body_cam": "med",
    "drone": "med",
    "gunshot_detect": "med",
    "hacking_tool": "high",
    "in_vehicle_router": "med",
    "unknown": "low",
}

VALID_SEVERITIES = ("high", "med", "low")
# Ordering for the per-Argus-record dedup pre-pass tiebreak (v0.6.0
# hotfix). Higher rank wins when collapsing peers / within-import
# dups. Doesn't replace ``VALID_SEVERITIES`` (which is the validation
# allow-list); used only by ``_severity_rank`` in ``_select_winners``.
_SEVERITY_RANK: dict[str, int] = {"high": 3, "med": 2, "low": 1}
DEFAULT_CONFIDENCE_DOWNGRADE_THRESHOLD = 70

# Accept-list for the Argus CSV's `# meta: schema_version=N` ingress
# value. The Argus engineer publishes a counter that increments with
# each Argus-side migration; v1.4.1 ships at 26 (mig-0026), but the
# pre-Phase-1 regen anchor exports were still tagged "25". Lynceus
# accepts those during the transition window; an operator may narrow
# or widen the list via severity_overrides.yaml's
# argus_schema_version_accept_list key, or disable the check entirely
# by setting it to null / []. Unknown values WARN-don't-abort —
# defensive posture preserves backward compat with older exports
# (which carry `schema_version` keys outside this list, or no
# `schema_version` key at all).
#
# v0.7.7 Touch 7: extended to 30 to silence the WARN on the bundled
# CSV refresh shipped in v0.7.6 Tier 4 (the snapshot at
# src/lynceus/data/default_watchlist.csv now declares
# schema_version=30, which triggered WARN-on-every-import until
# extended). Floor stays at 25 for backward compat with stored
# operator exports; ceiling at 30 kept the forward-incompat surface
# intact (future Argus schema versions still WARN until landed).
#
# Post-0.9.1: extended to 31 for the 2026-06-03 bundled snapshot
# refresh (default_watchlist.csv now declares schema_version=31).
# Post-0.9.5: extended to 33. The 2026-07-28 export declares
# schema_version=33; 32 is included so a snapshot taken between the two
# does not warn.
DEFAULT_ARGUS_SCHEMA_VERSION_ACCEPT_LIST: tuple[str, ...] = (
    "25", "26", "27", "28", "29", "30", "31", "32", "33",
)

# GitHub-fetch defaults for `--from-github`. Argus publishes its
# canonical CSV at exports/argus_export.csv on the kevwillow/argus-db
# repository; the path is fixed by the Argus side of the contract.
DEFAULT_GITHUB_REPO = "kevwillow/argus-db"
ARGUS_EXPORT_PATH_IN_REPO = "exports/argus_export.csv"
GITHUB_API_TIMEOUT_SECONDS = 15
GITHUB_RAW_TIMEOUT_SECONDS = 30
#: Ceiling on the downloaded export. The real file was 27.5 MB on 2026-12-12;
#: this is about 10x that. The refresh timer runs unattended on a Pi, and the
#: body used to be read whole into memory with no limit.
ARGUS_EXPORT_MAX_BYTES = 256 * 1024 * 1024
_SAFE_REF = re.compile(r"[A-Za-z0-9._/-]+")

# Argus CSV `first_seen` / `last_verified` accepted timestamp shapes.
#
# Argus codified the canonical emission as ISO-8601 UTC with `Z` suffix at
# seconds precision (e.g. ``"2026-05-14T06:13:42Z"``) on 2026-05-14. Live
# archived exports may predate that landing and carry any of:
#
# - canonical Z form              (``"2026-05-14T06:13:42Z"``)
# - ISO with explicit UTC offset  (``"2026-05-14T06:13:42.204792+00:00"``)
# - space-separated, treated UTC  (``"2026-05-06 00:30:28"``)
# - date-only, midnight UTC       (``"2026-05-10"``)
#
# `_parse_date` tries each in order; returns int Unix UTC timestamp.
_DATE_FORMATS: tuple[str, ...] = (
    "%Y-%m-%dT%H:%M:%SZ",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
)


@dataclass
class OverrideConfig:
    vendor_overrides: dict[str, str] = field(default_factory=dict)
    device_category_severity: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Canonicalise the selector keys on EVERY construction path.

        ⛔ Not in `load_override_config`. Callers build this directly --
        `resolve_severity(..., overrides=OverrideConfig(vendor_overrides={...}))`
        is how most of `tests/test_import_argus.py` uses it -- and a key
        normalised only in the loader leaves `resolve_severity` (which
        normalises the row value) unable to match a directly constructed one.
        Normalising here means the two sides cannot disagree regardless of how
        the config was made.
        """
        self.vendor_overrides = {
            key: value
            for key, value in (
                (normalize_override_key(k), v) for k, v in self.vendor_overrides.items()
            )
            if key is not None
        }
        self.device_category_severity = {
            key: value
            for key, value in (
                (normalize_override_key(k), v)
                for k, v in self.device_category_severity.items()
            )
            if key is not None
        }
    geographic_filter: list[str] = field(default_factory=list)
    confidence_downgrade_threshold: int = DEFAULT_CONFIDENCE_DOWNGRADE_THRESHOLD
    # None or empty list disables the ingress check; any other list
    # gates the `# meta: schema_version=N` value the importer accepts
    # without WARNING. The check is warn-don't-abort regardless —
    # operators on older Argus exports must not regress.
    argus_schema_version_accept_list: list[str] | None = field(
        default_factory=lambda: list(DEFAULT_ARGUS_SCHEMA_VERSION_ACCEPT_LIST)
    )


def load_override_config(path: str | None) -> OverrideConfig:
    """Load operator overrides from YAML; absent file yields built-in defaults.

    Probes exactly the path it is given — no cross-scope fallback. A
    ``PermissionError`` on the probe (e.g. an unprivileged user pointed
    at ``/etc/lynceus/severity_overrides.yaml`` which is 0750
    root:lynceus by design) is surfaced as a ``RuntimeError`` that
    names the offending path. The bare ``PermissionError`` traceback
    isn't actionable for an operator looking at the CLI output.
    """
    if path is None:
        return OverrideConfig()
    p = Path(path)
    try:
        exists = p.is_file()
    except PermissionError as exc:
        raise RuntimeError(
            f"cannot probe override file {path}: {exc}. "
            f"Check filesystem permissions or pass --override-file "
            f"to a readable path."
        ) from exc
    if not exists:
        logger.info("override file %s not found, using built-in defaults", path)
        return OverrideConfig()
    try:
        with open(p, encoding="utf-8") as f:
            raw = yaml.safe_load(f) or {}
    except PermissionError as exc:
        raise RuntimeError(
            f"cannot read override file {path}: {exc}. "
            f"Check filesystem permissions."
        ) from exc
    # This file bakes severities into rows at WRITE time, so a duplicate here
    # is not corrected by a later restart the way a runtime-layer one is --
    # the wrong value is already in the watchlist and only a re-import moves it.
    warn_duplicate_keys(p, logger=logger, subject="override file")
    # argus_schema_version_accept_list: operator-tunable. Three valid
    # shapes in YAML:
    #   - key absent          → built-in default ("25", "26")
    #   - explicit null / []  → check disabled (warn-suppress)
    #   - explicit list       → use as-is, coerced to list[str]
    # Distinguish absent vs explicit-None via the sentinel
    # ``_MISSING`` since ``raw.get("argus_schema_version_accept_list")``
    # returns None for both cases.
    _MISSING = object()
    raw_accept = raw.get("argus_schema_version_accept_list", _MISSING)
    accept_list: list[str] | None
    if raw_accept is _MISSING:
        accept_list = list(DEFAULT_ARGUS_SCHEMA_VERSION_ACCEPT_LIST)
    elif raw_accept is None:
        accept_list = None
    else:
        accept_list = [str(v) for v in raw_accept]
    # ⛔ No normalisation here: `OverrideConfig.__post_init__` does it, so the
    # loader and a direct construction produce identical keys. Doing it in both
    # places would put the rule in two places, which is the drift this change
    # removes.
    return OverrideConfig(
        vendor_overrides=dict(raw.get("vendor_overrides") or {}),
        device_category_severity=dict(raw.get("device_category_severity") or {}),
        geographic_filter=list(raw.get("geographic_filter") or []),
        confidence_downgrade_threshold=int(
            raw.get("confidence_downgrade_threshold", DEFAULT_CONFIDENCE_DOWNGRADE_THRESHOLD)
        ),
        argus_schema_version_accept_list=accept_list,
    )


def _downgrade(severity: str) -> str:
    if severity == "high":
        return "med"
    if severity == "med":
        return "low"
    return "low"


def resolve_severity(
    *,
    manufacturer: str | None,
    device_category: str | None,
    confidence: int | None,
    overrides: OverrideConfig,
) -> str:
    """First match wins: vendor override > category override > built-in default.

    Returns one of ``"high"``, ``"med"``, ``"low"``, or the literal ``"drop"``
    when an override demands the record be skipped.
    """
    normalized_vendor = normalize_override_key(manufacturer)
    normalized_category = normalize_override_key(device_category)
    if normalized_vendor and normalized_vendor in overrides.vendor_overrides:
        sev = overrides.vendor_overrides[normalized_vendor]
    elif normalized_category and normalized_category in overrides.device_category_severity:
        sev = overrides.device_category_severity[normalized_category]
    elif normalized_category in DEFAULT_CATEGORY_SEVERITIES:
        # ⚠️ DEFAULT_CATEGORY_SEVERITIES' keys are lowercase literals, so this
        # arm was one-sided: an Argus export carrying `ALPR` fell through to
        # the "low" default instead of the built-in "high".
        sev = DEFAULT_CATEGORY_SEVERITIES[normalized_category]
    else:
        sev = "low"
    if sev == "drop":
        return "drop"
    if sev not in VALID_SEVERITIES:
        raise ValueError(f"invalid severity {sev!r} (expected one of {VALID_SEVERITIES} or 'drop')")
    threshold = overrides.confidence_downgrade_threshold
    # An unscored row (confidence None) is not downgraded: absence of a
    # score is not evidence of a low one, and the rows Argus ships
    # unscored are disproportionately primary_registry.
    if threshold > 0 and confidence is not None and confidence < threshold:
        sev = _downgrade(sev)
    return sev


def _passes_geographic_filter(scope: str | None, filter_list: list[str]) -> bool:
    if not filter_list:
        return True
    if scope is None or scope == "":
        return False
    if scope == "global":
        return True
    return scope in filter_list


def _parse_date(value: str | None) -> int | None:
    """Parse an Argus CSV `first_seen` / `last_verified` value to Unix UTC.

    Tolerant of all four shapes historically emitted by Argus. Canonical
    emission is ISO-8601 UTC `Z` form at seconds precision; the older
    shapes remain supported for backward compat with archived exports.
    """
    if value is None or value == "":
        return None
    raw = value.strip()
    # ISO-8601 with `Z` suffix or explicit offset — `fromisoformat`
    # (Python 3.11+) handles both. Try this first: it's the canonical
    # shape and the dominant pre-canonicalization shape.
    if "T" in raw:
        normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            dt = _dt.datetime.fromisoformat(normalized)
        except ValueError:
            pass
        else:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=_dt.UTC)
            else:
                dt = dt.astimezone(_dt.UTC)
            return int(dt.timestamp())
    for fmt in _DATE_FORMATS:
        try:
            dt = _dt.datetime.strptime(raw, fmt).replace(tzinfo=_dt.UTC)
        except ValueError:
            continue
        return int(dt.timestamp())
    raise ValueError(
        f"unparseable Argus timestamp {value!r} — expected ISO-8601 with Z "
        f"or offset, space-separated `YYYY-MM-DD HH:MM:SS`, "
        f"or date-only `YYYY-MM-DD`"
    )


def _empty_to_none(value: str | None) -> str | None:
    if value is None or value == "":
        return None
    return value


@dataclass
class ImportReport:
    total_rows: int = 0
    imported_new: int = 0
    updated: int = 0
    unchanged: int = 0
    # Natural-key collisions where a watchlist row already exists with
    # NO Argus metadata (operator-seeded: YAML seed or hand edit) and
    # the incoming Argus row would otherwise overwrite it. Operator
    # decision OVERRIDES Argus on conflict (G4): the operator's severity
    # and description are preserved, no Argus metadata is attached (so
    # the row keeps reading operator-seeded on later imports), and the
    # decline is surfaced here instead of silently counted as
    # imported_new. Re-reports every import until the operator resolves
    # the disagreement. See tests/test_diag_g4_severity_overwrite.py.
    operator_preserved: int = 0
    dropped_mac_range: int = 0
    dropped_severity_drop: int = 0
    dropped_geographic_filter: int = 0
    dropped_unknown_type: int = 0
    # Per-Argus-identifier_type tally behind ``dropped_unknown_type``.
    # The scalar counter alone cannot distinguish "43% of the corpus is
    # non-RF intelligence, as expected" from "Argus shipped a new BLE
    # type and we silently stopped matching it" -- see
    # NON_RF_IDENTIFIER_TYPES. Keyed by the raw (lowercased) Argus type.
    dropped_unknown_type_breakdown: Counter[str] = field(default_factory=Counter)
    dropped_low_confidence: int = 0
    # Argus emits some rows that the Lynceus canonicalizer collapses
    # to the same (pattern, pattern_type) natural key — e.g. the
    # ``mac_range`` legacy bare-prefix and CIDR shapes of the same
    # range, or ``ble_manufacturer_id`` leading-zero variants. The
    # first row wins; subsequent peers land here to avoid the
    # last-write-wins overwrite of ``watchlist_metadata`` (and the
    # downstream counter inflation it produced). See
    # docs/ARGUS_DEDUP_SHAPES.md for the bucket inventory. Also counts a row
    # whose pattern is already stored under another argus_record_id.
    dropped_peer_collision: int = 0
    # Argus occasionally repeats the same ``argus_record_id`` within
    # a single CSV with different metadata content (notably the
    # primary_registry vs crowdsourced OUI overlay). First occurrence
    # wins; later occurrences land here so the existing-md path does
    # not see a moving target and report rewrites as updates.
    dropped_in_import_dup: int = 0
    # v0.7.9 Touch 7. Argus emits OUI rows with identifier=00:00:00 as
    # a placeholder for vendor records where no real OUI is known
    # (notably the bundled snapshot's CCTV-vendor block). These rows
    # can never produce a meaningful match -- the rules.py reserved-
    # OUI guard already suppresses the match-time false positive, but
    # admitting the rows clutters the watchlist DB and inflates the
    # per-type counts the wizard reads. Skip them at import time and
    # let the operator see the drop in the run summary.
    dropped_placeholder_oui: int = 0
    #: Identifiers written as regexes into a column matched as a literal
    #: substring. Dropped, not imported-and-warned: a dormant row is only
    #: harmless while somebody reads the warnings, and this class shipped
    #: for months counted as live threat coverage.
    dropped_regex_shaped_needle: int = 0
    normalization_failed: int = 0
    ssid_exact_wildcard_warn: int = 0
    errors: int = 0
    error_log: list[str] = field(default_factory=list)
    dry_run: bool = False

    def render(self) -> str:
        prefix = "[DRY RUN] " if self.dry_run else ""
        lines = [
            f"{prefix}Total rows in CSV: {self.total_rows}",
            f"{prefix}Imported (new): {self.imported_new}",
            f"{prefix}Updated (existing): {self.updated}",
            f"{prefix}Unchanged (no field deltas): {self.unchanged}",
            f"{prefix}Operator-seeded preserved (Argus declined): "
            f"{self.operator_preserved}",
            f"{prefix}Dropped (mac_range): {self.dropped_mac_range}",
            f"{prefix}Dropped (severity_drop): {self.dropped_severity_drop}",
            f"{prefix}Dropped (geographic_filter): {self.dropped_geographic_filter}",
            f"{prefix}Dropped (unknown_type): {self.dropped_unknown_type}"
            f"{self._unknown_type_gloss()}",
            f"{prefix}Dropped (low_confidence): {self.dropped_low_confidence}",
            f"{prefix}Dropped (peer_collision): {self.dropped_peer_collision}",
            f"{prefix}Dropped (in_import_dup): {self.dropped_in_import_dup}",
            f"{prefix}Dropped (placeholder_oui): {self.dropped_placeholder_oui}",
            f"{prefix}Dropped (regex_shaped_needle): "
            f"{self.dropped_regex_shaped_needle}",
            f"{prefix}Dropped (normalization_failed): {self.normalization_failed}",
            f"{prefix}Warned (ssid_exact wildcard, imported anyway): "
            f"{self.ssid_exact_wildcard_warn}",
            f"{prefix}Errors: {self.errors}",
        ]
        if self.error_log:
            lines.append(f"{prefix}--- Error log ---")
            lines.extend(f"{prefix}  {msg}" for msg in self.error_log)
        total_dropped = (
            self.dropped_mac_range
            + self.dropped_severity_drop
            + self.dropped_geographic_filter
            + self.dropped_unknown_type
            + self.dropped_low_confidence
            + self.dropped_peer_collision
            + self.dropped_in_import_dup
            + self.dropped_placeholder_oui
            + self.dropped_regex_shaped_needle
            + self.normalization_failed
        )
        lines.append(
            f"{prefix}imported {self.imported_new} records, "
            f"updated {self.updated}, "
            f"operator-preserved {self.operator_preserved}, "
            f"dropped {total_dropped} "
            f"({self.dropped_mac_range} mac_range, "
            f"{self.dropped_geographic_filter} geographic_filter, "
            f"{self.dropped_severity_drop} severity_drop, "
            f"{self.dropped_unknown_type} unknown_type, "
            f"{self.dropped_low_confidence} low_confidence, "
            f"{self.dropped_peer_collision} peer_collision, "
            f"{self.dropped_in_import_dup} in_import_dup, "
            f"{self.dropped_placeholder_oui} placeholder_oui, "
            f"{self.normalization_failed} normalization_failed)"
        )
        return "\n".join(lines)

    def _unknown_type_gloss(self) -> str:
        """Inline explanation appended to the ``Dropped (unknown_type)`` line.

        Named "unknown_type" the counter reads as a fault. Almost always
        it is Argus's non-RF intelligence (hostnames, firmware strings,
        FCC codes) being correctly declined, so say so on the same line
        and name the top contributors. Unrecognized types are called out
        explicitly — that is the case that warrants a look.
        """
        if not self.dropped_unknown_type_breakdown:
            return ""
        top = ", ".join(
            f"{t} {n}" for t, n in self.dropped_unknown_type_breakdown.most_common(3)
        )
        # ASCII only: this line goes through print() to a Windows console
        # on dev hosts, where a non-cp1252 glyph renders as a replacement
        # character. The rest of render() is ASCII for the same reason.
        gloss = f" (no Lynceus matcher; top: {top}"
        unrecognized = self.unrecognized_dropped_types()
        if unrecognized:
            gloss += f"; UNRECOGNIZED: {', '.join(unrecognized)}"
        return gloss + ")"

    def unrecognized_dropped_types(self) -> list[str]:
        """Dropped Argus types that are NOT known-non-RF, sorted by count.

        These are the ones worth an operator's attention: an Argus
        release that adds an RF-observable identifier type Lynceus has
        no matcher for lands here. An empty list means every dropped
        row was dropped for a documented, expected reason.
        """
        return [
            t
            for t, _ in self.dropped_unknown_type_breakdown.most_common()
            if t not in NON_RF_IDENTIFIER_TYPES
        ]

    def log_unknown_type_summary(self) -> None:
        """Emit the aggregate for rows dropped as ``unknown_type``.

        One INFO line for the expected non-RF split, plus a WARNING
        naming any type that is neither mapped nor known-non-RF —
        the signal that a matcher may be missing. Call once per import,
        after the classification pass.
        """
        if not self.dropped_unknown_type_breakdown:
            return
        summary = ", ".join(
            f"{t}={n}" for t, n in self.dropped_unknown_type_breakdown.most_common()
        )
        logger.info(
            "argus import: dropped %d rows with no Lynceus matcher "
            "(not observable over passive RF): %s",
            self.dropped_unknown_type,
            summary,
        )
        unrecognized = self.unrecognized_dropped_types()
        if unrecognized:
            logger.warning(
                "argus import: %d Argus identifier type(s) are neither mapped "
                "nor recorded as non-RF: %s. If any of these ARE observable "
                "over the air, Lynceus is silently not matching them — add a "
                "matcher to IDENTIFIER_TYPE_MAP, or record them in "
                "NON_RF_IDENTIFIER_TYPES to acknowledge the drop.",
                len(unrecognized),
                ", ".join(
                    f"{t}={self.dropped_unknown_type_breakdown[t]}"
                    for t in unrecognized
                ),
            )

    def wrote_any(self) -> bool:
        """True when at least one row produced a watchlist write or no-op
        confirmation (new insert, update, or unchanged re-import).

        ``operator_preserved`` is DELIBERATELY excluded: a preserved
        operator-seeded collision (G4) writes nothing — the operator row
        is left untouched and no Argus metadata is attached — so counting
        it as "written" would let a conflict mask a total write failure.
        """
        return (self.imported_new + self.updated + self.unchanged) > 0

    def is_total_failure(self) -> bool:
        """True when the import WHOLLY failed: at least one row errored and
        not a single row wrote.

        Keys on ``errors`` (per-row classification / DB-write failures)
        ONLY. ``operator_preserved`` collisions are intentional declines,
        not errors, and never trip this — a conflict-only import
        (``operator_preserved`` > 0, ``errors`` == 0) is not a failure.
        A total failure must exit non-zero and skip the ``import_runs``
        freshness row so a wholly-failed import is not indistinguishable
        from a clean one. See
        tests/test_diag_g5_exit_freshness_on_total_failure.py.
        """
        return self.errors > 0 and not self.wrote_any()


def _validate_header(header: list[str]) -> None:
    if header == EXPECTED_HEADER:
        return
    missing = [c for c in EXPECTED_HEADER if c not in header]
    extra = [c for c in header if c not in EXPECTED_HEADER]
    issues = []
    if missing:
        issues.append(f"missing column(s): {missing}")
    if extra:
        issues.append(f"unexpected column(s): {extra}")
    if not missing and not extra:
        issues.append(f"columns out of order: got {header}, expected {EXPECTED_HEADER}")
    raise ValueError("argus CSV header invalid: " + "; ".join(issues))


def parse_argus_meta(path: str) -> dict[str, str | int | None]:
    """Parse the ``# meta:`` comment line that prefixes every Argus CSV.

    Returns a dict with shape::

        {
            "exported_at": <int Unix seconds> | None,
            "record_count": <int> | None,
            "schema_version": <str> | None,
            "confidence_threshold": <int> | None,
        }

    All keys are always present in the returned dict; missing /
    unparseable values land as None. The two callers (the importer's
    ``record_import_run`` write, the eventual UI/log render) read by
    key without presence checks.

    Tolerant of upstream contract changes — Argus may add new
    ``key=value`` pairs to the meta line over time and missing keys
    must NOT crash the importer. A line that does not start with
    ``# meta:`` is a hard error (raised by ``parse_argus_csv``'s
    prefix validation, not here), but the body content is parsed
    on a best-effort basis.

    The canonical shape today is::

        # meta: schema_version=8, exported_at=2026-05-07T20:17:59Z, \\
                record_count=63, confidence_threshold=0

    Re-opens the file (vs. threading meta through parse_argus_csv)
    so the staleness signal stays a small additive helper rather
    than a contract change to the existing parser API.
    """
    out: dict[str, str | int | None] = {
        "exported_at": None,
        "record_count": None,
        "schema_version": None,
        "confidence_threshold": None,
    }
    with open(path, encoding="utf-8", newline="") as f:
        first = f.readline()
    if not first.startswith("# meta:"):
        return out  # parse_argus_csv's prefix check is the gate; we no-op
    body = first[len("# meta:"):].strip()
    if not body:
        return out
    for entry in body.split(","):
        if "=" not in entry:
            continue
        key, _, raw = entry.partition("=")
        key = key.strip()
        raw = raw.strip()
        if key == "exported_at":
            if raw:
                try:
                    out["exported_at"] = _parse_date(raw)
                except ValueError:
                    # Malformed timestamp → leave as None. Per-field
                    # tolerance: a bad exported_at must not lose the
                    # other meta values we did parse, and the staleness
                    # layer treats None as "no Argus-side freshness
                    # signal" and falls back to imported_at.
                    pass
        elif key == "record_count":
            try:
                out["record_count"] = int(raw)
            except ValueError:
                pass
        elif key == "schema_version":
            out["schema_version"] = raw or None
        elif key == "confidence_threshold":
            try:
                out["confidence_threshold"] = int(raw)
            except ValueError:
                pass
    return out


def _check_argus_schema_version(
    schema_version: object,
    overrides: OverrideConfig,
) -> None:
    """Warn on unknown `# meta: schema_version=N` values; never abort.

    Defensive ingress hygiene per the Argus engineer §F.2 — the
    consumer accepts both "25" (pre-Phase-1 regen anchor) and "26"
    (v1.4.1 cutover) during the transition window, with the accept-
    list operator-tunable via severity_overrides.yaml. Behavior:

      - accept_list is None / empty list: skip the check (operator
        opt-out). No log.
      - schema_version absent or None: skip silently. Older exports
        with `# meta: argus_export v3 (CP11)` shape have no
        schema_version key; warning here would be noisy regress for
        archived-export imports.
      - present and in accept_list: silent acceptance.
      - present and NOT in accept_list: WARN-don't-abort, surface
        the configured accept-list and the override key for tuning.
    """
    accept_list = overrides.argus_schema_version_accept_list
    if not accept_list:
        return
    if schema_version is None or schema_version == "":
        return
    if str(schema_version) in accept_list:
        return
    logger.warning(
        "argus import: unknown # meta: schema_version=%r (accept-list: %s). "
        "Importing anyway; tune argus_schema_version_accept_list in "
        "severity_overrides.yaml to silence.",
        schema_version,
        accept_list,
    )


def parse_argus_csv(path: str) -> list[dict[str, str]]:
    """Read an Argus CSV. Skips the leading ``# meta:`` comment line, validates
    the header, and returns rows as dicts keyed by Argus column name.

    The ``# meta:`` line's body is parsed separately by
    ``parse_argus_meta(path)`` — kept as two small functions rather
    than one merged API so existing callers (every test in
    test_import_argus.py) continue to receive a plain ``list[dict]``
    unchanged.
    """
    with open(path, encoding="utf-8", newline="") as f:
        first = f.readline()
        if not first.startswith("# meta:"):
            raise ValueError(
                f"argus CSV {path}: expected first line to start with '# meta:', got {first!r}"
            )
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration as exc:
            raise ValueError(f"argus CSV {path}: missing header row") from exc
        _validate_header(header)
        rows: list[dict[str, str]] = []
        for raw_row in reader:
            if len(raw_row) != len(EXPECTED_HEADER):
                raise ValueError(
                    f"argus CSV row has {len(raw_row)} columns, expected "
                    f"{len(EXPECTED_HEADER)}: {raw_row!r}"
                )
            rows.append(dict(zip(EXPECTED_HEADER, raw_row, strict=True)))
        return rows


def _build_metadata_fields(row: dict[str, str], confidence: int | None) -> dict[str, Any]:
    return {
        "argus_record_id": row["argus_record_id"],
        "device_category": _empty_to_none(row["device_category"]),
        "vendor": _empty_to_none(row["manufacturer"]),
        "source": _empty_to_none(row["source_type"]),
        "source_url": _empty_to_none(row["source_url"]),
        "source_excerpt": _empty_to_none(row["source_excerpt"]),
        "geographic_scope": _empty_to_none(row["geographic_scope"]),
        "notes": _empty_to_none(row["notes"]),
        "confidence": confidence,
        "first_seen": _parse_date(row["first_seen"]),
        "last_verified": _parse_date(row["last_verified"]),
    }


def _watchlist_row_for(db: Database, watchlist_id: int) -> dict | None:
    row = db._conn.execute(
        "SELECT id, pattern, pattern_type, severity, description FROM watchlist WHERE id = ?",
        (watchlist_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def _watchlist_row_by_natural_key(db: Database, pattern: str, pattern_type: str) -> dict | None:
    row = db._conn.execute(
        "SELECT id, pattern, pattern_type, severity, description "
        "FROM watchlist WHERE pattern = ? AND pattern_type = ? LIMIT 1",
        (pattern, pattern_type),
    ).fetchone()
    return dict(row) if row is not None else None


def _save_metadata(conn: sqlite3.Connection, watchlist_id: int, fields: dict[str, Any]) -> None:
    """Insert or update one row's Argus metadata on the caller's connection.

    For use inside ``db.unit()``, so the metadata and its watchlist row are
    saved together or not at all. ``Database.upsert_metadata`` cannot be used
    there: it commits by itself, and ``unit()`` refuses that.

    ``fields`` comes from ``_build_metadata_fields``, so the column names are
    fixed in code and safe to put in the SQL. On an update ``created_at`` keeps
    its value.
    """
    now = int(time.time())
    cols = ["watchlist_id", *fields, "created_at", "updated_at"]
    updates = ", ".join(f"{c} = excluded.{c}" for c in [*fields, "updated_at"])
    conn.execute(
        f"INSERT INTO watchlist_metadata({', '.join(cols)}) "
        f"VALUES ({', '.join('?' for _ in cols)}) "
        f"ON CONFLICT(watchlist_id) DO UPDATE SET {updates}",
        (watchlist_id, *fields.values(), now, now),
    )


def _warn_operator_preserved(candidate: _Candidate, operator_wl: dict) -> None:
    """Surface an operator-seeded natural-key collision (G4).

    The operator placed this watchlist row (YAML seed / hand edit) and
    it carries no Argus metadata; an incoming Argus row collides on the
    natural key. Operator decision OVERRIDES Argus, so the importer
    keeps the operator's severity + description, attaches no metadata,
    and emits this WARNING naming the kept vs declined severity. Fires
    on every preserved collision (including when the severities happen
    to agree) so the operator always sees that Argus was declined on
    their row — killing the silent-overwrite the pre-fix path produced.
    """
    logger.warning(
        "argus import: operator-seeded %s %s: kept operator severity %r, "
        "declined Argus severity %r (argus_record_id=%s). The operator "
        "row OVERRIDES Argus on conflict; its severity and description "
        "are preserved and no Argus metadata is attached. This re-reports "
        "every import until the operator resolves the disagreement.",
        operator_wl["pattern_type"],
        operator_wl["pattern"],
        operator_wl["severity"],
        candidate.severity,
        candidate.argus_id,
    )


def _other_record(md: dict | sqlite3.Row | None, argus_id: str) -> str | None:
    """The other argus_record_id a row's metadata ``md`` holds, or None.

    None also for the operator's rows: no metadata, or the seeder's made-up
    ``yaml-`` id.
    """
    if md is None:
        return None
    stored = md["argus_record_id"]
    # str(): a YAML seed file can store an id that is not text.
    if stored == argus_id or str(stored).startswith("yaml-"):
        return None
    return stored


def _warn_pattern_taken(candidate: _Candidate, stored_wl: dict, stored_id: str) -> None:
    logger.warning(
        "argus import: %s %r: a row with another argus_record_id has this pattern "
        "(stored argus_record_id=%r, severity %r). This record (argus_record_id=%r, "
        "severity %r) was not stored; the stored row is unchanged.",
        stored_wl["pattern_type"],
        stored_wl["pattern"],
        stored_id,
        stored_wl["severity"],
        candidate.argus_id,
        candidate.severity,
    )


@dataclass
class _Candidate:
    """A CSV row that has passed all per-row validation gates and is
    ready for pre-pass selection + DB-write. Built by ``_classify_row``
    in the first pass through the CSV; consumed by ``_select_winners``
    (for tiebreak adjudication) and by the main DB-write loop in
    ``import_csv``.

    ``csv_index`` is the 0-based position in the parsed CSV — used for
    deterministic tiebreaking when severity AND confidence are tied
    (first-in-CSV-order wins).
    """

    csv_index: int
    argus_id: str
    pattern: str
    pattern_type: str
    severity: str
    confidence: int | None
    description: str | None
    new_metadata: dict
    mac_range_prefix: str | None
    mac_range_prefix_length: int | None


def _severity_rank(severity: str) -> int:
    """Return the tiebreak rank for a resolved severity. Higher wins.

    Used only by ``_select_winners`` for the per-Argus-record dedup
    tiebreak; the surrounding ``VALID_SEVERITIES`` validation
    allow-list remains the authority on which severity strings are
    legal at write time. ``KeyError`` on an unexpected value would
    indicate a contract bug between ``resolve_severity`` (the
    producer) and this helper, not an operator-visible condition.
    """
    return _SEVERITY_RANK[severity]


def _classify_row(
    csv_index: int,
    row: dict[str, str],
    overrides: OverrideConfig,
    min_confidence: int | None,
    report: ImportReport,
) -> _Candidate | None:
    """First-pass per-row validation + canonicalization.

    Runs every existing validation gate (unknown_type, geographic
    filter, --min-confidence, severity_drop, normalization_failed,
    empty argus_record_id / identifier) and increments the matching
    ``report.dropped_*`` / ``report.normalization_failed`` /
    ``report.errors`` counter when a gate fires; in those cases
    returns ``None``. Otherwise returns a ``_Candidate`` carrying the
    canonicalized pattern, resolved severity, and built metadata
    fields — ready for the pre-pass selection in ``_select_winners``
    and the DB-write loop in ``import_csv``.

    Extracted from the per-row body of ``import_csv`` so the pre-pass
    can adjudicate among admitted candidates without re-running the
    validation gates (and without duplicating the canonicalization
    logic).
    """
    try:
        argus_id = row["argus_record_id"]
        if not argus_id:
            raise ValueError("row is missing argus_record_id")

        # Argus may emit identifier_type in any case (e.g. BLE_SERVICE).
        # Allowlist keys are lowercase; normalize before the lookup so
        # uppercase rows aren't silently swallowed as dropped_unknown_type.
        argus_type = (row["identifier_type"] or "").strip().lower()
        if argus_type not in IDENTIFIER_TYPE_MAP:
            report.dropped_unknown_type += 1
            report.dropped_unknown_type_breakdown[argus_type] += 1
            # Log level splits on whether the type is ACCOUNTED FOR.
            #
            # A novel type still gets its per-row INFO line with the raw
            # (case-preserved) CSV value, because that line is how an
            # operator traces "why did my import shrink after an Argus
            # push?" back to the source row with grep.
            #
            # A type we have already recorded as non-RF-observable does
            # not: the bundled snapshot has 17,952 of those, and one INFO
            # line each buried the peer_collision / in_import_dup lines
            # that do need reading -- every week, under
            # lynceus-refresh.timer. Those collapse into the single
            # aggregate from log_unknown_type_summary().
            log = logger.debug if argus_type in NON_RF_IDENTIFIER_TYPES else logger.info
            log(
                "argus import: skipping row argus_record_id=%s "
                "identifier_type=%r reason=%s",
                argus_id,
                row["identifier_type"],
                "unknown_identifier_type",
            )
            return None
        pattern_type = IDENTIFIER_TYPE_MAP[argus_type]

        scope = _empty_to_none(row["geographic_scope"])
        if not _passes_geographic_filter(scope, overrides.geographic_filter):
            report.dropped_geographic_filter += 1
            return None

        # Argus treats confidence as nullable: as of schema_version 33,
        # 185 of 43116 exported rows carry no score, across every
        # source_type including primary_registry. Rejecting those threw
        # away registry-grade records -- Bluetooth SIG assigned-numbers
        # entries among them -- over a field whose only uses are an
        # OPTIONAL severity downgrade and an operator-set floor. An
        # unscored row is not a zero-confidence row, so it is carried
        # through as None rather than defaulted to a number that would
        # silently downgrade it.
        conf_str = row["confidence"]
        confidence: int | None
        if conf_str is None or conf_str == "":
            confidence = None
        else:
            try:
                confidence = int(conf_str)
            except ValueError as exc:
                raise ValueError(f"confidence must be int, got {conf_str!r}") from exc

        # Hard skip for --min-confidence. Distinct from
        # overrides.confidence_downgrade_threshold, which downgrades
        # severity but still imports the row. An unscored row cannot be
        # shown to clear an explicit operator floor, so it is dropped
        # when one is set -- and only then.
        if min_confidence is not None and confidence is None:
            report.dropped_low_confidence += 1
            logger.info(
                "row argus_record_id=%r: skipped (no confidence score, --min-confidence=%d set)",
                argus_id,
                min_confidence,
            )
            return None
        if min_confidence is not None and confidence < min_confidence:
            report.dropped_low_confidence += 1
            logger.info(
                "row argus_record_id=%r: skipped "
                "(confidence=%d below --min-confidence=%d)",
                argus_id,
                confidence,
                min_confidence,
            )
            return None

        severity = resolve_severity(
            manufacturer=_empty_to_none(row["manufacturer"]),
            device_category=_empty_to_none(row["device_category"]),
            confidence=confidence,
            overrides=overrides,
        )
        if severity == "drop":
            report.dropped_severity_drop += 1
            return None

        raw_pattern = row["identifier"]
        if not raw_pattern:
            raise ValueError("identifier is empty")
        # Argus-side data quality check for ssid_exact: a literal `*`
        # in an exact-typed identifier almost certainly indicates
        # upstream miscategorization (the row was meant as
        # ssid_pattern). Import anyway — the literal `*` never
        # matches a real WiFi observation, so the row sits dormant
        # until Argus fixes the typing — and warn loudly so the
        # operator (and the next Argus refresh diff) sees it.
        # ⛔ A needle for a LITERAL matcher must be literal, or the row lands,
        # is graded LIVE by /watchlist and /healthz.json, and can never fire.
        # 32 bundled rows shipped this way -- the whole drone fleet, the
        # forensic-extraction tools and the in-vehicle routers -- cut as Python
        # regexes into columns matched with `LIKE '%' || pattern || '%'`, so
        # `dji[-_].+` required an SSID literally containing `dji[-_].+`.
        # Measured: `DJI-Phantom4`, `DJI_Mavic`, `Phantom-3` and `MP70_a1b2`
        # all returned None through the real matcher, with zero import
        # warnings and no log line at any level.
        #
        # ⭐ Same CLASS as Finding 37 (221 bundled OUI rows that could never
        # fire). The guard added then was keyed to the OUI column, so it
        # reported on the OUI column. This one is keyed on the property --
        # a literal matcher needs a literal needle -- and derives its universe
        # from Database.SUBSTRING_PATTERN_TYPES, so a third substring-matched
        # column added later is covered without anyone widening a list.
        #
        # ⚠️ DROP rather than import-and-warn, unlike the `*` case below. A
        # dormant row is only harmless while somebody is reading the warnings;
        # this class shipped for months with the row counted as live threat
        # coverage, which is the lie the drop exists to stop.
        if pattern_type in Database.SUBSTRING_PATTERN_TYPES and _REGEX_SHAPED.search(
            raw_pattern
        ):
            report.dropped_regex_shaped_needle += 1
            logger.warning(
                "argus import: %s identifier %r contains regex metacharacters, "
                "but %s is matched as a LITERAL case-insensitive substring — "
                "the row could never match anything, so it is DROPPED rather "
                "than counted as live coverage. Re-cut it upstream as a literal "
                "stem. argus_record_id=%s",
                argus_type,
                raw_pattern,
                pattern_type,
                argus_id,
            )
            return None
        if argus_type == "ssid_exact" and "*" in raw_pattern:
            report.ssid_exact_wildcard_warn += 1
            logger.warning(
                "argus import: ssid_exact identifier %r contains '*' — "
                "likely Argus-side miscategorization (should be "
                "ssid_pattern). Importing as ssid anyway; the literal "
                "'*' will never match real WiFi observations. "
                "argus_record_id=%s",
                raw_pattern,
                argus_id,
            )
        # Normalize at write time (L-RULES-1). The poller normalizes its
        # observation MAC/UUID before the equality lookup against the
        # watchlist table; a row stored in non-canonical form silently
        # never matches and the alert loses its Argus metadata link.
        #
        # mac_range parses through a structured (prefix, length) pair
        # rather than a single canonical string, so it takes a
        # distinct path: parse_mac_range_pattern() validates and
        # extracts the nibble metadata, and canonicalize_mac_range_pattern()
        # re-renders to CIDR form for the watchlist.pattern column.
        # Legacy bare-prefix shapes ('aa:bb:cc:d', 'aa:bb:cc:dd:e')
        # are accepted dual-shape per the Argus-engineer handoff and
        # logged so operators can watch the legacy count drop to zero
        # once Argus canonicalizes upstream.
        mac_range_prefix: str | None = None
        mac_range_prefix_length: int | None = None
        if pattern_type == "mac_range":
            try:
                mac_range_prefix, mac_range_prefix_length = parse_mac_range_pattern(
                    raw_pattern
                )
            except ValueError as exc:
                report.normalization_failed += 1
                logger.warning(
                    "row argus_record_id=%r: rejected for normalization: %s",
                    argus_id,
                    exc,
                )
                return None
            pattern = canonicalize_mac_range_pattern(
                mac_range_prefix, mac_range_prefix_length
            )
            if "/" not in raw_pattern:
                logger.info(
                    "argus import: mac_range legacy bare-prefix %r "
                    "canonicalized to %r argus_record_id=%s",
                    raw_pattern,
                    pattern,
                    argus_id,
                )
        else:
            try:
                pattern = normalize_pattern(pattern_type, raw_pattern)
            except ValueError as exc:
                report.normalization_failed += 1
                logger.warning(
                    "row argus_record_id=%r: rejected for normalization: %s",
                    argus_id,
                    exc,
                )
                return None

        # Placeholder-OUI skip (v0.7.9 Touch 7). Argus emits
        # identifier=00:00:00 + identifier_type=oui for vendor rows
        # where no real OUI is known upstream. Admitting them adds
        # nothing the rules engine can match against -- any Kismet
        # observation with a 00:00:00 source MAC is filtered by
        # rules.py's reserved-OUI guard regardless of the watchlist
        # contents. Skip at import to keep the table clean and
        # surface the count in the run summary. INFO-level log per
        # row so operators can audit. Belt and suspenders with
        # rules.py:_is_reserved_oui_mac (which defends regardless of
        # importer behavior, including operator-injected rows).
        #
        # ⛔ This comment used to say "~40 rows in the bundled
        # default_watchlist.csv, all CCTV vendors". Measured
        # 2026-08-15 on the shipped snapshot (schema_version=31,
        # exported 2026-06-03, locally re-cut 2026-08-22): across all 41,518 rows,
        # `identifier == '00:00:00'` appears **ZERO** times, so this
        # branch drops nothing from the bundled data and
        # `dropped_placeholder_oui` is always 0 for it. The claim was
        # presumably true when written and the snapshot has been
        # re-exported since. It had also been copied verbatim into
        # `db.py`'s new write-time refusal, which is how a wrong
        # number survives a reader who checks only one of the files.
        #
        # ⚠️ The branch stays -- an operator-supplied CSV can still
        # carry placeholder rows. But it is NOT the reason the
        # eval-time guard is needed. That reason is the 221 of 444
        # bundled `oui` rows on LOCALLY-ADMINISTERED prefixes, which
        # this filter does not match and which therefore DO land and
        # can never fire. See docs/AUDIT_REGISTER.md, Finding 37.
        if pattern_type == "oui" and pattern == "00:00:00":
            report.dropped_placeholder_oui += 1
            logger.info(
                "argus import: skipping placeholder OUI row "
                "(pattern=00:00:00 identifier_type=oui) "
                "argus_record_id=%s -- upstream uses 00:00:00 when no "
                "real OUI is known; row would never produce a "
                "meaningful match",
                argus_id,
            )
            return None
        description = _empty_to_none(row["description"])
        new_metadata = _build_metadata_fields(row, confidence)

        return _Candidate(
            csv_index=csv_index,
            argus_id=argus_id,
            pattern=pattern,
            pattern_type=pattern_type,
            severity=severity,
            confidence=confidence,
            description=description,
            new_metadata=new_metadata,
            mac_range_prefix=mac_range_prefix,
            mac_range_prefix_length=mac_range_prefix_length,
        )
    except Exception as exc:
        report.errors += 1
        report.error_log.append(
            f"row argus_record_id={row.get('argus_record_id', '?')!r}: {exc}"
        )
        return None


def _select_winners(
    candidates: list[_Candidate], report: ImportReport
) -> list[_Candidate]:
    """Two-phase pre-pass selection: highest-severity-wins per
    ``argus_record_id`` (Bucket B), then per canonical
    ``(pattern, pattern_type)`` (Bucket A).

    Tiebreak chain (each tier breaks ties from the previous):
    1. highest severity (``_severity_rank``: high > med > low)
    2. highest confidence
    3. earliest CSV order (lowest ``csv_index``)

    Returns survivors in original CSV order so the downstream
    DB-write loop sees rows in the order Argus emitted them.
    Increments ``report.dropped_in_import_dup`` for Phase A losers
    and ``report.dropped_peer_collision`` for Phase B losers. Both
    counters represent the same conceptual buckets as the pre-hotfix
    in-loop gates; only the WINNER selection criterion changes — the
    TOTAL count of losers per CSV is unchanged.

    The pre-pass operates only on candidates that passed
    ``_classify_row`` — those already-failed rows incremented their
    own ``dropped_*`` counter and never reach this stage.
    """
    if not candidates:
        return []

    def _tiebreak_key(c: _Candidate) -> tuple[int, int, int]:
        # max() picks the candidate with the highest tuple. Negate
        # csv_index so that, within ties on severity AND confidence,
        # the EARLIER row (lower csv_index) wins.
        # Unscored sorts below every real score (Argus range is 0-100),
        # so an unscored row never outranks a scored one on a tie.
        conf = -1 if c.confidence is None else c.confidence
        return (_severity_rank(c.severity), conf, -c.csv_index)

    # Phase A — group by argus_record_id; highest-sev-wins per group.
    by_argus: dict[str, list[_Candidate]] = {}
    for c in candidates:
        by_argus.setdefault(c.argus_id, []).append(c)
    phase_a_winner_indices: set[int] = set()
    for members in by_argus.values():
        if len(members) == 1:
            phase_a_winner_indices.add(members[0].csv_index)
            continue
        winner = max(members, key=_tiebreak_key)
        phase_a_winner_indices.add(winner.csv_index)
        for m in members:
            if m.csv_index != winner.csv_index:
                report.dropped_in_import_dup += 1
                logger.info(
                    "argus import: skipping row argus_record_id=%s "
                    "reason=in_import_dup (lost tiebreak to "
                    "csv_index=%d sev=%s conf=%d)",
                    m.argus_id,
                    winner.csv_index,
                    winner.severity,
                    winner.confidence,
                )

    phase_a_survivors = [c for c in candidates if c.csv_index in phase_a_winner_indices]

    # Phase B — group by canonical (pattern, pattern_type);
    # highest-sev-wins per natural-key.
    by_natural_key: dict[tuple[str, str], list[_Candidate]] = {}
    for c in phase_a_survivors:
        by_natural_key.setdefault((c.pattern, c.pattern_type), []).append(c)
    phase_b_winner_indices: set[int] = set()
    for key, members in by_natural_key.items():
        if len(members) == 1:
            phase_b_winner_indices.add(members[0].csv_index)
            continue
        winner = max(members, key=_tiebreak_key)
        phase_b_winner_indices.add(winner.csv_index)
        pattern, pattern_type = key
        for m in members:
            if m.csv_index != winner.csv_index:
                report.dropped_peer_collision += 1
                logger.info(
                    "argus import: skipping row argus_record_id=%s "
                    "reason=peer_collision pattern=%r pattern_type=%s "
                    "(lost tiebreak to argus_record_id=%s sev=%s "
                    "conf=%d)",
                    m.argus_id,
                    pattern,
                    pattern_type,
                    winner.argus_id,
                    winner.severity,
                    winner.confidence,
                )

    return [c for c in phase_a_survivors if c.csv_index in phase_b_winner_indices]


def import_csv(
    db: Database,
    csv_path: str,
    overrides: OverrideConfig,
    *,
    dry_run: bool = False,
    min_confidence: int | None = None,
    source: str | None = None,
) -> ImportReport:
    """Parse + import an Argus CSV. Writes one ``import_runs`` row on
    success (non-dry-run only), keyed by the CSV's ``# meta:`` line's
    ``exported_at`` for the staleness signal at /settings and the
    poller's startup log line.

    ``source`` is a free-form forensic string identifying the import's
    origin — absolute path for ``--input``, ``owner/repo@ref`` for
    ``--from-github``. None for callers that don't propagate it
    (existing tests); persisted verbatim, no normalization.
    """
    rows = parse_argus_csv(csv_path)
    meta = parse_argus_meta(csv_path)
    _check_argus_schema_version(meta.get("schema_version"), overrides)
    report = ImportReport(total_rows=len(rows), dry_run=dry_run)

    # Pass 1 — per-row validation + canonicalization. Rows that fail
    # any gate increment their respective ``dropped_*`` /
    # ``normalization_failed`` / ``errors`` counter inside
    # ``_classify_row`` and return None; everything that survives
    # lands in ``candidates`` as a ``_Candidate`` ready for the
    # pre-pass.
    candidates: list[_Candidate] = []
    for csv_index, row in enumerate(rows):
        c = _classify_row(csv_index, row, overrides, min_confidence, report)
        if c is not None:
            candidates.append(c)

    # One aggregate line for the unknown_type drops, replacing the
    # per-row INFO that used to run to five figures on the bundled CSV.
    report.log_unknown_type_summary()

    # Pass 2 — pre-pass selection. Two phases of highest-severity-wins
    # tiebreak: first by ``argus_record_id`` (Bucket B), then by
    # canonical natural-key ``(pattern, pattern_type)`` (Bucket A).
    # Losers increment ``dropped_in_import_dup`` and
    # ``dropped_peer_collision`` respectively. See ``_select_winners``
    # for the tiebreak chain and the per-bucket policy rationale; the
    # in-loop set-based gate and the cross-row ``get_metadata_by_
    # watchlist_id`` check the v0.6.0 rework originally used were
    # implicit first-wins. The pre-pass replaces both at intra-CSV
    # scope with an explicit, principled selection so operator-
    # visible severity is not silently downgraded by Argus emission
    # order (the Flock alpr/gunshot_detect case).
    survivors = _select_winners(candidates, report)

    # Pass 3 — DB writes, one per survivor. The within-import-dup and
    # peer-collide gates are GONE from this loop — the pre-pass
    # already filtered candidates down to the per-CSV winners; the
    # main loop only adjudicates between "first import" and "re-import
    # of same content" via the existing argus_record_id DB lookup.
    for c in survivors:
        try:
            existing_md = db.get_metadata_by_argus_record_id(c.argus_id)

            # Operator-seeded collision (G4): Argus has no metadata for
            # this argus_record_id, yet a watchlist row already exists at
            # the natural key. That row was placed by the operator (YAML
            # seed / hand edit), not a prior Argus import. Operator
            # decision OVERRIDES Argus, so we preserve it COMPLETELY —
            # no severity/description overwrite, no metadata attach.
            #
            # existing_md-is-None does not by itself mean the operator's: a row
            # stored under ANOTHER argus_record_id reads the same. _other_record
            # below tells those apart from the operator's rows.
            operator_wl = (
                _watchlist_row_by_natural_key(db, c.pattern, c.pattern_type)
                if existing_md is None
                else None
            )
            if operator_wl is not None and db.get_metadata_by_argus_record_id(c.argus_id):
                # Another program saved the row and its metadata between the
                # two reads above. Leave both as they are.
                report.unchanged += 1
                continue
            other_id = (
                _other_record(db.get_metadata_by_watchlist_id(operator_wl["id"]), c.argus_id)
                if operator_wl is not None
                else None
            )
            if other_id is not None:
                report.dropped_peer_collision += 1
                _warn_pattern_taken(c, operator_wl, other_id)
                continue
            existing_wl = (
                _watchlist_row_for(db, existing_md["watchlist_id"])
                if existing_md is not None
                else None
            )

            wl_changed = existing_wl is not None and (
                existing_wl["severity"] != c.severity
                or (existing_wl["description"] or None) != (c.description or None)
            )
            md_changed = existing_md is None or any(
                existing_md.get(k) != v for k, v in c.new_metadata.items()
            )

            if dry_run:
                if operator_wl is not None:
                    report.operator_preserved += 1
                    _warn_operator_preserved(c, operator_wl)
                elif existing_md is None:
                    report.imported_new += 1
                elif wl_changed or md_changed:
                    report.updated += 1
                else:
                    report.unchanged += 1
                continue

            if operator_wl is not None:
                # Preserve the operator row untouched. CRITICAL: do NOT
                # save metadata here — attaching metadata keyed by
                # c.argus_id would make existing_md non-None on the next
                # import, flipping this row out of the operator-seeded
                # branch and silently re-enabling the overwrite. Leave it
                # metadata-free so it keeps reading operator-seeded.
                report.operator_preserved += 1
                _warn_operator_preserved(c, operator_wl)
            elif existing_md is None:
                # Argus side has no record for this argus_record_id and
                # no operator row holds the natural key: insert a new
                # watchlist row and attach its Argus metadata. Both go in
                # one unit: a watchlist row saved without its metadata
                # would read as operator-seeded on every later import.
                with db.unit() as conn:
                    watchlist_id, inserted = insert_watchlist_if_absent(
                        conn,
                        (
                            c.pattern,
                            c.pattern_type,
                            c.severity,
                            c.description,
                            c.mac_range_prefix,
                            c.mac_range_prefix_length,
                        ),
                    )
                    if inserted:
                        _save_metadata(conn, watchlist_id, c.new_metadata)
                    else:
                        # Added since the lookups above.
                        added_wl = _watchlist_row_for(db, watchlist_id)
                        added_md = conn.execute(
                            "SELECT argus_record_id FROM watchlist_metadata "
                            "WHERE watchlist_id = ?",
                            (watchlist_id,),
                        ).fetchone()
                        other_id = _other_record(added_md, c.argus_id)
                if inserted:
                    report.imported_new += 1
                elif other_id is not None:
                    report.dropped_peer_collision += 1
                    _warn_pattern_taken(c, added_wl, other_id)
                elif added_md is not None and added_md["argus_record_id"] == c.argus_id:
                    # Another import just stored it.
                    report.unchanged += 1
                else:
                    report.operator_preserved += 1
                    _warn_operator_preserved(c, added_wl)
            else:
                watchlist_id = int(existing_md["watchlist_id"])
                if wl_changed or md_changed:
                    with db.unit() as conn:
                        if wl_changed:
                            conn.execute(
                                "UPDATE watchlist SET severity = ?, description = ? WHERE id = ?",
                                (c.severity, c.description, watchlist_id),
                            )
                        if md_changed:
                            _save_metadata(conn, watchlist_id, c.new_metadata)
                    report.updated += 1
                else:
                    report.unchanged += 1
        except Exception as exc:
            report.errors += 1
            report.error_log.append(
                f"row argus_record_id={c.argus_id!r}: {exc}"
            )

    if not dry_run and report.is_total_failure():
        # G5: every row failed (errors > 0, nothing written). Do NOT
        # record an import_runs freshness row — the staleness signal must
        # stay at the last GOOD import rather than falsely reporting this
        # wholly-failed run as a recent refresh. main() returns non-zero
        # for the same condition; the two together stop a totally-failed
        # import from looking identical to a clean one. operator_preserved
        # collisions (G4) are intentional declines, not errors, so a
        # conflict-only import never reaches here. See
        # tests/test_diag_g5_exit_freshness_on_total_failure.py.
        logger.error(
            "argus import: every row failed (%d error(s), 0 written) — "
            "NOT recording an import_runs freshness row; the staleness "
            "signal stays at the last good import. See the error log above.",
            report.errors,
        )
    elif not dry_run:
        # Record this import_run for the freshness signal at /settings
        # and the poller's startup log. --dry-run wrote nothing to
        # watchlist/watchlist_metadata, so it must not write to
        # import_runs either — otherwise the staleness card would
        # claim a recent refresh that never landed. A PARTIAL import
        # (some rows wrote, some errored) DOES record: data changed, so
        # the freshness signal is legitimate; the non-zero exit from
        # main() is what surfaces the errors to cron.
        #
        # exported_at falls through as None for malformed / missing
        # meta lines (parse_argus_meta is tolerant); record_count
        # comes from the meta line, NOT report.total_rows — the meta
        # value is the Argus-side canonical count, distinct from
        # rows-that-survived-filters which is on stdout via
        # report.render(). Failure to record the run must not crash
        # the importer — the watchlist write already succeeded and
        # the staleness signal is observability-only.
        try:
            exported_at_value = meta.get("exported_at")
            record_count_value = meta.get("record_count")
            db.record_import_run(
                imported_at=int(_dt.datetime.now(_dt.UTC).timestamp()),
                exported_at=int(exported_at_value) if exported_at_value is not None else None,
                source=source,
                record_count=(
                    int(record_count_value) if record_count_value is not None else None
                ),
            )
        except Exception as exc:
            logger.warning(
                "argus import: failed to record import_runs row (%s); "
                "watchlist data was imported successfully but the "
                "staleness signal will not reflect this import. The "
                "next successful import will recover the signal.",
                exc,
            )

    return report


def _resolve_ref(repo: str, ref: str | None) -> str:
    """Resolve which Argus repo ref to fetch the export from.

    With ``ref`` set, return it verbatim — operators who explicitly ask
    for ``main`` or a specific commit get exactly that, no API call.

    With ``ref is None``, query the GitHub Releases API for the latest
    *tagged release* (NOT the tip of main). A single bad push to main
    must not poison every operator who refreshes via ``--from-github``;
    pulling tagged releases by default keeps refresh on the slower,
    operator-curated cadence the Argus side uses for cuts.

    Argus's release cadence is discretionary per its README — a repo can
    legitimately be at a conceptual ``vX.Y`` without any published
    GitHub Release objects (the sidebar reads "No releases published").
    When ``/releases/latest`` 404s we fall back to ``main`` with a
    WARNING so operators can see at a glance whether they got a release
    tag or a branch HEAD. Don't downgrade the warning — it's the only
    visible signal that the build isn't pinned.
    """
    if ref:
        return _checked_ref(ref)
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    r = requests.get(url, timeout=GITHUB_API_TIMEOUT_SECONDS)
    if r.status_code == 404:
        logger.warning(
            "No published releases for %s; falling back to 'main'. "
            "Pin a tag with --ref for reproducibility.",
            repo,
        )
        return "main"
    r.raise_for_status()
    payload = r.json()
    tag = payload.get("tag_name")
    if not tag:
        raise RuntimeError(
            f"GitHub API returned no tag_name for {repo} latest release: {payload!r}"
        )
    return _checked_ref(tag)


def _checked_ref(ref: str) -> str:
    """Refuse a ref that could walk the raw URL path or the cache filename.

    The ref is pasted into ``raw.githubusercontent.com/<repo>/<ref>/...``.
    Slashes are allowed (``release/v1.2``); ``.`` and ``..`` segments and
    anything outside ``[A-Za-z0-9._/-]`` are not. Cold review 2026-12-12.
    """
    if not _SAFE_REF.fullmatch(ref) or any(part in ("", ".", "..") for part in ref.split("/")):
        raise RuntimeError(f"refusing unsafe Argus ref {ref!r}")
    return ref


def fetch_argus_export(repo: str, ref: str | None, cache_dir: Path) -> tuple[Path, str]:
    """Download an Argus CSV export from GitHub at ``ref`` (or latest tag).

    Returns ``(cached_path, resolved_ref)``. The caller uses
    ``resolved_ref`` for forensic surfaces (the import_runs.source
    field, log lines) — passing it back through the return tuple
    avoids a duplicate ``_resolve_ref`` call at the caller.

    The file lands in ``cache_dir`` named ``<resolved-ref>__argus_export.csv``
    so each pulled artifact is preserved alongside the ref it came from
    — useful for forensic re-runs and for distinguishing two refreshes
    that landed on the same day. Re-fetching the same ref overwrites the
    cached copy; we don't try to be clever about ETags.
    """
    resolved = _resolve_ref(repo, ref)
    url = (
        f"https://raw.githubusercontent.com/{repo}/{resolved}/"
        f"{ARGUS_EXPORT_PATH_IN_REPO}"
    )
    cache_dir.mkdir(parents=True, exist_ok=True)
    # Sanitize the ref into the filename so a slash-bearing ref
    # (e.g. ``release/v1.2``) doesn't escape into a subdirectory.
    safe_ref = resolved.replace("/", "_").replace("\\", "_")
    dest = cache_dir / f"{safe_ref}__argus_export.csv"
    logger.info("Fetching Argus export %s@%s from %s", repo, resolved, url)
    # verify=True is the requests default; do NOT disable it. The
    # threat-model rationale for --from-github relies on TLS + GitHub's
    # serving infrastructure to authenticate the artifact.
    resp = requests.get(url, timeout=GITHUB_RAW_TIMEOUT_SECONDS, stream=True)
    try:
        resp.raise_for_status()
        # Stream to a temp name with a ceiling, then rename: an oversized or
        # interrupted body must leave neither a memory spike nor a partial file
        # under the name the importer reads.
        # A unique name per run: the timer and a manual refresh of the same
        # ref must not write one shared temp file (codex review, 2026-12-13).
        fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=dest.name + ".", suffix=".part")
        tmp = Path(tmp_name)
        total = 0
        try:
            with os.fdopen(fd, "wb") as fh:
                for chunk in resp.iter_content(chunk_size=1024 * 1024):
                    total += len(chunk)
                    if total > ARGUS_EXPORT_MAX_BYTES:
                        raise RuntimeError(
                            f"Argus export at {url} is larger than "
                            f"{ARGUS_EXPORT_MAX_BYTES} bytes; refusing it"
                        )
                    fh.write(chunk)
            tmp.replace(dest)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    finally:
        resp.close()
    logger.info("Cached %d bytes at %s", total, dest)
    return dest, resolved


def _confidence_percent(value: str) -> int:
    """argparse type for --min-confidence: an int in [0, 100].

    Without this, ``type=int`` accepts anything, and the unattended
    ``lynceus-refresh.timer`` turns a typo into a silent trap: ``1000`` skips
    every row (all confidences are below it) and the import still exits 0, so a
    scheduled refresh quietly imports nothing and nobody is told. A negative
    value is the mirror image — it disables the filter the operator meant to
    apply. Failing at parse time makes the mistake loud instead.
    """
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"must be an integer 0-100, got {value!r}") from None
    if not (0 <= n <= 100):
        raise argparse.ArgumentTypeError(f"must be in 0-100, got {n}")
    return n


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="lynceus-import-argus")
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help=(
            "path to lynceus sqlite database (default: "
            "paths.default_db_path(--scope), e.g. "
            "~/.local/share/lynceus/lynceus.db for --scope user, "
            "/var/lib/lynceus/lynceus.db for --scope system)"
        ),
    )
    parser.add_argument(
        "--scope",
        choices=("user", "system"),
        default="user",
        help=(
            "scope used to derive default --db and --from-github cache "
            "directory (default: %(default)s). Ignored when --db is "
            "passed explicitly AND --from-github is not used."
        ),
    )
    # --input and --from-github are alternatives. Mutual exclusion is
    # enforced after parse_args() so the error message can name both
    # flags clearly; argparse's add_mutually_exclusive_group() emits a
    # less-actionable "not allowed with" message and would not let us
    # require *exactly* one without bolting on the same post-parse
    # check anyway. --input stays available for air-gapped operators.
    parser.add_argument(
        "--input",
        default=None,
        help="path to a local Argus CSV export (alternative to --from-github)",
    )
    parser.add_argument(
        "--from-github",
        action="store_true",
        help=(
            "fetch the Argus CSV export from GitHub before importing. "
            "Default ref is the latest tagged release of --repo; pass "
            "--ref to pin to a specific tag, branch, or commit."
        ),
    )
    parser.add_argument(
        "--ref",
        default=None,
        help=(
            "git ref (tag / branch / commit) to fetch from --repo when "
            "--from-github is set. Default: latest tagged release. "
            "Explicit --ref main is allowed but not recommended."
        ),
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_GITHUB_REPO,
        metavar="OWNER/NAME",
        help="GitHub OWNER/NAME of the Argus repo (default: %(default)s)",
    )
    parser.add_argument(
        "--override-file",
        default=None,
        help=(
            "path to severity overrides YAML (default: "
            "paths.default_overrides_path(--scope), e.g. "
            "~/.config/lynceus/severity_overrides.yaml for --scope user, "
            "/etc/lynceus/severity_overrides.yaml for --scope system). "
            "Resolution is scope-strict -- there is no user->system "
            "fallback. Absent files yield built-in defaults."
        ),
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="parse, validate, and print the report without writing to DB",
    )
    parser.add_argument(
        "--min-confidence",
        type=_confidence_percent,
        default=None,
        metavar="N",
        help=(
            "hard-skip rows with confidence < N (0-100). Rows below the "
            "threshold land in the dropped_low_confidence counter and never "
            "touch the DB. Distinct from the YAML "
            "confidence_downgrade_threshold (which downgrades severity but "
            "still imports the row)."
        ),
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=args.log_level)

    # Mutex on input source. "Exactly one" — neither is also an error,
    # because there is no sensible default behavior here: previously
    # --input was required, so we keep the strictness, just split across
    # two flags.
    if args.from_github and args.input:
        parser.error("--from-github and --input are mutually exclusive; pass exactly one")
    if not args.from_github and not args.input:
        parser.error("one of --from-github or --input is required")
    if args.ref and not args.from_github:
        parser.error("--ref is only meaningful with --from-github")

    db_path = args.db if args.db is not None else paths.default_db_path(args.scope)

    # Scope-strict override-file resolution: when --override-file is not
    # passed explicitly, derive from paths.default_overrides_path(scope)
    # — never probe the opposite scope. An unprivileged user under
    # --scope user must not touch /etc/lynceus/severity_overrides.yaml
    # (0750 root:lynceus by design), which crashes with PermissionError
    # on hosts that also carry a --system install.
    override_path = (
        args.override_file
        if args.override_file is not None
        else str(paths.default_overrides_path(args.scope))
    )

    try:
        overrides = load_override_config(override_path)
        # source: forensic identifier for the import — persisted to
        # import_runs.source by import_csv() and rendered on the
        # /settings freshness card. owner/repo@ref for --from-github
        # (ref is the actually-resolved value, not args.ref which may
        # be None pre-resolution); absolute path for --input.
        source: str
        if args.from_github:
            cache_dir = paths.default_data_dir(args.scope) / "argus-cache"
            cached_path, resolved_ref = fetch_argus_export(
                args.repo, args.ref, cache_dir
            )
            input_path = str(cached_path)
            source = f"{args.repo}@{resolved_ref}"
        else:
            input_path = args.input
            source = str(Path(args.input).resolve())

        db = Database(str(db_path))
        try:
            report = import_csv(
                db,
                input_path,
                overrides,
                dry_run=args.dry_run,
                min_confidence=args.min_confidence,
                source=source,
            )
        finally:
            db.close()
    except Exception:
        logger.exception("argus import failed")
        return 1

    print(report.render())
    # Non-zero exit whenever any row errored. report.errors counts ONLY
    # real per-row failures — malformed rows that violate the validated
    # CSV contract, or DB-write failures. Every routine/expected drop
    # (unknown_type, geographic_filter, low_confidence, severity_drop,
    # normalization_failed, peer_collision, in_import_dup, placeholder_oui)
    # has its own dropped_* counter and never lands in errors, so an error
    # in cron signals a real problem the operator must see — whether the
    # import wholly failed (G5: 0 written) or partially landed. The
    # wholly-failed case ALSO skipped the import_runs freshness write in
    # import_csv. operator_preserved (G4) is an intentional decline, not
    # an error, and never trips this. See
    # tests/test_diag_g5_exit_freshness_on_total_failure.py.
    if report.errors > 0:
        logger.error(
            "argus import completed with %d row error(s); the import did "
            "not fully succeed (see error log above).",
            report.errors,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
