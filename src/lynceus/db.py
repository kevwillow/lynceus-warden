"""SQLite persistence layer: schema, migrations, and connection helpers."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import sqlite3
import sys
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from types import TracebackType
from typing import NamedTuple, TypeVar

from lynceus.patterns import mac_in_mac_range, parse_mac_range_pattern

try:
    import fcntl
except ModuleNotFoundError:  # Windows, which is for development only
    fcntl = None

logger = logging.getLogger(__name__)

#: poller_state key prefix, followed by the MAC: a device stored but not yet
#: through ``process_observation``.
FIRST_SEEN_OWED_PREFIX = "first_seen_owed:"

#: poller_state key of the GPS switch (see ``gps_setting``).
SIGHTING_GPS_KEY = "sighting_gps"


def insert_evidence_row(conn: sqlite3.Connection, alert_id: int, row: tuple) -> int:
    """The bare evidence INSERT, inside the caller's transaction. ``row`` is
    what ``evidence.capture_evidence(db, None, ...)`` returns."""
    cur = conn.execute(
        "INSERT INTO evidence_snapshots("
        "alert_id, mac, captured_at, kismet_record_json, "
        "rssi_history_json, gps_lat, gps_lon, gps_alt, gps_captured_at"
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (alert_id, *row),
    )
    return int(cur.lastrowid)


def insert_watchlist_if_absent(conn: sqlite3.Connection, row: tuple) -> tuple[int, bool]:
    """``add_watchlist``'s check and insert, inside the caller's ``unit()``.

    ``row`` is already validated: pattern, pattern_type, severity, description,
    mac_range_prefix, mac_range_prefix_length. Returns ``(id, inserted)``.
    """
    existing = conn.execute(
        "SELECT id FROM watchlist WHERE pattern = ? AND pattern_type = ? LIMIT 1",
        row[:2],
    ).fetchone()
    if existing is not None:
        return int(existing[0]), False
    cur = conn.execute(
        "INSERT INTO watchlist (pattern, pattern_type, severity, description, "
        "mac_range_prefix, mac_range_prefix_length) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        row,
    )
    return int(cur.lastrowid), True


#: Return type of the callable passed to ``Database.run``.
_T = TypeVar("_T")


class ResolvedMacRangeMatch(NamedTuple):
    """A watchlist mac_range row that matched an observed MAC.

    Returned by ``Database.resolve_matched_mac_range``. Carries the
    watchlist row id (for ``alerts.matched_watchlist_id`` stamping),
    the row's severity (sourced from the matched row, NOT from any
    rules.yaml entry — see ``rules.evaluate`` for the
    severity-from-DB rationale), the matched prefix length (28 or 36,
    for downstream display / logging), and the matched row's
    ``device_category`` from ``watchlist_metadata`` if present (NULL
    for rows without a metadata row, e.g. the 63 bundled
    default_watchlist rows that ship without device_category).

    ``device_category`` powers the runtime severity-overrides layer
    (``rules.RuntimeSeverityOverride``): the eval branch uses it to
    look up per-category remap and suppression entries from
    severity_overrides.yaml at alert time, on top of whatever
    severity was baked at import time. NULL category means the row
    has no metadata to key on; the runtime layer passes through.

    ``manufacturer`` is the matched row's ``watchlist_metadata.vendor``
    column (named ``manufacturer`` on the Python side to mirror the
    Argus CSV column it ultimately sources from; see
    ``import_argus.py``'s mapping of CSV ``manufacturer`` → DB
    ``vendor``). Powers the runtime ``suppress_vendors`` key on the
    same RuntimeSeverityOverride: vendor-level suppression at alert
    time, case-insensitive exact match. NULL manufacturer (no
    metadata row, or a metadata row with NULL vendor) means the
    runtime layer's vendor check passes through.

    ``argus_record_id`` is the matched row's
    ``watchlist_metadata.argus_record_id`` column — the stable
    16-hex SHA-256 prefix Argus emits as its consumer-facing
    identifier. Powers the runtime ``pattern_overrides`` key:
    row-level severity remap by exact argus_record_id match. NULL
    (no metadata row, e.g. the 63 bundled default_watchlist rows or
    operator-seeded rows via ``lynceus-seed-watchlist``) means the
    pattern_overrides check skips entirely — falls through to the
    category-level layer.
    """

    watchlist_id: int
    severity: str
    prefix_length: int
    device_category: str | None
    manufacturer: str | None
    argus_record_id: str | None


class ResolvedWatchlistMatch(NamedTuple):
    """A watchlist row matched by a DB-delegated rule_type.

    Returned by ``Database.resolve_matched_{mac,oui,ssid,ble_uuid}_for_eval``
    — the eval-time matchers that back the empty-patterns delegation
    semantic established in lockstep with ``ResolvedMacRangeMatch``.
    Same severity-from-row contract: the consuming rules.evaluate
    branches stamp the emitted RuleHit with this severity, NOT the
    rule's severity, so that imported per-row severities (e.g. the
    Argus device_category-derived defaults) survive into alerts.

    ``device_category`` is the matched row's ``watchlist_metadata.
    device_category`` (or None when no metadata row exists), and
    powers the runtime severity-overrides layer the same way
    ``ResolvedMacRangeMatch.device_category`` does — see that
    NamedTuple's docstring for the full rationale. NULL category
    means the row has no metadata to key on; the runtime layer
    passes through.

    ``manufacturer`` mirrors ``ResolvedMacRangeMatch.manufacturer``:
    sourced from ``watchlist_metadata.vendor``, Python-side name
    matches the Argus CSV column, powers ``suppress_vendors``.

    ``argus_record_id`` mirrors
    ``ResolvedMacRangeMatch.argus_record_id``: sourced directly from
    ``watchlist_metadata.argus_record_id`` (no rename), powers the
    runtime ``pattern_overrides`` row-level remap. NULL for rows
    without a metadata row.
    """

    watchlist_id: int
    severity: str
    device_category: str | None
    manufacturer: str | None
    argus_record_id: str | None


class WatchlistRow(NamedTuple):
    """A single watchlist row projected for the /watchlist list page.

    Returned by ``Database.list_watchlist_filtered`` as the row side
    of the ``(rows, total)`` tuple. The shape carries every column
    the list template renders -- pattern + pattern_type + severity +
    description from ``watchlist``, plus the small subset of
    ``watchlist_metadata`` columns the list view actually shows
    (vendor, confidence, device_category, argus_record_id). The
    detail page still reads the full metadata row via
    ``list_watchlist_with_metadata`` -- the projection here keeps
    each list query at one SELECT per page render rather than
    materializing 20+ unused columns for 22k rows.

    ``vendor`` / ``device_category`` / ``argus_record_id`` /
    ``confidence`` are NULL when the row has no
    ``watchlist_metadata`` JOIN partner (i.e. yaml-seeded or bundled
    rows without an Argus side-table entry). The template renders
    each as an empty string in that case; the filter helper exposes
    ``device_category=__none__`` as the explicit "uncategorized"
    selector.
    """

    id: int
    pattern: str
    pattern_type: str
    severity: str
    description: str | None
    mac_range_prefix: str | None
    mac_range_prefix_length: int | None
    vendor: str | None
    confidence: int | None
    device_category: str | None
    argus_record_id: str | None


class ImpossibleSnooze(NamedTuple):
    """A snooze whose ``added_at`` predates its own database's first migration.

    ⛔ **Named rather than a bare tuple, and that is a correctness fix.** The
    poller renders ``added_at`` into the operator-facing WARNING as *"it is
    stamped X"*. While this was a 3-tuple, swapping the unpacking order at the
    call site -- ``for rule_type, duration, added_at in ...`` -- passed every
    test in the suite while showing the operator a 1970 timestamp derived from
    a duration. Positional mistakes are not detectable by tests that only check
    the values; naming the fields makes the mistake unrepresentable.
    """

    rule_type: str
    added_at: int
    duration_seconds: int


class ImpossibleWatchfulSnooze(NamedTuple):
    """A watchful snooze whose entry was created before its own database was.

    Named for the same reason as ``ImpossibleSnooze`` above: the poller renders
    these fields into an operator-facing warning, and a positional mistake there
    is invisible to tests that only check values.

    ``entry_id`` is carried so the caller can report each row **once**. The
    sibling gets that bound for free -- the purge deletes the rule_type row
    immediately afterwards -- and watchful entries are never purged, so the
    caller has to remember instead.
    """

    entry_id: int
    mac: str
    created_at: int
    duration_seconds: int


class RuleStats(NamedTuple):
    """Per-rule fire counts + last-fired timestamp for a time window.

    Returned by ``Database.count_alerts_grouped_by_rule_name`` as the
    value side of the ``{rule_name: RuleStats}`` dict. ``count`` is
    the number of alerts with the given ``rule_name`` whose ``ts``
    falls in the requested window; ``last_fired_ts`` is the
    ``MAX(ts)`` for that same set. Both come from a single
    aggregation query — caller pays for one round-trip regardless of
    how many rules.yaml entries exist.

    Rules that never fired in the window are absent from the dict
    entirely; the /rules handler defaults missing entries to
    ``RuleStats(count=0, last_fired_ts=None)`` so the template can
    iterate the ruleset and render "—" for inactive rules without
    branching on dict membership.
    """

    count: int
    last_fired_ts: int | None


class RuleTypeSnooze(NamedTuple):
    """One row of ``rule_type_snoozes``: an active temporary suppression.

    Mirrors the table schema from migration 017 — ``rule_type`` is the
    primary key (the ``rules.RuleType`` literal whose alerts are
    suppressed); ``expires_at`` is the absolute epoch-seconds bound at
    which the snooze stops gating (rows with ``expires_at <= now_ts``
    are filtered at gate-check time and physically deleted on the
    poller cleanup pass); ``added_at`` is when the snooze was written
    (operator audit trail / UI sort key); ``note`` is the optional
    free-text reason supplied at snooze time.

    The gate at the poller emit boundary consumes a single instance
    (``is_rule_type_snoozed`` returns ``RuleTypeSnooze | None``); the
    /rules render consumes the full active set
    (``list_active_rule_type_snoozes``). Both call sites work off the
    same shape so the template can render expiry / note consistently
    whichever helper produced the row.
    """

    rule_type: str
    expires_at: int
    added_at: int
    note: str | None


class WatchfulRecurrence(NamedTuple):
    """One row of ``watchful_recurrence``: the daemon's tracking state
    for a MAC under watchful snooze.

    Lifecycle is timestamp-derived, not stored in a `state` enum::

        escalated_at IS NULL,     archived_at IS NULL  -> tracking
        escalated_at IS NOT NULL, archived_at IS NULL  -> escalated
        archived_at IS NOT NULL                        -> archived

    ``sighting_count`` starts at 1 (the alert that prompted the
    watch is the first sighting); escalation fires when a counted
    recurrence brings the count to 4 while ``escalated_at`` is
    NULL.

    ``snooze_expires_at`` gates ALERTS ONLY: it has no effect on
    the row's lifecycle. The 90-day no-observation auto-archive is
    the sole lifecycle clock for unactioned entries.

    ``last_seen_at`` updates only on counted sightings (>=24h
    gap), not on intra-debounce observations. See migration 018
    header for the v1 recurrence model's documented consequence
    (continuously-nearby devices accumulate one sighting per
    ~24h rather than one total).

    The Phase 2 dormant columns -- ``confirmed_safe``,
    ``flagged_for_investigation``, ``operator_note``,
    ``reset_count`` -- are present on the row but are not read or
    written by Phase 1 code paths. They ship now to avoid a
    migration 019 when the operator UI lands.
    """

    id: int
    mac: str
    created_at: int
    first_seen_at: int
    last_seen_at: int
    sighting_count: int
    snooze_expires_at: int | None
    escalated_at: int | None
    archived_at: int | None
    source_alert_id: int | None
    matched_watchlist_id: int | None
    confirmed_safe: int
    flagged_for_investigation: int
    operator_note: str | None
    reset_count: int


class WatchfulSightingOutcome(NamedTuple):
    """Result of recording an observation against a watchful entry.

    ``counted`` is True when the observation was at >=24h from the
    entry's ``last_seen_at`` and incremented ``sighting_count``;
    False when the observation was under-debounce (the ambient
    case, no DB change). ``entry`` is the post-update row state in
    either case so the caller can drive escalation decisions
    (``counted AND entry.sighting_count >= 4 AND
    entry.escalated_at IS NULL`` => threshold cross) without a
    second round-trip.

    Same-cycle dedup is handled organically: the first counted
    observation in a cycle updates ``last_seen_at`` to the cycle's
    ``now_ts``; any subsequent observation in the same cycle has
    ``gap == 0 < 86400`` and is treated as under-debounce.
    """

    counted: bool
    entry: WatchfulRecurrence


def _row_to_watchful_recurrence(row: sqlite3.Row) -> WatchfulRecurrence:
    """Construct a ``WatchfulRecurrence`` from a SELECT * row.

    Factored out because the 15-column shape recurs across four
    helpers (get_active, record_sighting, escalate, and the
    re-fetch after record_sighting's UPDATE); inlining the
    NamedTuple construction at each call site would add ~60 lines
    of indistinguishable boilerplate and tempt drift between
    sites. Column order in callers' SELECT statements MUST match
    the field order here.
    """
    return WatchfulRecurrence(
        id=int(row["id"]),
        mac=str(row["mac"]),
        created_at=int(row["created_at"]),
        first_seen_at=int(row["first_seen_at"]),
        last_seen_at=int(row["last_seen_at"]),
        sighting_count=int(row["sighting_count"]),
        snooze_expires_at=(
            int(row["snooze_expires_at"])
            if row["snooze_expires_at"] is not None
            else None
        ),
        escalated_at=(
            int(row["escalated_at"]) if row["escalated_at"] is not None else None
        ),
        archived_at=(
            int(row["archived_at"]) if row["archived_at"] is not None else None
        ),
        source_alert_id=(
            int(row["source_alert_id"])
            if row["source_alert_id"] is not None
            else None
        ),
        matched_watchlist_id=(
            int(row["matched_watchlist_id"])
            if row["matched_watchlist_id"] is not None
            else None
        ),
        confirmed_safe=int(row["confirmed_safe"]),
        flagged_for_investigation=int(row["flagged_for_investigation"]),
        operator_note=row["operator_note"],
        reset_count=int(row["reset_count"]),
    )


def _find_migrations_dir() -> Path:
    try:
        from importlib.resources import files

        pkg_migrations = files("lynceus.migrations")
        as_path = Path(str(pkg_migrations))
        if as_path.is_dir() and any(as_path.glob("*.sql")):
            return as_path
    except (ModuleNotFoundError, TypeError, OSError):
        pass

    repo_relative = Path(__file__).resolve().parent.parent.parent / "migrations"
    if repo_relative.is_dir() and any(repo_relative.glob("*.sql")):
        return repo_relative

    raise FileNotFoundError(
        "Could not locate lynceus migrations directory. "
        "Expected either lynceus.migrations package data or a repo-relative migrations/ folder."
    )


#: ``folders``: the upgrade locks this thread holds.
_upgrade_locks = threading.local()


@contextlib.contextmanager
def _upgrade_lock(path: str) -> Iterator[None]:
    """Let one process at a time upgrade the databases in ``path``'s folder.

    The lock is on the folder, so there is no lock file to own or clean up, and
    the kernel drops it when its holder dies. Never lock the database file
    instead: closing any descriptor of that file drops SQLite's own locks.

    If the system cannot take the lock, warn and carry on without it. A thread
    that already holds it goes straight on, so it never waits for itself.

    Never open another database while holding it: two programs that each open
    the other's database from inside an upgrade would wait for each other for
    ever.
    """
    if path in ("", ":memory:"):
        yield
        return
    folder = os.path.dirname(os.path.realpath(path))
    held = _upgrade_locks.__dict__.setdefault("folders", set())
    if folder in held:
        yield
        return
    fd = None
    try:
        try:
            if fcntl is None:
                raise OSError("this system has no fcntl")
            fd = os.open(folder, os.O_RDONLY)  # not inherited by programs we start
            # No time limit: a table rebuild on an SD card can take minutes.
            next_line = None
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    now = time.monotonic()
                    if next_line is None or now >= next_line:
                        logger.warning(
                            "waiting for the upgrade lock on %s: another Lynceus "
                            "process is upgrading the database",
                            folder,
                        )
                        next_line = now + 60
                    time.sleep(0.1)
        except OSError as exc:
            logger.warning("no upgrade lock on %s, upgrading without it: %s", folder, exc)
        held.add(folder)
        yield
    finally:
        held.discard(folder)
        if fd is not None:
            # Unlock first: a forked child would keep the lock past the close.
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)


def _migration_statements(sql: str, name: str = "migration") -> tuple[list[str], bool]:
    """The statements of a migration file, and whether foreign keys stay on.

    The runner owns the transaction, so a file's own ``BEGIN`` and ``COMMIT``
    are left out. ``PRAGMA foreign_keys`` does nothing inside a transaction, so
    it is left out too and reported for the runner to set beforehand.

    Writing a migration: to turn foreign keys off, write exactly ``PRAGMA
    foreign_keys = OFF``; any other use of ``foreign_keys`` but ``= ON``, and
    any ``ROLLBACK``, raises before the file runs. ``OFF`` covers the whole
    file, so it goes before the first statement, and an ``ON`` after it goes
    after the last.
    """
    statements: list[str] = []
    foreign_keys = True
    back_on = False
    pending = ""
    pieces = sql.split(";")
    for number, piece in enumerate(pieces, 1):
        pending += piece + (";" if number < len(pieces) else "")
        # A semicolon in a string, a comment or a trigger body ends nothing.
        if number < len(pieces) and not sqlite3.complete_statement(pending):
            continue
        code = _sql_without_comments(pending).strip().rstrip(";").strip()
        first = code.split(maxsplit=1)[0].upper() if code else ""
        setting = re.fullmatch(r"PRAGMA\s+foreign_keys\s*=\s*(ON|OFF)", code, re.IGNORECASE)
        if setting and setting[1].upper() == "OFF":
            if statements:
                raise RuntimeError(f"{name}: foreign_keys = OFF must come before every statement.")
            foreign_keys = False
        elif setting:
            back_on = not foreign_keys
        elif first == "ROLLBACK" or re.search(r"\bforeign_keys\b", code, re.IGNORECASE):
            raise RuntimeError(
                f"{name}: the migration runner cannot run {code!r}. Use exactly "
                f"PRAGMA foreign_keys = OFF or ON, and no ROLLBACK."
            )
        elif first not in ("", "BEGIN", "COMMIT", "END"):
            if back_on:
                raise RuntimeError(
                    f"{name}: no statement may follow the foreign_keys = ON that ends an OFF."
                )
            statements.append(pending)
        pending = ""
    return statements, foreign_keys


def _sql_without_comments(sql: str) -> str:
    """For reading SQL only. No migration has ``--`` or ``/*`` inside a string."""
    return re.sub(r"--[^\n]*|/\*.*?\*/", " ", sql, flags=re.DOTALL)


def _schema_of(conn: sqlite3.Connection) -> set[tuple[str, str, str]]:
    """Every table, index and trigger with its SQL, ignoring layout."""
    out = set()
    for kind, name, sql in conn.execute(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL "
        r"AND name NOT LIKE 'sqlite\_%' ESCAPE '\' AND name != 'schema_migrations'"
    ):
        sql = " ".join(_sql_without_comments(sql).split())
        out.add((kind, name, re.sub(r" ?([(),]) ?", r"\1", sql)))
    return out


# Server-side sort vocabulary for ``Database.list_devices`` (the
# /devices table). Maps each operator-facing sort key to a *fixed*
# ORDER BY fragment -- never the raw query-param string -- so an
# arbitrary ?sort= value can only ever select a whitelisted expression,
# never inject SQL. Real ``devices`` columns map to themselves;
# ``last_rssi`` / ``last_ssid`` reference the correlated-subquery
# aliases the SELECT already exposes (SQLite resolves ORDER BY against
# output-column aliases). ``mac`` (the PK) is appended as a stable
# secondary key by the query builder, so equal primary values keep a
# deterministic order across page boundaries.
DEVICES_SORT_EXPRESSIONS: dict[str, str] = {
    "mac": "mac",
    "device_type": "device_type",
    "oui_vendor": "oui_vendor",
    "ble_name": "ble_name",
    "is_randomized": "is_randomized",
    "first_seen": "first_seen",
    "last_seen": "last_seen",
    "sighting_count": "sighting_count",
    "last_rssi": "last_rssi",
    "last_ssid": "last_ssid",
}
# Default ordering reproduces the pre-sort behavior exactly: a /devices
# URL with no ?sort=/&dir= renders ``ORDER BY last_seen DESC, mac``.
DEVICES_DEFAULT_SORT = "last_seen"
DEVICES_DEFAULT_DIR = "desc"


def _probe_ssids_array_guard(alias: str) -> str:
    """Row guard for a ``json_each`` unnest of ``<alias>.probe_ssids``.

    ``json_valid()`` alone is NOT sufficient and the difference is not
    theoretical: the payload ``"attwifi"`` is valid JSON, and ``json_each``
    unnests a bare string into one scalar row, so a single hand-edited device
    would contribute a phantom SSID and inflate every corpus count that
    mentions it. Requiring ``json_type(...) = 'array'`` as well is what makes a
    malformed or non-array row skip silently instead of throwing.

    Takes the table alias because the corpus-rarity subquery has to unnest a
    second ``devices`` reference alongside the first.
    """
    return (
        f"{alias}.probe_ssids IS NOT NULL AND {alias}.probe_ssids != '' "
        f"AND {alias}.probe_ssids != '[]' "
        f"AND json_valid({alias}.probe_ssids) "
        f"AND json_type({alias}.probe_ssids) = 'array'"
    )


class _BatchResult(NamedTuple):
    """What a batched delete actually achieved.

    ``complete`` is False only when the loop hit its batch bound with rows still
    matching. Callers MUST propagate it rather than assume success.
    """

    deleted: int
    batches: int
    complete: bool


class PruneResult(NamedTuple):
    """What a retention prune actually achieved.

    ⛔ ``complete`` is why this is not the bare ``(deleted, oldest)`` pair it
    used to be. Both prunes previously warned about an incomplete run and then
    threw the fact away, so ``maybe_prune_*`` stamped the run as done and the
    next attempt waited out a full 24-hour interval with rows still over
    retention, while the INFO line read *"Pruned N ... older than D days"*.
    The warning was there; nothing acted on it.
    """

    deleted: int
    oldest: int | None
    complete: bool


class _UnitConnection:
    """The connection a ``unit()`` hands out. Refuses what would break the unit.

    ⛔ **Finding 68.** ``unit()`` sets ``isolation_level = None`` so it owns its
    own BEGIN/COMMIT. Thirty-nine methods in this file are shaped
    ``with self._lock, self._conn:`` -- and ``sqlite3``'s connection context
    manager COMMITS on clean exit. Called from inside a unit, one of those
    blocks therefore commits the unit's transaction; everything after it runs
    in autocommit, and the rollback at the end has nothing left to undo.
    Measured: a unit that RAISED still left all three of its writes behind.

    ⛔ No static guard can catch it. ``run()``'s callable is not lexically
    inside a ``with``, so the AST scan in
    ``tests/test_transaction_discipline.py`` cannot see it -- planted and
    confirmed. It has to be refused at RUNTIME.

    ``SPEC_unit_of_work.md`` §3: *"Nesting? Refused. No implicit joining, no
    savepoint games."* Joining would be friendlier and is deliberately not
    done: a method that looks committed would silently not be until the unit
    exits, which is a worse thing to debug than an exception at the call site.
    """

    __slots__ = ("_real",)

    def __init__(self, real: sqlite3.Connection) -> None:
        object.__setattr__(self, "_real", real)

    def __getattr__(self, name: str):
        return getattr(object.__getattribute__(self, "_real"), name)

    def __setattr__(self, name: str, value) -> None:
        # ⛔ Forward, never shadow. A `__getattr__`-only proxy silently swallows
        # attribute WRITES into its own __dict__ while reads still pass through,
        # so the real connection never changes and nothing errors. Measured in
        # this repo's own test proxies: `isolation_level = None` landed on the
        # proxy and the connection stayed in legacy mode, passing.
        setattr(object.__getattribute__(self, "_real"), name, value)

    def __enter__(self):
        raise RuntimeError(
            "a Database method was called from inside db.unit(), and its "
            "`with conn:` block would COMMIT the unit's transaction -- every "
            "later write would then self-commit and the unit could no longer "
            "roll back. Finding 68. Fix: pass the connection you already have "
            "down to the inner code and use plain SQL, rather than calling a "
            "Database method."
        )

    def __exit__(self, *exc) -> bool:  # pragma: no cover - __enter__ always raises
        return False

    def commit(self) -> None:
        raise RuntimeError(
            "callers never commit the unit -- it commits on clean exit "
            "(SPEC_unit_of_work.md §3). Return from the unit body instead."
        )

    def rollback(self) -> None:
        raise RuntimeError(
            "callers never roll back the unit -- raise, and the unit rolls "
            "back and propagates (SPEC_unit_of_work.md §3)."
        )


def _contains_pattern(text: str) -> str:
    """A LIKE pattern matching ``text`` literally anywhere, for ``ESCAPE '\\'``.

    Search boxes built ``%{q}%`` raw, so a search for ``_`` or ``%`` matched
    every row (audit 2026-12-12). Binding already prevented injection; this
    is about results. Every clause using it must say ``ESCAPE '\\'``.
    """
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


# What the full export (lynceus.export_all) reads, and nothing else.
# {w} is the time window on ts. A window picks the devices sighted or
# alerted inside it, and exported_* counts only what is in this export.
_EXPORT_SQL = {
    "devices": (
        "SELECT d.mac, d.device_type, d.first_seen, d.last_seen, d.sighting_count,"
        " COALESCE(s.n, 0) AS exported_sightings, s.first_ts AS exported_first,"
        " s.last_ts AS exported_last, d.oui_vendor, d.is_randomized, d.ble_name,"
        " d.ble_device_class, d.probe_ssids, d.notes"
        " FROM devices d LEFT JOIN (SELECT mac, COUNT(*) AS n, MIN(ts) AS first_ts,"
        " MAX(ts) AS last_ts FROM sightings WHERE {w} GROUP BY mac) s ON s.mac = d.mac"
        " WHERE :all OR s.mac IS NOT NULL"
        " OR d.mac IN (SELECT mac FROM alerts WHERE {w} AND mac IS NOT NULL)"
        " ORDER BY d.first_seen, d.mac"
    ),
    "sightings": (
        "SELECT id, mac, ts, rssi, ssid, location_id, gps_lat, gps_lon, gps_alt"
        " FROM sightings WHERE {w} ORDER BY ts, id"
    ),
    "alerts": (
        "SELECT id, ts, rule_name, rule_type, mac, severity, message, acknowledged,"
        " note, note_updated_at, matched_watchlist_id, notified_at,"
        " EXISTS (SELECT 1 FROM evidence_snapshots e WHERE e.alert_id = alerts.id)"
        " AS has_evidence FROM alerts WHERE {w} ORDER BY ts, id"
    ),
    "locations": "SELECT id, label FROM locations ORDER BY id",
}


def is_lynceus_database(path: str | Path) -> bool:
    """True when ``path`` holds a Lynceus database. Never changes the file.

    SQLite may leave empty ``-wal`` and ``-shm`` files beside it.

    ``Database()`` runs migrations, so opening an empty file or another
    program's database would turn it into one of ours.
    """
    conn = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)
    try:
        # Other tools call their table schema_migrations too, so ask for ours as well.
        conn.execute("SELECT applied_at FROM schema_migrations LIMIT 1")
        conn.execute("SELECT mac FROM devices LIMIT 1")
        conn.execute("SELECT mac FROM sightings LIMIT 1")
        return True
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc) or "no such column" in str(exc):
            return False
        raise
    finally:
        conn.close()


def export_query(table: str, since_ts: int | None, until_ts: int | None) -> tuple[str, dict]:
    """SQL and parameters for one exported table, to run on a unit's connection."""
    sql = _EXPORT_SQL[table].replace(
        "{w}", "(:since IS NULL OR ts >= :since) AND (:until IS NULL OR ts <= :until)"
    )
    everything = since_ts is None and until_ts is None
    return sql, {"since": since_ts, "until": until_ts, "all": everything}


class Database:
    def __init__(self, path: str) -> None:
        # sqlite3.connect with a nested non-existent path fails with the
        # opaque "unable to open database file" error. The wizard creates
        # the canonical data dir up front, but anything constructing a
        # Database() directly (tests, ad-hoc scripts, third-party callers)
        # would have hit that. ``:memory:`` has no parent to create.
        is_fresh = False
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            is_fresh = not Path(path).exists()
        # ⛔ Serialises TRANSACTIONS on the shared connection. The web process
        # runs 42 sync route handlers on Starlette's THREADPOOL against ONE
        # `app.state.db`, and `sqlite3` transaction state is per-CONNECTION,
        # not per-thread -- so one thread's `with self._lock, self._conn:` exit committed
        # everything pending, including another thread's half-finished work.
        # Measured with a barrier that asserts the interleaving really happened:
        #
        #     A: BEGIN, INSERT 'A', raise -> A's block rolls back
        #     B: (concurrently) INSERT 'B', exits its block -> COMMIT
        #     rows afterwards: ['A', 'B']   <- A rolled back, its write SURVIVED
        #
        # Both directions are reachable: a suppression from a FAILED request
        # persists (fail-OPEN), and A's rollback can equally discard B's
        # committed-looking write (fail-CLOSED -- the operator is told a
        # watchlist row exists and it does not).
        #
        # ⚠️ CONTAINMENT, NOT THE ARCHITECTURE FIX. This makes the interleaving
        # above impossible. It does NOT give application-level atomicity: a
        # read outside the block, a decision in Python, then a write, can still
        # act on stale state. That needs request-scoped connections and explicit
        # units of work, which is a decision rather than a patch. Registered.
        #
        # Reentrant on purpose: several methods call others that take the lock.
        # Migrations and `rollback_to` write outside these blocks; both are
        # admin-time, before traffic, and deliberately out of scope here.
        # Between processes, both take `_upgrade_lock`.
        self._path = path
        #: The same for every ``Database`` this process has open on one file.
        #: Worked out once: later it can fail, on a deleted working folder.
        self.file_key = f":memory:{id(self)}" if path == ":memory:" else os.path.realpath(path)
        self._lock = threading.RLock()
        self._txn_depth = 0
        self._conn = sqlite3.connect(
            path,
            detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
            check_same_thread=False,
        )
        # On POSIX, freshly-created user-mode DBs land at the process
        # umask (typically 0644 — world-readable). Evidence rows can
        # contain operator GPS and probe SSIDs; the system-mode install
        # already chmods to 0640 root:lynceus, but user-mode left the
        # default. Force 0600 on first creation so user-mode installs
        # don't ship a world-readable DB. Don't touch existing files —
        # operator-set modes (e.g. the 0640 from systemd install) must
        # be preserved on subsequent opens.
        if is_fresh and path != ":memory:" and sys.platform != "win32":
            try:
                os.chmod(path, 0o600)
            except OSError as exc:
                logger.warning("could not chmod 0600 on fresh database %s: %s", path, exc)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._set_wal_mode()
        # ⛔ CHOSEN, not inherited. 5000 ms is also `sqlite3.connect`'s default
        # `timeout=5.0`, so this line changes no behaviour — that is the point.
        # Until it existed, the entire cross-process contention policy of this
        # product was a CPython default that nobody had decided, and the only
        # place that so much as named it was a docstring in `bridges/ble.py`.
        #
        # What the number buys, measured with two real OS processes in
        # `tests/test_db_cross_process_locking.py` (the poller, the web UI and
        # the ble-bridge are separate processes holding separate connections,
        # so `self._lock` cannot serialise them — only SQLite can):
        #
        #     write lock held   second process
        #     0.5s / 2s / 4s    waits that long, then COMMITS
        #     6s / 12s          OperationalError at 5.00s, write is LOST
        #
        # ⚠️ Raising it makes the loss rarer and makes a wedged writer block the
        # other process for longer before it finds out. Lowering it does the
        # reverse. Either way the cross-process tests assert this exact value,
        # so changing it here turns them red on purpose — read them first.
        # ⚠️ And a long write transaction is what makes the loss reachable at
        # all. The candidate is a retention prune (one unbounded DELETE, once
        # per 86400s, on Pi-class SD storage); its duration on a large database
        # is NOT measured, and that is the number this value really wants.
        self._conn.execute("PRAGMA busy_timeout = 5000")
        # The /alerts has_action filter clause builder emits
        # mac_in_mac_range(alerts.mac, ?) per allowlist mac_range
        # entry. Register as deterministic so SQLite can hoist it
        # past expression-equality checks; the function reads only
        # its arguments (no global state, no side effects).
        self._conn.create_function(
            "mac_in_mac_range", 2, mac_in_mac_range, deterministic=True
        )
        self._migrations_dir = _find_migrations_dir()
        self._apply_migrations()

        #: A transaction that lost the write lock is retried until this much of the
    #: caller's deadline is gone. Not a wait: SQLite's own busy handler does the
    #: waiting, and returns the moment the lock frees. This only decides whether
    #: to spend ANOTHER of those waits.
    _RETRY_FLOOR_SECONDS = 0.05

    @staticmethod
    def _is_lock_contention(exc: sqlite3.OperationalError) -> bool:
        """Is this the one error worth retrying, or something that must surface?

        ⛔ The distinction is the whole safety of ``run()``. Disk-full, an I/O
        error, corruption, a constraint failure and a plain SQL mistake all
        arrive as ``OperationalError`` too, and retrying any of them converts an
        operational failure into a slow operational failure, then reports it as
        contention. Red-team finding 10 against the superseded design named this
        exact shape.
        """
        text = str(exc).lower()
        return "locked" in text or "database is busy" in text

    def run(
        self,
        fn: Callable[[sqlite3.Connection], _T],
        *,
        deadline_seconds: float,
        readonly: bool = False,
    ) -> _T:
        """Run ``fn(conn)`` in a UNIT OF WORK, retrying if the lock is lost.

        ⭐ **Each attempt is a whole ``unit()``**, so the read, the decision and
        the write inside ``fn`` are one transaction on one connection with the
        write lock taken up front. ``run()`` is the retryable form of that one
        primitive and ``unit()`` is the form whose caller owns the retry
        (``internal/specs/SPEC_unit_of_work.md`` §2); the retry loop wraps the
        ``with``, because ``__exit__`` can never re-run the body.

        ⚠️ **A failed attempt therefore contends at ``BEGIN IMMEDIATE``**, before
        ``fn`` is called at all, where it used to contend at ``fn``'s first
        write. An attempt that fails no longer runs a partial ``fn``.

        ⚠️ **A writing ``run()`` holds the write lock for the WHOLE of ``fn``,
        not just its writes.** ``BEGIN IMMEDIATE`` is taken before ``fn`` is
        called. ⛔ **So ``fn`` must be SHORT.** Measured: an ``fn`` doing ~9s of
        work made a second OS process''s ordinary write fail with
        ``database is locked`` after 5s and be LOST — the exact harm this
        primitive exists to prevent, reintroduced by holding the lock too long.
        Read, decide, write, return. Nothing else.

        ⭐ **``readonly=True`` issues a plain ``BEGIN``**, takes no write lock
        and cannot block a writer. Use it for a callable that only reads.
        Without it a read-only caller under contention pays the full deadline
        and then RAISES where a plain read would have returned instantly —
        measured at 5.00s against an 8s hold, with ``fn`` never invoked at all.

        ⛔ **``fn`` MUST NOT call ``Database`` methods.** Most of them are
        shaped ``with self._lock, self._conn:``, and once such a nested block
        commits, the connection is in autocommit for the rest of the unit: a
        later write then SURVIVES a failed unit. That is Finding 68, it is a
        property of ``unit()`` rather than of this method, and no static guard
        can see it — ``fn`` is not lexically inside a ``with``. Pass ``conn``
        down and use plain SQL.

        ⛔ **``fn`` MAY RUN MORE THAN ONCE.** It must touch nothing but this
        database. No notification, no file write, no counter in memory that a
        second pass would double. That constraint is the reason the outbox in
        ``internal/specs/SPEC_unit_of_work.md`` exists: an external action is
        recorded here and performed by someone else, precisely because this call
        cannot promise to have happened exactly once.

        **Why this exists.** Two writers, two connections, no shared Python
        lock. The loser waits out ``busy_timeout`` and its write is then
        **LOST** -- not queued, not retried, gone. That is reproduced with real
        processes in ``test_a_write_held_past_the_busy_timeout_is_LOST_in_the_other_process``.
        ``poll_once`` survives it by holding the Kismet watermark so the tick
        repeats; a web route has no next tick and 500s at the operator.

        ⭐ **Retry does not replace ``busy_timeout``, it spends more of them.**
        The pragma is 5000 ms and is chosen in exactly one place, which a guard
        pins; this does not touch it. SQLite's busy handler is not a fixed
        sleep, it returns as soon as the lock frees, so contention that clears
        in 50 ms still costs 50 ms. What changes is the case where the holder
        releases just after the timeout: that used to be a lost write and is now
        a slower successful one.

        ⚠️ **``deadline_seconds`` is checked BETWEEN attempts, so the true worst
        case is the deadline plus one ``busy_timeout``.** An attempt cannot be
        interrupted once SQLite is waiting inside it. Stated rather than
        rounded off, because a caller sizing this against a request budget needs
        the real number.

        ⇒ **Derive the deadline from the caller's own budget**, never a shared
        constant: a web route from the request the operator is waiting on, the
        poll loop from ``poll_interval_seconds`` because the next tick is
        already its retry. The same reasoning as the prune deadline.

        On exhaustion the original ``OperationalError`` is re-raised, after a
        WARNING naming the attempts and the elapsed time. It is never converted
        into a return value: a caller that cannot write must find out.
        """
        if deadline_seconds <= 0:
            raise ValueError(f"deadline_seconds must be > 0, got {deadline_seconds!r}")
        started = time.monotonic()
        attempts = 0
        while True:
            attempts += 1
            try:
                # ⛔ `unit()`, NOT `transaction()`. SPEC_unit_of_work.md §2: these
                # are two forms of ONE primitive and the only difference is who
                # owns the retry. `transaction()` sets no isolation_level, so a
                # SELECT before the first write runs in AUTOCOMMIT -- retrying
                # around that gives a caller a write that is durable but not
                # atomic, which is the lost update `unit()` exists to close.
                with self.unit(readonly=readonly) as conn:
                    return fn(conn)
            except sqlite3.OperationalError as exc:
                if not self._is_lock_contention(exc):
                    raise
                elapsed = time.monotonic() - started
                if deadline_seconds - elapsed <= self._RETRY_FLOOR_SECONDS:
                    logger.warning(
                        "write lost the lock on all %d attempt(s) in %.2fs "
                        "(deadline %.2fs); giving up and raising: %s",
                        attempts,
                        elapsed,
                        deadline_seconds,
                        exc,
                    )
                    raise

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """The ONE way to open a write transaction on this database.

        ⛔ **Every write outside ``db.py`` must go through this.** Yields the
        connection inside ``self._lock`` and ``self._conn``, so the block is
        both lock-guarded and transactional::

            with db.transaction() as conn:
                conn.execute("DELETE FROM sightings WHERE ts < ?", (cutoff,))

        **Why it exists.** Finding 52: the web process runs its sync route
        handlers on a threadpool against ONE ``sqlite3.Connection``, and
        transaction state is per-CONNECTION rather than per-thread — so one
        thread leaving a ``with conn:`` block COMMITS every other thread's
        pending work on that connection. ``db.py``'s own blocks are contained
        by writing ``with self._lock, self._conn:``, and
        ``test_every_transaction_block_takes_the_lock`` holds them to it.

        ⛔ That guard could only ever see ``db.py``. Callers in other modules
        reached ``db._conn`` directly and took **no** lock — five such blocks
        existed in ``retention.py``, ``evidence.py`` and ``cli/import_argus.py``
        and none of them were visible to it, which is precisely the escape the
        finding's acceptance criterion predicted: *"the first alone passes the
        moment someone adds an unguarded block somewhere else."*

        ⛔ **Do not nest it, and it will not let you.** See the comment on the
        body: an inner block's exit commits the outer block's work, so nesting
        silently converts a rollback into a partial commit. Re-entry on the
        same thread raises ``RuntimeError``.

                ⚠️ **This gives transaction ownership, NOT application atomicity.** A
        value read before the block, decided on in Python, and written inside
        it can still act on state another writer has since changed. That is
        Finding 52's open residual and it needs a CAS (see
        ``add_alert_if_none_since`` and the ``expected_*`` parameters), not a
        wider lock — widening the lock is the direction that has already
        shipped a duplicate-alert fix which made the alert undeliverable.

        ⚠️ And the lock is **per-process**. The poller, the web UI and the
        ble-bridge are separate processes holding separate connections; nothing
        in Python serialises them. SQLite does, by making the second writer
        wait — for ``busy_timeout`` milliseconds, which this product has never
        set, so it is ``sqlite3.connect``'s inherited default of 5000. Past
        that the write raises ``OperationalError: database is locked`` and is
        LOST. Measured, cross-process, in
        ``tests/test_db_cross_process_locking.py``.
        """
        # ⛔ Re-entry is REFUSED, and the refusal is the point. `sqlite3`'s
        # connection context manager is not a nested transaction and not a
        # SAVEPOINT: the INNER block's exit COMMITS the connection, so an
        # exception in the outer block can no longer roll back anything the
        # inner one wrote. Measured on this class, before the guard below:
        #
        #     with db.transaction() as outer:
        #         outer.execute("INSERT ... 'outer'")
        #         with db.transaction() as inner:
        #             inner.execute("INSERT ... 'inner'")
        #         raise RuntimeError          # outer "fails"
        #     -> rows afterwards: ['outer', 'inner']      BOTH committed
        #
        # ⚠️ Checked INSIDE the lock on purpose. A plain instance flag read
        # outside it would refuse a *different* thread that is merely waiting
        # its turn -- a legitimate caller turned into an error, which is the
        # fail-CLOSED mirror of the bug this whole finding is about. Holding
        # the RLock first means a non-zero depth can only ever be THIS thread
        # re-entering.
        with self._lock:
            if self._txn_depth:
                raise RuntimeError(
                    "Database.transaction() is already open on this thread; "
                    "nesting it COMMITS the outer block's partial work instead "
                    "of nesting. Pass the connection you already have down to "
                    "the inner code, or split the work into separate units."
                )
            self._txn_depth += 1
            try:
                with self._conn:
                    yield self._conn
            finally:
                self._txn_depth -= 1

    @contextlib.contextmanager
    def unit(self, *, readonly: bool = False) -> Iterator[sqlite3.Connection]:
        """A unit of work: one logical operation, read and write, atomic.

        ``internal/specs/SPEC_unit_of_work.md`` §6 step 2. Added ALONGSIDE
        ``transaction()``; nothing is migrated onto it yet, and both are safe to
        use in the same process because both take the same lock and use the same
        connection.

        ⭐ **What it adds over ``transaction()`` is ``BEGIN IMMEDIATE``, and
        that is not a detail.** This class sets no ``isolation_level``, so
        ``sqlite3`` opens a DEFERRED transaction lazily, on the first statement
        that writes. A ``SELECT`` inside ``transaction()`` therefore runs in
        **autocommit, outside the block**. Measured on this class:

            with db.transaction() as conn:
                before = conn.execute("SELECT last_seen ...").fetchone()[0]
                # conn.in_transaction is False here.
                # another connection commits last_seen=9999, unblocked
                conn.execute("UPDATE devices SET last_seen=?", (before + 1,))
            # final last_seen == 1001. The other writer's 9999 is GONE.

        A read-then-decide-then-write sequence is exactly the shape every rule
        in this product uses, so that is a silent lost update inside something
        that reads like a transaction. ``BEGIN IMMEDIATE`` takes the write lock
        at the START, so the other writer waits out ``busy_timeout`` instead of
        interleaving, and the read is genuinely inside the transaction.

        ⚠️ The cost is real and is the point: a unit holds the write lock for
        its whole body, so its body must stay short. ⛔ A unit MUST NOT be held
        across an external call -- see §4 of the spec. That is what the outbox
        is for.

        ``readonly=True`` issues a plain ``BEGIN``. It cannot deadlock a writer
        and does not take the write lock; use it when the block only reads.

        ⛔ **Nesting is refused**, for the same reason ``transaction()`` refuses
        it, and the two share one depth counter so interleaving them is refused
        too. ⛔ **Exceptions roll back and propagate**, always. A lock timeout,
        disk-full or integrity error is never converted into a return value: a
        caller that could not write has to find out.
        """
        with self._lock:
            if self._txn_depth:
                raise RuntimeError(
                    "Database.unit() cannot nest, and cannot open inside "
                    "Database.transaction(): the inner block's exit would "
                    "COMMIT the outer block's partial work instead of nesting. "
                    "Pass the connection you already have down to the inner "
                    "code, or split the work into separate units."
                )
            self._txn_depth += 1
            # ⛔ The `try` opens IMMEDIATELY after the increment, exactly as
            # `transaction()` does, and NOTHING may be placed between them.
            # Everything below can raise -- a closed connection raises
            # `ProgrammingError` on either isolation_level access -- and a raise
            # in that gap used to skip the decrement and leave the depth at 1
            # FOREVER. The Database was then wedged: every later `transaction()`
            # was refused with "already open on this thread" and every later
            # `unit()` with "cannot nest", neither of which was the cause.
            try:
                # ⛔ Manual transaction control, restored in the inner
                # `finally`. With the default `isolation_level=''` sqlite3
                # inserts its own BEGIN before the next write, so an explicit
                # `BEGIN IMMEDIATE` here would raise "cannot start a transaction
                # within a transaction". Setting it to None hands the
                # BEGIN/COMMIT to us. Safe on the shared connection because we
                # hold the RLock for the whole block, so no other thread in this
                # process can reach it meanwhile.
                previous_isolation = self._conn.isolation_level
                self._conn.isolation_level = None
                # ⚠️ The restore is its OWN `finally`, nested INSIDE the
                # depth's. Both used to share one `finally` with the restore
                # first, so a raise in the restore skipped the decrement and
                # wedged the Database the same way from the exit path.
                try:
                    self._conn.execute("BEGIN" if readonly else "BEGIN IMMEDIATE")
                    # ⛔ Install the guard AFTER the BEGIN and restore it in the
                    # same `finally` that restores the isolation level, so a
                    # raise anywhere below cannot leave the Database holding a
                    # proxy. That is Defect A (#279) -- a failed entry leaving
                    # state behind -- reached through a different door.
                    real = self._conn
                    guarded = _UnitConnection(real)
                    self._conn = guarded
                    try:
                        yield guarded
                    except BaseException:
                        # ⚠️ BaseException, not Exception. A KeyboardInterrupt
                        # or a GeneratorExit mid-unit must still roll back;
                        # leaving the transaction open would hold the write lock
                        # until the connection died and block every other
                        # process.
                        real.rollback()
                        raise
                    else:
                        real.commit()
                    finally:
                        # ⛔ The unit's OWN commit/rollback go to the real
                        # connection: the guard refuses both, on purpose.
                        self._conn = real
                finally:
                    self._conn.isolation_level = previous_isolation
            finally:
                self._txn_depth -= 1

    # How many rows one prune batch deletes before releasing the write lock.
    # ⛔ Derived from measurement, not taste. With a single unbounded DELETE,
    # `prune_old_evidence` was measured holding the write lock for **5.67s at
    # 120,000 rows and 16.38s at 200,000** on NVMe SSD, and a second OS process
    # doing ordinary `add_alert` writes LOST 1 and 3 of them respectively --
    # past `busy_timeout`, SQLite gives up and the write is gone. Evidence rows
    # cost ~47us each there, so 1000 is ~50ms of held lock on this hardware and
    # still comfortably sub-second on the far slower SD storage the Pi uses.
    DELETE_BATCH_ROWS = 1000

    # ⛔ Stand aside between batches, for as long as the batch itself took.
    #
    # Batching alone is NOT the property. Measured on a 400,000-row prune:
    # 401 batches, max batch 56.77ms, median 10.20ms -- and **100% of the
    # prune's wall-clock was inside a held lock**, because the loop reacquired
    # immediately. SQLite gives a waiting writer no fairness guarantee, so a
    # second process kept losing the race and still waited 1.57s in the
    # cross-process harness. Shrinking the batch makes that WORSE, not better:
    # more batches means more reacquisitions.
    #
    # Yielding for the batch's own duration gives roughly a 50% duty cycle, so
    # a waiter's next busy-handler retry has an even chance every time. ⭐ It is
    # deliberately proportional rather than a constant: on the slower storage
    # the Pi uses, batches take longer and the yield grows with them, so the
    # duty cycle holds without anyone re-tuning a magic number for that
    # hardware. The cap stops a pathologically slow batch from stalling the
    # prune for minutes.
    _YIELD_CAP_SECONDS = 0.05

    # A prune that never terminates would be worse than one that holds the lock,
    # so the loop is bounded. ⛔ If this is ever hit the shortfall is LOGGED, not
    # swallowed: a maintenance job that silently stops early and reports success
    # is how a retention promise quietly becomes false.
    _DELETE_MAX_BATCHES = 100_000

    def _count_matching(
        self, table: str, where: str, params: Sequence[object]
    ) -> int:
        """How many rows still match, for a prune that stopped early.

        ⛔ Under ``self._lock``. This read is the one a cold read previously
        found taking the connection WITHOUT it, on the failure path whose
        diagnostics have to be the most trustworthy thing in the function.
        Another thread can own a transaction on this same connection, so an
        unguarded read could participate in or observe that thread's
        transaction and report a count that never existed.

        ``self._lock`` and NOT ``transaction()``: this is a read, and opening a
        write transaction to count rows would reacquire exactly the lock
        ``delete_in_batches`` spent its whole design budget learning to hand
        back.

        ⭐ Shared by BOTH early exits, the batch bound and the deadline, so the
        two cannot drift into different locking. The lock discipline here was
        got wrong once already; one copy is what stops it being got wrong again
        in only one of them.
        """
        with self._lock:
            return self._conn.execute(
                f"SELECT COUNT(*) FROM {table} WHERE {where}",  # noqa: S608 - literal
                tuple(params),
            ).fetchone()[0]

    def delete_in_batches(
        self,
        table: str,
        where: str,
        params: Sequence[object],
        *,
        batch_size: int | None = None,
        max_seconds: float | None = None,
    ) -> _BatchResult:
        """Delete matching rows in bounded transactions.

        Returns a :class:`_BatchResult` — ``(deleted, batches, complete)``.
        ⛔ ``complete`` is the field that matters and it is why this is not a
        bare pair: a caller that logs *"Pruned N rows"* after the loop bailed on
        its batch bound has turned a retention promise into a claim nothing
        contradicts. The WARNING inside this method is not enough on its own,
        because the caller's own INFO line is what an operator reads.

        ⛔ **The point is the lock, not the deletion.** One unbounded
        ``DELETE`` holds SQLite's write lock for its whole duration, and the
        poller, the web UI and the ble-bridge are separate processes with
        separate connections — nothing in Python serialises them, so a second
        writer simply waits out ``busy_timeout`` and then loses its write. This
        releases the lock between batches, so the longest hold is one batch
        rather than the whole backlog.

        ⚠️ **This is deliberately NOT atomic**, and that is safe *here* and not
        in general. A prune is idempotent and monotonic: an interrupted one has
        deleted a prefix of the rows it would have deleted, and the next tick
        continues from there. Do not reach for this for a delete whose partial
        application would leave the schema inconsistent.

        ⛔ ``table`` and ``where`` are interpolated into SQL. They must be
        literals written in this repo — never operator input, never a value read
        from the database. ``params`` is the only channel for runtime values.

        The row-count of each batch is bounded by ``batch_size``; ``rowid`` is
        used to pick the batch so the predicate is evaluated once per row rather
        than re-scanning from the start on every pass.

        **Measured, same harness before and after** — the product's prune run
        while a second OS process performed ordinary ``add_alert`` writes:

        ==============  ==============  =============  =============  ===========
        prune           unbounded       + batching     + standing      writes LOST
                        (before)                       aside           before/after
        ==============  ==============  =============  =============  ===========
        evidence 200k   16.38s hold     0.42s hold     **0.18s** hold  3 -> **0**
                        16.38s total    26.57s total   34.19s total
        sightings 2M    5.01s wait      1.57s wait     **0.06s** wait  1 -> **0**
                        7.23s total     21.51s total   50.48s total
        ==============  ==============  =============  =============  ===========

        ⭐ Batching alone was not enough: it took the evidence case to safety but
        left the sightings case waiting **1.57s**, which is only 3x under the
        timeout and would not survive slower storage. Standing aside is what
        bought the two orders of magnitude.

        ⚠️ **THE TRADE, stated because it is real and it runs the other way.**
        Total prune time grows ~2x (evidence) to ~7x (sightings), and the prune
        runs inside ``poll_once`` — so the poller is not polling while it
        happens. The web UI reports the daemon stale at **2x
        ``poll_interval_seconds`` (120s by default)**, so the worst case
        measured here, 50.48s, keeps about 2.4x headroom. ⛔ That headroom is
        finite and this change halved it: a backlog roughly twice the largest
        measured here would breach it, sooner on Pi-class storage.

        ⇒ **The answer is a DEADLINE, not a smaller batch**, and it is now
        built: ``max_seconds`` stops the loop after that much elapsed time,
        returns ``complete=False``, and ``maybe_prune_*`` declines to stamp the
        run so the next tick continues instead of waiting out another interval.
        That is exactly the precedent already set for ``retention_days=None``.

        ⭐ **The value is DERIVED, never guessed.** The earlier objection to
        building this was right about invented constants: picking N without
        measuring a Pi would be tuning by vibe. So N is not invented. The
        failure being prevented is the UI calling the daemon stale, and that
        threshold is already defined as ``2 * poll_interval_seconds``
        (``webui/app.py`` and ``poller.py`` both derive it). The callers pass
        **one** poll interval, which is half of it, leaving the other half for
        the poll work the tick still has to do. Nothing here needs to know how
        fast the storage is, because the bound is on how long we are willing to
        spend rather than on how much we expect to get done.

        ⚠️ It does not perturb any measured case above: the slowest was 50.48s
        against a default deadline of 60s. This is a bound on the tail, not a
        retune of the known-good path.

        ⛔ **At least one batch always runs.** A deadline shorter than a single
        batch must still make progress, or a small value would livelock the
        prune at zero rows forever while every tick reported work.

        ⚠️ ``DELETE_BATCH_ROWS`` is a knob but NOT the one for this: measured,
        every batch was already short (max 56.77ms over 401 batches) while 100%
        of the prune's wall-clock sat inside a held lock. Shrinking the batch
        makes starvation worse, not better.
        """
        if not table.isidentifier():
            raise ValueError(f"table must be a bare identifier, got {table!r}")
        size = self.DELETE_BATCH_ROWS if batch_size is None else batch_size
        if size < 1:
            raise ValueError(f"batch_size must be >= 1, got {size}")

        sql = (
            f"DELETE FROM {table} WHERE rowid IN ("  # noqa: S608 - literal, see docstring
            f"SELECT rowid FROM {table} WHERE {where} LIMIT ?)"
        )
        deleted = 0
        batches = 0
        loop_started = time.monotonic()
        while batches < self._DELETE_MAX_BATCHES:
            started = time.monotonic()
            with self.transaction() as conn:
                n = conn.execute(sql, (*params, size)).rowcount
            held = time.monotonic() - started
            batches += 1
            deleted += n
            if n < size:
                # A short batch means the predicate is exhausted. Checking the
                # COUNT rather than `n == 0` saves one whole extra round trip
                # per prune, which on the common "nothing to delete" tick is the
                # entire cost of the call.
                #
                # ⚠️ "Exhausted" is as of this statement, not forever: another
                # process could insert a matching row a microsecond later. That
                # is fine and deliberate -- a prune is a repeating job, and the
                # next tick takes it. What must NOT happen is reporting
                # completeness we did not achieve, which is what `complete`
                # below is for.
                return _BatchResult(deleted, batches, complete=True)
            # ⛔ Checked AFTER the short-batch return above, so a slow prune that
            # actually finished still reports complete=True. Reaching the
            # deadline is only a failure when rows still match.
            #
            # ⛔ And checked BEFORE the yield below: sleeping and then bailing
            # would hand back time we have already decided not to use.
            if max_seconds is not None and time.monotonic() - loop_started >= max_seconds:
                remaining = self._count_matching(table, where, params)
                logger.warning(
                    "delete_in_batches stopped on its %.1fs deadline on %s after "
                    "%d rows in %d batches; %d still match and the next run "
                    "continues from here",
                    max_seconds,
                    table,
                    deleted,
                    batches,
                    remaining,
                )
                return _BatchResult(deleted, batches, complete=False)
            # Only yield when there is more to do; never after the last batch.
            if held:
                time.sleep(min(held, self._YIELD_CAP_SECONDS))
        remaining = self._count_matching(table, where, params)
        logger.warning(
            "delete_in_batches hit its %d-batch bound on %s after %d rows; "
            "%d still match and will be retried on the next run",
            self._DELETE_MAX_BATCHES,
            table,
            deleted,
            remaining,
        )
        return _BatchResult(deleted, batches, complete=False)

    # Sentinel comment that marks an irreversible migration's down
    # file. The rollback runner detects this string anywhere in the
    # file body and treats the step as schema-version-bookkeeping-
    # only: the migration's schema_migrations row is removed so the
    # operator can continue rolling further back, but no SQL is
    # executed and a WARNING is logged. See migration 010's down for
    # the full rationale.
    _IRREVERSIBLE_MARKER = "IRREVERSIBLE:"

    @staticmethod
    def _is_down_sql(path: Path) -> bool:
        """True for files named ``NNN_<name>_down.sql``."""
        return path.name.endswith("_down.sql")

    def _iter_up_migration_files(self) -> list[Path]:
        """Forward-apply targets: ``NNN_<name>.sql`` only.

        Excludes the paired ``NNN_<name>_down.sql`` rollback files,
        which would otherwise be picked up by the plain ``*.sql``
        glob and applied as forward migrations — disastrous on a
        fresh DB.
        """
        return sorted(
            p for p in self._migrations_dir.glob("*.sql") if not self._is_down_sql(p)
        )

    def _down_sql_path_for(self, version: int) -> Path | None:
        """Return the ``_down.sql`` paired with ``version``, or None.

        Pairs by the leading numeric prefix in the filename: a down
        file for version 011 is anything matching ``011_*_down.sql``.
        The naming convention is ``NNN_<name>_down.sql`` to match the
        forward file ``NNN_<name>.sql``.
        """
        prefix = f"{version:03d}_"
        for path in self._migrations_dir.glob("*_down.sql"):
            if path.name.startswith(prefix):
                return path
        return None

    def _set_wal_mode(self) -> None:
        """Switch to WAL, waiting if another connection is in the way.

        SQLite does not call the busy handler for this switch: two programs
        starting on a new database would leave one with "database is locked".

        The wait can be up to 10 s: tries are made for 5 s, and the last one
        may itself sit in SQLite's own 5 s wait.
        """
        deadline = time.monotonic() + 5.0
        while True:
            try:
                self._conn.execute("PRAGMA journal_mode = WAL")
                return
            except sqlite3.OperationalError as exc:
                if not self._is_lock_contention(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)

    def _apply_migrations(self) -> None:
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations("
            "version INTEGER PRIMARY KEY, "
            "applied_at INTEGER NOT NULL)"
        )
        self._conn.commit()
        # Nothing to do is the normal start, and it takes no lock.
        if not self._pending_migrations():
            return
        with _upgrade_lock(self._path):
            # Read again: another process may have upgraded while we waited.
            for version, sql_path in self._pending_migrations():
                statements, foreign_keys = _migration_statements(
                    sql_path.read_text(encoding="utf-8"), sql_path.name
                )
                try:
                    with self._one_transaction(foreign_keys):
                        # Read a third time, for a system with no upgrade lock.
                        if version in self.applied_versions():
                            continue
                        before = self._table_column_sets()
                        for statement in statements:
                            self._conn.execute(statement)
                        self._assert_no_columns_lost(before, version, sql_path.name)
                        self._record_migration(version)
                except sqlite3.OperationalError as exc:
                    text = str(exc)
                    if "already exists" not in text and "duplicate column name" not in text:
                        raise
                    self._repair_missing_row(version, sql_path.name, exc)

    @contextlib.contextmanager
    def _one_transaction(self, foreign_keys: bool) -> Iterator[None]:
        """Run the body as one transaction: all of it is kept, or none of it.

        A program killed inside leaves the database as it was before.
        """
        previous = self._conn.isolation_level
        self._conn.isolation_level = None  # sqlite3 must not begin or commit for us
        try:
            if not foreign_keys:
                self._conn.execute("PRAGMA foreign_keys = OFF")
            self._conn.execute("BEGIN IMMEDIATE")
            yield
            self._conn.execute("COMMIT")
        finally:
            # A full disk can have rolled back already.
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.isolation_level = previous

    def _record_migration(self, version: int) -> None:
        self._conn.execute(
            "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
            (version, int(time.time())),
        )

    def _repair_missing_row(self, version: int, filename: str, exc: sqlite3.Error) -> None:
        """Finish a migration that an older release ran but never recorded.

        Those releases wrote the row after the SQL, so a kill in between left
        the change without its row. Add the row only when that is certain: no
        later migration is recorded, the migration ends by changing the schema
        (so its data changes ran before that), and the schema is exactly what
        the migrations up to this one build. Otherwise raise.
        """
        files = {int(p.name.split("_", 1)[0]): p for p in self._iter_up_migration_files()}
        reference = sqlite3.connect(":memory:")
        try:
            for number in sorted(files):
                if number > version:
                    break
                statements, _ = _migration_statements(files[number].read_text(encoding="utf-8"))
                for statement in statements:
                    reference.execute(statement)
            last = _sql_without_comments(statements[-1]).split()[0].upper()
            certain = (
                last in ("CREATE", "ALTER")
                and all(v < version for v in self.applied_versions())
                and _schema_of(self._conn) == _schema_of(reference)
            )
        finally:
            reference.close()
        if not certain:
            raise sqlite3.OperationalError(
                f"cannot upgrade: migration {version} ({filename}) is not recorded, "
                f"but some of it is already in the database, and it is not certain "
                f"that all of it is. Nothing was changed. Restore a backup of the "
                f"database. ({exc})"
            ) from exc
        self._record_migration(version)
        self._conn.commit()
        logger.warning(
            "migration %d (%s) was already applied but not recorded; recorded it now",
            version,
            filename,
        )

    def _pending_migrations(self) -> list[tuple[int, Path]]:
        applied = {row[0] for row in self._conn.execute("SELECT version FROM schema_migrations")}
        numbered = ((int(p.name.split("_", 1)[0]), p) for p in self._iter_up_migration_files())
        return [(version, p) for version, p in numbered if version not in applied]

    def _table_column_sets(self) -> dict[str, set[str]]:
        """``{table: {column, ...}}`` for every table currently in the DB."""
        out: dict[str, set[str]] = {}
        for (table,) in self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ):
            # As a parameter: a user's table name may need quotes.
            columns = self._conn.execute("SELECT name FROM pragma_table_info(?)", (table,))
            out[table] = {row[0] for row in columns}
        return out

    def _assert_no_columns_lost(
        self, before: dict[str, set[str]], version: int, filename: str
    ) -> None:
        """Refuse to stamp a forward migration that DROPPED a column.

        ⛔ A forward migration must never remove a column from a table that
        survives it. Verified against the whole chain: stepping migrations
        001..HEAD in order over an empty database produces **zero** column
        losses, so this can only fire on the defect it exists to catch.

        🪤 The defect it exists to catch, measured. Six migrations rebuild a
        table because SQLite cannot ALTER a CHECK constraint (011, 013, 014,
        019, 020, 021), and each one's ``INSERT ... SELECT`` enumerates the
        columns **as of its own version**. Migration 014 lists ten; migration
        023 later adds ``devices.ble_device_class``. Replaying 014 against a
        head database therefore rebuilds ``devices`` from the 014-era list and
        silently drops that column, taking every stored Apple Continuity
        classification with it -- no exception, no warning, and the daemon
        starts happily one column short.

        ⛔ **This cannot be fixed in 014's SQL, and that was verified rather
        than assumed.** Adding ``ble_device_class`` to 014's list breaks a
        fresh migrate-to-head with ``no such column: ble_device_class``,
        because 023 has not run when 014 executes. A historical migration
        cannot reference a later migration's schema, so the SQL must stay
        frozen and the check has to live here, in the runner, where both
        schemas are observable.

        ⇒ Silent data loss becomes a loud refusal to stamp. The operator gets
        a named column and a named migration instead of a quietly shorter
        table.
        """
        after = self._table_column_sets()
        lost: dict[str, list[str]] = {}
        for table, columns in before.items():
            if table not in after:
                # The table itself is gone. That is a different (and
                # legitimate) shape -- a rebuild renames a scratch table over
                # the original, and a real drop is the migration's stated job.
                continue
            missing = columns - after[table]
            if missing:
                lost[table] = sorted(missing)
        if lost:
            raise RuntimeError(
                f"migration {version} ({filename}) removed columns that existed "
                f"before it ran: {lost}. A forward migration must never drop a "
                f"column from a surviving table. This is the table-rebuild "
                f"pattern replaying against a newer schema: the migration's "
                f"INSERT enumerates the columns as of its own version, so every "
                f"column added later is silently discarded. Refusing to stamp "
                f"it rather than starting with a quietly shorter table."
            )

    def rollback_to(self, target_version: int) -> list[int]:
        """Roll the DB back to ``target_version`` (exclusive-of-target).

        Applies the paired ``_down.sql`` for every applied migration
        whose version is strictly greater than ``target_version``, in
        descending order. Each step's SQL and the removal of its
        ``schema_migrations`` row are one transaction. Holds the upgrade lock.

        ``target_version=0`` rolls everything back, leaving an empty
        DB except for the ``schema_migrations`` bookkeeping table.

        Irreversible migrations (down files marked with
        ``IRREVERSIBLE:``) are SKIPPED at the SQL layer: the runner
        logs a WARNING explaining that the data state cannot be
        recovered, removes the ``schema_migrations`` row anyway so
        the rollback chain can continue, and proceeds. The operator
        is expected to have restored from backup beforehand if the
        data state matters.

        Conditional-reverse migrations (the table-rebuild downs for
        011, 013, 014, 019) raise ``sqlite3.IntegrityError`` if rows
        of the now-disallowed type exist. That error propagates
        unchanged; the current step's transaction is rolled back,
        no ``schema_migrations`` row is removed, and the
        operator can either delete the offending rows or restore
        from backup before re-invoking rollback.

        Raises ``RuntimeError``, before any step, for a database with a version
        newer than this release's newest migration.

        Returns the ordered list of versions actually rolled back
        (skipping versions for which no down file exists, with a
        WARNING logged — that case is a packaging bug, not an
        operator-facing situation).
        """
        if target_version < 0:
            raise ValueError(f"target_version must be >= 0, got {target_version}")
        with _upgrade_lock(self._path):
            applied = self.applied_versions()
            known = max(int(p.name.split("_", 1)[0]) for p in self._iter_up_migration_files())
            if applied and applied[-1] > known:
                raise RuntimeError(
                    f"the database is at version {applied[-1]} and this release knows "
                    f"only up to {known}: roll back with the release that made it. "
                    f"Nothing was changed."
                )
            return [
                self._roll_back_one(version)
                for version in reversed(applied)
                if version > target_version
            ]

    def _roll_back_one(self, version: int) -> int:
        """Undo one migration and remove its row, as one transaction."""
        down_path = self._down_sql_path_for(version)
        statements: list[str] = []
        foreign_keys = True
        if down_path is None:
            logger.warning(
                "rollback: no _down.sql found for migration %03d; skipping. "
                "This is a packaging bug — every migration should ship a "
                "paired down file. Removing schema_migrations row anyway so "
                "the rollback chain can continue.",
                version,
            )
        else:
            sql = down_path.read_text(encoding="utf-8")
            if self._IRREVERSIBLE_MARKER in sql:
                logger.warning(
                    "rollback: migration %03d is IRREVERSIBLE (%s). The data "
                    "state changed by this migration cannot be recovered from "
                    "the current DB; if the original state matters, restore "
                    "from a backup taken before %03d applied. Removing "
                    "schema_migrations row so the chain continues; no SQL "
                    "executed for this step.",
                    version,
                    down_path.name,
                    version,
                )
            else:
                statements, foreign_keys = _migration_statements(sql, down_path.name)
        try:
            with self._one_transaction(foreign_keys):
                for statement in statements:
                    self._conn.execute(statement)
                self._conn.execute("DELETE FROM schema_migrations WHERE version = ?", (version,))
        except sqlite3.Error:
            logger.error(
                "rollback: SQL error at version %03d; that step was not applied. "
                "Operator action required: see docs/CONFIGURATION.md rollback section.",
                version,
            )
            raise
        return version

    def applied_versions(self) -> list[int]:
        """Return the sorted ascending list of applied migration versions."""
        return sorted(
            row[0] for row in self._conn.execute("SELECT version FROM schema_migrations")
        )

    def upsert_device(
        self,
        mac: str,
        device_type: str,
        oui_vendor: str | None,
        is_randomized: int,
        now_ts: int,
        ble_device_class: str | None = None,
    ) -> None:
        with self._lock, self._conn:
            # A NEW device is owed its first-seen alerts until
            # process_observation returns. Same transaction as the device row,
            # so a crash cannot keep one and lose the other.
            self._conn.execute(
                "INSERT OR IGNORE INTO poller_state(key, value) "
                "SELECT ?, '1' WHERE NOT EXISTS (SELECT 1 FROM devices WHERE mac = ?)",
                (FIRST_SEEN_OWED_PREFIX + mac, mac),
            )
            self._conn.execute(
                """
                INSERT INTO devices(
                    mac, device_type, first_seen, last_seen,
                    sighting_count, oui_vendor, is_randomized, ble_device_class
                )
                VALUES (?, ?, ?, ?, 1, ?, ?, ?)
                ON CONFLICT(mac) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    sighting_count = devices.sighting_count + 1,
                    -- Coalescing, NOT clobbering: adverts are intermittent, so
                    -- a later capture that decodes to NULL must not erase a
                    -- class we already learned. A non-NULL new value wins.
                    ble_device_class = COALESCE(
                        excluded.ble_device_class, devices.ble_device_class
                    )
                """,
                (
                    mac,
                    device_type,
                    now_ts,
                    now_ts,
                    oui_vendor,
                    is_randomized,
                    ble_device_class,
                ),
            )

    PROBE_SSIDS_PER_DEVICE_CAP = 50
    #: Bounded retries for the probe_ssids read-CAS-retry (Finding 64). A miss
    #: means another writer merged first; the retry re-reads and merges on top
    #: of their result. A CAS-miss UPDATE has already taken the write lock, so
    #: attempt 2 settles it -- this bound exists so a pathological case cannot
    #: spin, not because 4 rounds are expected.
    MERGE_PROBE_SSIDS_MAX_ATTEMPTS = 4

    # Upper bound on the device list materialized per SSID on the
    # SSID-grouped /probes view. The true per-SSID device count is
    # always shown; this only bounds how many device identities a
    # single reveal renders at once, so one very popular network can't
    # balloon the page. The webui surfaces a "+N more" note when the
    # true count exceeds this.
    PROBE_SSID_DEVICES_CAP = 50

    def merge_device_probe_ssids(
        self,
        mac: str,
        new_ssids: list[str] | tuple[str, ...],
        *,
        cap: int = PROBE_SSIDS_PER_DEVICE_CAP,
    ) -> tuple[int, bool]:
        """Merge new probe SSIDs into the device's stored JSON list.

        The merge is order-preserving and de-duplicating: existing
        SSIDs come first, then any new strings not already present, in
        the order observed. The resulting list is truncated to ``cap``
        entries; the second tuple element indicates whether truncation
        actually happened so the caller can emit a warning.

        Returns ``(stored_count, truncated)``.

        ⛔ **Finding 64. This is a read-modify-write and it has TWO writers.**
        The merge happens in Python between a ``SELECT`` and an ``UPDATE``, and
        ``Database`` sets no ``isolation_level``, so ``sqlite3`` implicitly
        ``BEGIN``s only before DML -- **the SELECT runs in AUTOCOMMIT, outside
        the UPDATE's transaction**, and ``with self._conn:`` does not begin
        eagerly. ``process_observation`` reaches this from the poll loop AND
        from the ``ble-bridge`` thread, which holds its own ``Database`` on its
        own connection, so ``self._lock`` does not serialise them. Both read the
        same list; the second write won whole. Measured, injection asserted at
        both writers:

            CONTROL   sequential   ['home-wifi', 'from-poller', 'from-bridge']
            TREATMENT interleaved  ['home-wifi', 'from-poller']

        ⚠️ It LOST rather than raising ``database is locked``, which is what
        confirmed the read sits outside the transaction.

        ⭐ The fix is a **read-CAS-retry**, not a bare CAS, and the difference is
        the whole point. A bare compare-and-swap makes the loser return having
        *silently not merged* -- the same silent evidence loss in a new costume,
        which is why this was registered and deliberately left unfixed for a
        round rather than patched with the obvious guard. Re-reading and
        re-merging is what makes the loser's SSIDs survive too.

        The ``UPDATE`` re-asserts the exact value the merge was computed from
        (``probe_ssids IS ?`` -- ``IS`` so a NULL matches a NULL). On a miss,
        another writer got there first and we merge again on top of THEIR
        result.

        ⚠️ Convergence is not merely hoped for: a CAS-miss ``UPDATE`` has already
        opened a write transaction, so the retry's ``SELECT`` reads inside it and
        no other connection can commit underneath the second attempt. In
        practice this settles on attempt 2.

        ⛔ On exhaustion it does NOT claim the merge happened. It re-reads and
        returns what is ACTUALLY stored, and logs a warning naming the loss --
        because a silently dropped SSID is the defect, and a return value that
        overstates what was stored would be the same defect one layer up.
        """
        with self._lock, self._conn:
            warned_unusable = False
            for _attempt in range(1, self.MERGE_PROBE_SSIDS_MAX_ATTEMPTS + 1):
                row = self._conn.execute(
                    "SELECT probe_ssids FROM devices WHERE mac = ?", (mac,)
                ).fetchone()
                if row is None:
                    return (0, False)
                raw = row["probe_ssids"]
                existing: list[str] = []
                if raw:
                    # ⛔ An unusable stored value is LOGGED, because the next line
                    # overwrites it and the operator would otherwise never know.
                    # Measured: a corrupt blob (`{not json`) and a merely
                    # WRONG-SHAPED one (`{"ssid": "x"}`, `"x"`, `123`) both end up
                    # as `[]`, and the UPDATE below writes that back -- so the
                    # original is gone and the result is indistinguishable from the
                    # legitimate "this device has never probed anything". With no
                    # new SSIDs to merge the column is set to NULL outright.
                    #
                    # ⚠️ Note the wrong-shape cases never reach the `except` at all:
                    # they decode fine and simply are not lists. A report describing
                    # this as "a bare except" is describing the wrong mechanism.
                    #
                    # Overwriting is still the right call -- keeping an unreadable
                    # blob would strand the column forever -- so the fix is to stop
                    # it being SILENT, not to stop it happening.
                    unusable = False
                    try:
                        decoded = json.loads(raw)
                        if isinstance(decoded, list):
                            existing = [s for s in decoded if isinstance(s, str)]
                        else:
                            unusable = True
                    except (json.JSONDecodeError, TypeError, ValueError):
                        unusable = True
                    if unusable and not warned_unusable:
                        # Once per call, not once per retry -- a CAS miss must not
                        # multiply an operator-facing warning about one bad value.
                        warned_unusable = True
                        logger.warning(
                            "device %s had an unreadable probe_ssids value (%.60r); "
                            "it cannot be merged and is being replaced, so any SSIDs "
                            "it held are lost",
                            mac,
                            raw,
                        )
                merged: list[str] = list(existing)
                seen: set[str] = set(existing)
                for ssid in new_ssids:
                    if not isinstance(ssid, str) or not ssid:
                        continue
                    if ssid in seen:
                        continue
                    seen.add(ssid)
                    merged.append(ssid)
                truncated = len(merged) > cap
                if truncated:
                    merged = merged[:cap]
                payload = json.dumps(merged) if merged else None
                cur = self._conn.execute(
                    "UPDATE devices SET probe_ssids = ? "
                    "WHERE mac = ? AND probe_ssids IS ?",
                    (payload, mac, raw),
                )
                if cur.rowcount == 1:
                    return (len(merged), truncated)
                # CAS miss: another writer merged between our SELECT and this
                # UPDATE. Loop and merge again on top of THEIR result, so their
                # SSIDs and ours both survive.
            # Exhausted. Report what is ACTUALLY stored, never what we hoped to
            # store, and make the loss visible.
            stored_row = self._conn.execute(
                "SELECT probe_ssids FROM devices WHERE mac = ?", (mac,)
            ).fetchone()
            stored_now: list[str] = []
            if stored_row is not None and stored_row["probe_ssids"]:
                  try:
                    decoded_now = json.loads(stored_row["probe_ssids"])
                    if isinstance(decoded_now, list):
                          stored_now = [s for s in decoded_now if isinstance(s, str)]
                  except (json.JSONDecodeError, TypeError, ValueError):
                    stored_now = []
            dropped = [s for s in new_ssids if isinstance(s, str) and s and s not in stored_now]
            logger.warning(
                "probe_ssids merge for %s lost the write race %d times and gave "
                "up; %d SSID(s) were NOT stored (%.80r). The device row is intact "
                "and holds %d.",
                mac,
                self.MERGE_PROBE_SSIDS_MAX_ATTEMPTS,
                len(dropped),
                dropped,
                len(stored_now),
            )
            return (len(stored_now), False)

    def update_device_ble_name(self, mac: str, ble_name: str) -> None:
        """Set the device's BLE friendly name. Latest write wins."""
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE devices SET ble_name = ? WHERE mac = ?",
                (ble_name, mac),
            )

    def insert_sighting(
        self,
        mac: str,
        ts: int,
        rssi: int | None,
        ssid: str | None,
        location_id: str,
        gps: tuple[float | None, float | None, float | None] = (None, None, None),
    ) -> int:
        """``gps`` is the receiver's (lat, lon, alt) fix, or Nones without one.

        It is stored only while the GPS switch is on. The switch is checked in
        the same step as the write.
        """
        lat, lon, alt = gps
        # One CASE per value: the value if the switch is exactly "1", else NULL.
        if_on = "CASE WHEN (SELECT value FROM poller_state WHERE key = ?) = '1' THEN ? END"
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO sightings(mac, ts, rssi, ssid, location_id, gps_lat, gps_lon, gps_alt)"
                f" VALUES (?, ?, ?, ?, ?, {if_on}, {if_on}, {if_on})",
                (
                    mac, ts, rssi, ssid, location_id,
                    SIGHTING_GPS_KEY, lat, SIGHTING_GPS_KEY, lon, SIGHTING_GPS_KEY, alt,
                ),
            )
            return cur.lastrowid

    def sighting_gps_summary(self) -> dict:
        """How many sightings carry a stored position, and the newest one's ts."""
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n, MAX(ts) AS last_ts FROM sightings WHERE gps_lat IS NOT NULL"
            ).fetchone()
        return {"count": int(row["n"]), "last_ts": row["last_ts"]}

    def evidence_gps_count(self) -> int:
        """Alert evidence rows holding a position (``evidence_store_gps``)."""
        return self._conn.execute(
            "SELECT COUNT(*) FROM evidence_snapshots WHERE gps_lat IS NOT NULL"
        ).fetchone()[0]

    def clear_sighting_gps(self) -> tuple[int, bool]:
        """Blank every sighting's position and scrub the old values from disk.

        A plain UPDATE leaves the old coordinates in freed page space and in
        the write-ahead log. ``secure_delete`` zeroes the first and the
        TRUNCATE checkpoint empties the second. Returns the rows that had a fix,
        and False when a busy reader kept the log from being emptied.
        """
        with self._lock:
            # Some SQLite builds already default to on: restore, never just turn off.
            previous = int(self._conn.execute("PRAGMA secure_delete").fetchone()[0])
            self._conn.execute("PRAGMA secure_delete = ON")
            try:
                with self._conn:
                    cur = self._conn.execute(
                        "UPDATE sightings SET gps_lat = NULL, gps_lon = NULL, gps_alt = NULL"
                        " WHERE gps_lat IS NOT NULL OR gps_lon IS NOT NULL OR gps_alt IS NOT NULL"
                    )
                busy = self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]
            finally:
                self._conn.execute(f"PRAGMA secure_delete = {previous}")
        if busy:
            logger.warning(
                "positions were deleted, but another process was using the database, so the "
                "old values stay in its write-ahead log until every Lynceus service is restarted"
            )
        return cur.rowcount, not busy

    def ensure_location(self, location_id: str, label: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO locations(id, label) VALUES (?, ?) "
                "ON CONFLICT(id) DO UPDATE SET label = excluded.label",
                (location_id, label),
            )

    def get_device(self, mac: str) -> dict | None:
        row = self._conn.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
        return dict(row) if row else None

    def list_recent_sightings(self, since_ts: int) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM sightings WHERE ts >= ? ORDER BY ts ASC", (since_ts,)
        ).fetchall()
        return [dict(r) for r in rows]

    def add_alert(
        self,
        ts: int,
        rule_name: str,
        mac: str | None,
        message: str,
        severity: str,
        matched_watchlist_id: int | None = None,
        rule_type: str | None = None,
        evidence: tuple | None = None,
    ) -> int:
        # rule_type is the categorical RuleHit.rule_type literal
        # ('watchlist_mac', 'watchlist_oui', ...). Migration 015
        # added the column NULL-able; rows written pre-rc5 carry
        # NULL, which is honest about their unknown rule_type --
        # the rule_name -> rule_type mapping requires the loaded
        # ruleset and isn't recoverable retroactively. Always
        # passed from poller.py for new alerts.
        return self._write_alert(
            lambda: self._insert_alert_row(
                ts=ts,
                rule_name=rule_name,
                mac=mac,
                message=message,
                severity=severity,
                matched_watchlist_id=matched_watchlist_id,
                rule_type=rule_type,
            ),
            evidence,
        )

    def add_alert_if_none_since(
        self,
        *,
        ts: int,
        rule_name: str,
        mac: str | None,
        message: str,
        severity: str,
        matched_watchlist_id: int | None,
        rule_type: str | None,
        since_ts: int,
        rule_quiet_since: int | None = None,
        evidence: tuple | None = None,
    ) -> int | None:
        """Write the alert ONLY if no alert for this rule+mac exists since
        ``since_ts``. Returns the new id, or ``None`` when another writer got
        there first -- in which case NOTHING is written and the caller must not
        notify.

        ⛔ Finding 58. The caller's dedup was a read
        (``get_recent_alert_for_rule_and_mac``) followed by a separate
        ``add_alert``, and the read is not re-asserted at the write.
        ``process_observation`` runs concurrently in the poll loop AND in the
        ``ble-bridge`` thread, which holds its own ``Database`` on its own
        connection, so the per-instance lock does not serialise them. Both could
        see "nothing recent" and both insert. Measured, one detection delivered
        to both writers:

            CONTROL   sequential, one connection    alerts=1  sent=1
            TREATMENT two connections, interleaved  alerts=2  sent=2

        The ``NOT EXISTS`` runs inside the same statement as the INSERT, so the
        check and the write cannot be separated.

        ⚠️ **This is ONLY for the "nothing recent, write a new one" arm.** The
        dedup's other arms -- *delivered* → skip, *undelivered with attempts
        spent* → skip, *undelivered with attempts left* → **reuse the row and
        retry** -- are the caller's and are deliberately untouched. Routing the
        retry arm through here would turn a re-send into a silent skip and
        reinstate Wave 5 Finding 12, where one failed send swallowed the alert
        for the whole window.

        ``rule_quiet_since`` additionally refuses the write when ANY alert for
        this rule, whatever its MAC, exists since then. Home presence uses it
        for its cooldown: as a separate read it raced the same two writers.

        ⚠️ The NULL-mac predicate is duplicated from
        ``get_recent_alert_for_rule_and_mac`` rather than shared, because the
        two must agree exactly: a mismatch would make this method's idea of
        "recent" differ from the caller's, and the dedup would silently stop
        matching. It is asserted equal by
        ``test_the_conditional_insert_and_the_dedup_read_agree_on_recent``.
        """
        for name, value in (("ts", ts), ("since_ts", since_ts)):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{name} must be an int (epoch seconds)")

        def insert() -> int | None:
            cur = self._conn.execute(
                """
                INSERT INTO alerts(ts, rule_name, mac, message, severity,
                                   matched_watchlist_id, rule_type)
                SELECT ?, ?, ?, ?, ?, ?, ?
                WHERE NOT EXISTS (
                    SELECT 1 FROM alerts
                    WHERE rule_name = ?
                      AND ts >= ?
                      AND ((? IS NOT NULL AND mac = ?) OR (? IS NULL AND mac IS NULL))
                )
                AND NOT (? IS NOT NULL AND EXISTS (
                    SELECT 1 FROM alerts WHERE rule_name = ? AND ts >= ?
                ))
                """,
                (
                    ts, rule_name, mac, message, severity,
                    matched_watchlist_id, rule_type,
                    rule_name, since_ts, mac, mac, mac,
                    rule_quiet_since, rule_name, rule_quiet_since,
                ),
            )
            if cur.rowcount == 0:
                return None
            return cur.lastrowid

        return self._write_alert(insert, evidence)

    def _write_alert(self, insert, evidence: tuple | None) -> int | None:
        """Run ``insert`` and save the evidence row in the same transaction.

        Evidence never costs the alert: if its insert fails, the whole
        transaction rolls back and the alert is written again without it.
        """
        with self._lock:
            evidence_error = None
            try:
                with self._conn:
                    alert_id = insert()
                    if alert_id is not None and evidence is not None:
                        try:
                            insert_evidence_row(self._conn, alert_id, evidence)
                        except Exception as exc:
                            evidence_error = exc
                            raise
                return alert_id
            except Exception:
                if evidence_error is None:
                    raise
            # Type name only: the message can carry values from the record.
            logger.warning(
                "Failed to save evidence, writing the alert without it: %s",
                type(evidence_error).__name__,
            )
            with self._conn:
                return insert()

    def _insert_alert_row(
        self,
        *,
        ts: int,
        rule_name: str,
        mac: str | None,
        message: str,
        severity: str,
        matched_watchlist_id: int | None,
        rule_type: str | None,
    ) -> int:
        """The bare alerts INSERT, with NO transaction of its own.

        ⛔ The caller MUST already hold ``self._lock`` and be inside
        ``with self._conn:``. Split out of ``add_alert`` so
        ``add_watchful_escalation_alert`` can write an alert row and its
        generation reservation in ONE transaction (Finding 44).

        ⚠️ Do not "simplify" that caller by having it call ``add_alert``
        instead. ``sqlite3``'s connection context manager COMMITS when the
        block exits, so a nested ``with self._conn:`` commits the outer
        block's partial work -- which would reinstate exactly the
        two-transaction split this exists to remove.
        """
        cur = self._conn.execute(
            "INSERT INTO alerts(ts, rule_name, mac, message, severity, "
            "matched_watchlist_id, rule_type) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                ts,
                rule_name,
                mac,
                message,
                severity,
                matched_watchlist_id,
                rule_type,
            ),
        )
        return cur.lastrowid

    def _lookup_simple_watchlist_match(
        self, pattern_type: str, pattern: str
    ) -> ResolvedWatchlistMatch | None:
        """Single shared SELECT for the four pattern-equality rule_types.

        Backs both ``resolve_matched_watchlist_id`` (annotation path,
        which only needs the row id) and the four
        ``resolve_matched_*_for_eval`` matchers (the DB-delegated
        eval path, which needs id + severity + device_category).
        Sharing the SQL keeps the two callers from drifting — adding
        a column projection here flows to both at once.

        The LEFT JOIN onto ``watchlist_metadata`` surfaces
        ``device_category``, ``vendor`` (projected as
        ``manufacturer``), and ``argus_record_id`` for the runtime
        overrides layer. The JOIN is single-row indexed on
        ``watchlist_id`` (FK target carries an automatic index in
        SQLite); cost is negligible vs the primary equality lookup
        on (pattern_type, pattern). All three are NULL for rows
        lacking a metadata row (the 63 bundled default_watchlist
        rows that pre-date the Argus metadata schema), which the
        runtime layer treats as pass-through.

        Returns None for falsy ``pattern`` so callers can pass through
        unfiltered observation fields without pre-checking.
        """
        if not pattern:
            return None
        row = self._conn.execute(
            "SELECT w.id AS id, w.severity AS severity, "
            "m.device_category AS device_category, "
            "m.vendor AS manufacturer, "
            "m.argus_record_id AS argus_record_id "
            "FROM watchlist w "
            "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id "
            "WHERE w.pattern_type = ? AND w.pattern = ? LIMIT 1",
            (pattern_type, pattern),
        ).fetchone()
        if row is None:
            return None
        return ResolvedWatchlistMatch(
            watchlist_id=int(row["id"]),
            severity=str(row["severity"]),
            device_category=(
                str(row["device_category"]) if row["device_category"] is not None else None
            ),
            manufacturer=(
                str(row["manufacturer"]) if row["manufacturer"] is not None else None
            ),
            argus_record_id=(
                str(row["argus_record_id"]) if row["argus_record_id"] is not None else None
            ),
        )

    def _lookup_drone_id_prefix_match(
        self, captured: str
    ) -> ResolvedWatchlistMatch | None:
        """Longest drone_id_prefix watchlist row that LEADS ``captured``.

        Argus MAC-357: watchlist.pattern for 'drone_id_prefix' stores
        the Longest Common Prefix of a registered serial range, so a
        captured Remote-ID serial matches when it *starts with* a
        stored prefix — not on equality. A real wire serial is longer
        than the stored prefix, so the equality lookup the sibling
        matchers use (``_lookup_simple_watchlist_match``) would miss
        every device; this is the load-bearing correction. When several
        prefixes lead the same serial (a manufacturer-level '1581F' and
        a model-level '1581F836'), the LONGEST wins: it is the
        most-specific attribution and carries the correct
        severity/identity — ``ORDER BY length DESC LIMIT 1`` selects it.

        The prefix test is ``substr(captured, 1, length(pattern)) =
        pattern`` rather than a LIKE: the binary ``=`` keeps the
        case-sensitivity the equality matcher had (SQLite LIKE is
        ASCII-case-insensitive, which would silently let a lowercase
        serial match), and it carries no '%'/'_' wildcard
        metacharacters to escape. The drone_id_prefix slice is ~427
        rows, so the length-ordered scan is negligible. Kept separate
        from ``_lookup_simple_watchlist_match`` so the equality
        semantics of every other pattern_type are untouched.

        Returns None for falsy ``captured``.
        """
        if not captured:
            return None
        row = self._conn.execute(
            "SELECT w.id AS id, w.severity AS severity, "
            "m.device_category AS device_category, "
            "m.vendor AS manufacturer, "
            "m.argus_record_id AS argus_record_id "
            "FROM watchlist w "
            "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id "
            "WHERE w.pattern_type = 'drone_id_prefix' "
            "AND substr(?, 1, length(w.pattern)) = w.pattern "
            "ORDER BY length(w.pattern) DESC LIMIT 1",
            (captured,),
        ).fetchone()
        if row is None:
            return None
        return ResolvedWatchlistMatch(
            watchlist_id=int(row["id"]),
            severity=str(row["severity"]),
            device_category=(
                str(row["device_category"]) if row["device_category"] is not None else None
            ),
            manufacturer=(
                str(row["manufacturer"]) if row["manufacturer"] is not None else None
            ),
            argus_record_id=(
                str(row["argus_record_id"]) if row["argus_record_id"] is not None else None
            ),
        )

    def resolve_matched_watchlist_id(
        self,
        *,
        mac: str | None,
        ssid: str | None = None,
        ble_service_uuids: tuple[str, ...] = (),
        ble_manufacturer_id: str | None = None,
        drone_id_prefix: str | None = None,
        ble_local_name: str | None = None,
    ) -> int | None:
        """Pick the most-specific watchlist row matching this observation.

        Tiebreaker order:
          mac > oui > ble_manufacturer_id > mac_range >
          drone_id_prefix > ble_local_name > ssid > ssid_pattern >
          ble_uuid

        Returns the watchlist row id, or None when no row matches.

        mac_range falls after oui so an operator-curated oui rule still
        takes precedence over a bulk-imported Argus mac_range covering
        the same OUI — the IEEE design forbids the two overlapping for
        the same MAC, so in practice oui and mac_range are disjoint,
        but the ordering is conservative.

        ble_manufacturer_id slots between oui and mac_range — same
        "vendor-level identifier" specificity tier as oui (the BLE
        Company Identifier is the BLE-side analogue of the IEEE OUI,
        16-bit instead of 24-bit), and only meaningful on BLE
        observations where the upstream extractor populated it. A
        mac/oui hit always wins because both are stronger evidence
        for *this specific device* than a vendor-wide BLE company id.

        drone_id_prefix slots between mac_range and ble_local_name —
        a device serial prefix is more identifier-specific than a
        BLE friendly name but less so than a covered MAC range;
        falling after mac_range mirrors the oui-before-mac_range
        pattern (a curated mac_range catching the device's MAC takes
        precedence over a Remote-ID serial that may have been
        spoofed).

        ble_local_name slots between drone_id_prefix and ssid — a BLE
        Core Spec §4.5.2 Complete Local Name is operator-vendor-
        identifying (Flock's 'Penguin' / 'FS Ext Battery' / 'Flock*'
        family) but less unique than a Remote-ID serial number prefix,
        and slightly more identifier-specific than a free-form SSID
        which is also operator-vendor-identifying but lives on the
        Wi-Fi side. Both ble_local_name and ssid require their
        respective capture flags (capture.ble_friendly_names /
        capture.probe_ssids); the field is None when the flag is off,
        which short-circuits this branch to no-op.

        Each new branch is no-op when the observation carries None
        for the corresponding field, which is the default for every
        code path that doesn't go through kismet.parse_kismet_device's
        extraction layer.
        """
        if mac is not None:
            match = self._lookup_simple_watchlist_match("mac", mac)
            if match is not None:
                return match.watchlist_id
            match = self._lookup_simple_watchlist_match("oui", mac[:8])
            if match is not None:
                return match.watchlist_id
        if ble_manufacturer_id:
            match = self._lookup_simple_watchlist_match(
                "ble_manufacturer_id", ble_manufacturer_id
            )
            if match is not None:
                return match.watchlist_id
        if mac is not None:
            # mac_range annotation: call the private helper directly
            # rather than the public resolve_matched_mac_range so the
            # WARNING-on-overlap is not emitted twice when the rules
            # engine has already logged it for the same observation.
            mac_range_matches = self._lookup_mac_range_matches(mac)
            if mac_range_matches:
                return mac_range_matches[0].watchlist_id
        if drone_id_prefix:
            # Leading-substring, longest-match — Argus MAC-357. Mirrors
            # the eval-path resolver so the annotated row id agrees with
            # the row that fired the rule.
            match = self._lookup_drone_id_prefix_match(drone_id_prefix)
            if match is not None:
                return match.watchlist_id
        if ble_local_name:
            # Substring, matching the eval path. ⛔ These two must move
            # together: an annotation walk that equality-matched while the
            # engine substring-matched would write matched_watchlist_id = NULL
            # for exactly the alerts the engine did raise -- which is the
            # defect ssid_pattern had, fixed separately in #216.
            match = self._lookup_substring_watchlist_match(
                "ble_local_name", ble_local_name
            )
            if match is not None:
                return match.watchlist_id
        if ssid:
            match = self._lookup_simple_watchlist_match("ssid", ssid)
            if match is not None:
                return match.watchlist_id
            # ssid_pattern is the eval path's FALLBACK after the exact ssid
            # lookup misses (rules.evaluate's watchlist_ssid branch), so it
            # falls in the same place here.
            #
            # ⛔ Calls the eval-path resolver itself rather than restating its
            # SQL. The two sides agreeing is the entire point of the linkage —
            # an annotation walk that matched case-sensitively, or that escaped
            # LIKE wildcards differently, would return NULL for exactly the
            # alerts the engine did raise — and they can only be guaranteed to
            # agree by calling one function.
            #
            # Without this branch every alert raised by a ssid_pattern row was
            # written with matched_watchlist_id = NULL, so the alert, the
            # /alerts detail and the ntfy push all lost the vendor and
            # device_category of the row that fired them. 24 of the bundled
            # rows are ssid_pattern, and they are the drone and forensic-tool
            # fleet.
            pattern_match = self.resolve_matched_ssid_pattern_for_eval(ssid)
            if pattern_match is not None:
                return pattern_match.watchlist_id
        for uuid in ble_service_uuids:
            match = self._lookup_simple_watchlist_match("ble_uuid", uuid)
            if match is not None:
                return match.watchlist_id
        return None

    def _lookup_mac_range_matches(self, mac: str | None) -> list[ResolvedMacRangeMatch]:
        """Private indexed lookup for watchlisted mac_range rows covering ``mac``.

        Hits the partial index from migration 011
        (idx_watchlist_mac_range_prefix on
        (mac_range_prefix_length, mac_range_prefix) WHERE
        pattern_type='mac_range'), so each prefix-length query is
        O(log n). Two queries worst case — /36 first, /28 second —
        so the more-specific match sorts ahead of the less-specific
        one in the returned list.

        Returns an empty list for falsy ``mac`` (None / empty string).
        Returns one match in the normal case (IEEE design makes /28
        and /36 ranges disjoint for the same MAC); two matches
        indicates an Argus contract violation, surfaced by the public
        callers via WARNING rather than here so the noise stays one
        log line per observation.
        """
        if not mac:
            return []
        normalized = mac.replace(":", "").lower()
        matches: list[ResolvedMacRangeMatch] = []
        for length in (36, 28):
            hex_chars = length // 4
            candidate = normalized[:hex_chars]
            row = self._conn.execute(
                "SELECT w.id AS id, w.severity AS severity, "
                "m.device_category AS device_category, "
                "m.vendor AS manufacturer, "
                "m.argus_record_id AS argus_record_id "
                "FROM watchlist w "
                "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id "
                "WHERE w.pattern_type = 'mac_range' "
                "AND w.mac_range_prefix_length = ? "
                "AND w.mac_range_prefix = ? LIMIT 1",
                (length, candidate),
            ).fetchone()
            if row is not None:
                matches.append(
                    ResolvedMacRangeMatch(
                        watchlist_id=int(row["id"]),
                        severity=str(row["severity"]),
                        prefix_length=length,
                        device_category=(
                            str(row["device_category"])
                            if row["device_category"] is not None
                            else None
                        ),
                        manufacturer=(
                            str(row["manufacturer"])
                            if row["manufacturer"] is not None
                            else None
                        ),
                        argus_record_id=(
                            str(row["argus_record_id"])
                            if row["argus_record_id"] is not None
                            else None
                        ),
                    )
                )
        return matches

    def resolve_matched_mac_range(self, mac: str | None) -> ResolvedMacRangeMatch | None:
        """Return the watchlist mac_range row matching ``mac``, or None.

        Severity is sourced from the matched row, NOT from any
        rules.yaml entry — the importer wrote per-row severity for a
        reason (device_category-derived for Argus rows) and the
        watchlist_mac_range rule_type in rules.evaluate uses this
        severity directly for the emitted RuleHit. This is the first
        DB-delegated rule_type in Lynceus and the first divergence
        from the rule-sourced-severity convention; see the
        watchlist_mac_range branch in ``rules.evaluate`` for the
        consuming side.

        /28 and /36 ranges are disjoint for any given MAC by IEEE
        design. Overlap indicates an Argus contract violation; when
        it surfaces, a WARNING is logged carrying both watchlist_ids
        and the more-specific /36 row wins.
        """
        matches = self._lookup_mac_range_matches(mac)
        if len(matches) > 1:
            logger.warning(
                "watchlist mac_range overlap for %s — watchlist_ids %s; "
                "preferring /%d (most specific). /28 and /36 ranges "
                "covering the same MAC should never coexist by IEEE "
                "design; this indicates an Argus-side contract "
                "violation worth raising upstream.",
                mac,
                [m.watchlist_id for m in matches],
                matches[0].prefix_length,
            )
        return matches[0] if matches else None

    # ---- DB-delegated eval matchers ---------------------------------
    #
    # The four matchers below back the empty-patterns delegation
    # semantic for watchlist_mac, watchlist_oui, watchlist_ssid, and
    # ble_uuid. They mirror the role of resolve_matched_mac_range from
    # Part 2: each is consulted from the corresponding rules.evaluate
    # branch when rule.patterns is empty, and each returns severity
    # alongside watchlist_id so the consuming branch can stamp the
    # emitted RuleHit with the matched DB row's severity (NOT the
    # rule's severity — see the rationale in ResolvedMacRangeMatch
    # and the rules.evaluate branches).
    #
    # All four delegate to _lookup_simple_watchlist_match so the SQL
    # cannot drift from the annotation path that resolve_matched_
    # watchlist_id walks for matched_watchlist_id stamping.

    def resolve_matched_mac_for_eval(
        self, mac: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row for an exact MAC match, or None.

        Used by rules.evaluate's watchlist_mac branch when rule.patterns
        is empty (delegation mode). Falsy ``mac`` short-circuits to None.
        """
        if not mac:
            return None
        return self._lookup_simple_watchlist_match("mac", mac)

    def resolve_matched_oui_for_eval(
        self, mac: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row for the OUI prefix of ``mac``, or None.

        OUI is the first 8 chars of the MAC (e.g. ``"aa:bb:cc"`` from
        ``"aa:bb:cc:dd:ee:ff"``). Used by rules.evaluate's
        watchlist_oui branch when rule.patterns is empty (delegation
        mode). Falsy ``mac`` short-circuits to None.
        """
        if not mac:
            return None
        return self._lookup_simple_watchlist_match("oui", mac[:8])

    def resolve_matched_ssid_for_eval(
        self, ssid: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row for an exact SSID match, or None.

        Used by rules.evaluate's watchlist_ssid branch when
        rule.patterns is empty (delegation mode). Falsy ``ssid``
        short-circuits to None — observations without a captured SSID
        cannot match a watchlist_ssid row.
        """
        if not ssid:
            return None
        return self._lookup_simple_watchlist_match("ssid", ssid)

    def resolve_matched_ssid_pattern_for_eval(
        self, ssid: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row for a case-insensitive substring SSID match, or None.

        Sibling to ``resolve_matched_ssid_for_eval`` for the
        ``ssid_pattern`` pattern_type (Argus's identifier_type by the
        same name; aliased one-to-one at import). The observation's
        SSID is the haystack; the watchlist row's ``pattern`` column
        is the substring needle. ``COLLATE NOCASE`` provides the
        ASCII-insensitive matching SQLite documents for LIKE (and
        makes the intent self-documenting in case
        ``PRAGMA case_sensitive_like`` is ever flipped elsewhere).

        Defensive ``pattern != ''`` filter: an empty needle would
        match every observation. Belt-and-suspenders alongside the
        Python-side falsy short-circuit (the empty pattern still
        survives the importer's ``not raw_pattern`` check only if
        somehow injected later — guard against the hypothetical).

        Used by rules.evaluate's watchlist_ssid branch as a fallback
        after the exact ssid lookup misses. Severity is sourced from
        the matched row (same convention as the exact path).

        LIKE wildcard chars (``%``, ``_``) in stored patterns: not
        escaped. SSIDs containing those chars as literals are
        vanishingly rare in practice, and any false-positive widening
        is bounded by the existing watchlist row set (operator-curated
        or Argus-imported). If this surfaces as a real problem, the
        fix is at write time (escape on insert) rather than read
        time.
        """
        return self._lookup_substring_watchlist_match("ssid_pattern", ssid)

    #: pattern_types whose stored value is a case-insensitive SUBSTRING needle
    #: rather than a value to equality-match. ⛔ Every one of these is matched
    #: by `_lookup_substring_watchlist_match` and by nothing else, and the
    #: import-time guard in cli/import_argus.py refuses regex metacharacters
    #: for exactly this set -- a needle of `dji[-_].+` in a column matched
    #: literally is a row that can never fire while being graded LIVE.
    SUBSTRING_PATTERN_TYPES = frozenset({"ssid_pattern", "ble_local_name"})

    def _lookup_substring_watchlist_match(
        self, pattern_type: str, haystack: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Single shared SELECT for the substring-matched pattern_types.

        The observation's value is the haystack; the watchlist row's
        ``pattern`` column is the substring needle. ``COLLATE NOCASE``
        provides the ASCII-insensitive matching SQLite documents for
        LIKE (and makes the intent self-documenting in case
        ``PRAGMA case_sensitive_like`` is ever flipped elsewhere).

        ⛔ ONE implementation for both types, deliberately. `ssid_pattern`
        carried this SQL inline and `ble_local_name` equality-matched
        through ``_lookup_simple_watchlist_match``, which meant the two
        columns disagreed about what a stored needle MEANS -- and the
        bundled data was cut for the substring reading in both.

        Defensive ``pattern != ''`` filter: an empty needle would match
        every observation.

        ⛔ LIKE wildcards in the STORED needle are escaped. The previous
        version said they were not, and that "SSIDs containing those
        chars as literals are vanishingly rare -- if this surfaces as a
        real problem, the fix is at write time". It surfaced, measured:
        `_` is LIKE's any-single-character wildcard, so a needle of
        `phantom_` -- written deliberately to require a separator, so
        that the dictionary word `phantom` could not fire on its own --
        matched `phantom ` and alerted on **Phantom Gaming 5G**. Same for
        `inspire_` on *InspireWiFi* and `parrot_` on *Parrot Cafe*.

        That inverts the intent exactly: the separator was the thing
        making a generic stem safe, and `_` was the separator that made
        it generic again. Every anchored needle in the bundled data uses
        both `-` and `_`, so this is not a corner case.

        Escaping in the SELECT rather than on insert, deliberately: it
        fixes rows already in an operator's database, including
        hand-curated ones, with no migration and no chance of a
        half-escaped table. The three ``replace`` calls run per candidate
        row of one pattern_type -- 55 bundled rows today -- against a
        query that was already scanning them.
        """
        if not haystack:
            return None
        row = self._conn.execute(
            "SELECT w.id AS id, w.severity AS severity, "
            "m.device_category AS device_category, "
            "m.vendor AS manufacturer, "
            "m.argus_record_id AS argus_record_id "
            "FROM watchlist w "
            "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id "
            "WHERE w.pattern_type = ? "
            "AND w.pattern != '' "
            "AND ? LIKE '%' || replace(replace(replace("
            "w.pattern, '\\', '\\\\'), '%', '\\%'), '_', '\\_') || '%' "
            "ESCAPE '\\' COLLATE NOCASE "
            "LIMIT 1",
            (pattern_type, haystack),
        ).fetchone()
        if row is None:
            return None
        return ResolvedWatchlistMatch(
            watchlist_id=int(row["id"]),
            severity=str(row["severity"]),
            device_category=(
                str(row["device_category"]) if row["device_category"] is not None else None
            ),
            manufacturer=(
                str(row["manufacturer"]) if row["manufacturer"] is not None else None
            ),
            argus_record_id=(
                str(row["argus_record_id"]) if row["argus_record_id"] is not None else None
            ),
        )

    def resolve_matched_ble_uuid_for_eval(
        self, uuids: tuple[str, ...] | list[str]
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row for the first watchlisted UUID in ``uuids``.

        Iterates ``uuids`` in order and returns the first watchlist
        row found, mirroring the existing in-memory ble_uuid branch
        which also returns on the first match. Used by rules.evaluate's
        ble_uuid branch when rule.patterns is empty (delegation mode).
        Empty ``uuids`` short-circuits to None.
        """
        if not uuids:
            return None
        for uuid in uuids:
            match = self._lookup_simple_watchlist_match("ble_uuid", uuid)
            if match is not None:
                return match
        return None

    def resolve_matched_ble_manufacturer_id_for_eval(
        self, company_id: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row for an exact BLE manufacturer (company) ID match, or None.

        ``company_id`` is the Bluetooth SIG 16-bit Company Identifier
        in the canonical persistent form (lowercase 4-hex-char, no
        '0x' prefix — see patterns._normalize_ble_manufacturer_id).
        Callers passing an observation field should normalize it
        through normalize_pattern('ble_manufacturer_id', value)
        before calling — same write-time-canonical contract the
        other equality-shaped matchers rely on. Used by
        rules.evaluate's watchlist_ble_manufacturer_id branch when
        rule.patterns is empty (delegation mode). Falsy
        ``company_id`` short-circuits to None.
        """
        if not company_id:
            return None
        return self._lookup_simple_watchlist_match("ble_manufacturer_id", company_id)

    def resolve_matched_ble_local_name_for_eval(
        self, ble_local_name: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row whose needle is a substring of ``ble_local_name``.

        ``ble_local_name`` is the BLE Core Spec §4.5.2 Complete Local
        Name in the canonical persistent form (outer whitespace
        stripped — see patterns._normalize_ble_local_name). Used by
        rules.evaluate's watchlist_ble_local_name branch when
        rule.patterns is empty (delegation mode). Falsy
        ``ble_local_name`` short-circuits to None.

        ⛔ This was strict SQL EQUALITY (``w.pattern = ?``) and is now a
        case-insensitive substring test, matching ssid_pattern. Equality
        made the whole column dead in practice: a real Flock device
        advertises ``Flock-1234`` or ``Penguin-A7``, so a stored needle
        of ``Flock`` matched nothing, and the 21 bundled rows -- the 13
        regex-shaped ones AND the 8 already-literal ones -- could not
        fire between them. The register recorded 13 dead rows here; the
        measured number was 21, because equality is the wrong reading of
        a needle for a name that carries a serial.

        ⚠️ This WIDENS matching for operator-curated rows too. Someone who
        added ``Flock`` expecting an exact match now also matches
        ``MyFlockOfBirds``. That is the direction that produces false
        alarms rather than misses, which is why the bundled data was
        re-cut in the same change: every generic stem is either anchored
        to the separator the vendor actually uses or dropped. See
        tests/test_watchlist_literal_stems.py, which refuses to let a
        bare dictionary word ship as a substring needle.
        """
        if not ble_local_name:
            return None
        return self._lookup_substring_watchlist_match("ble_local_name", ble_local_name)

    def resolve_matched_drone_id_prefix_for_eval(
        self, drone_id: str | None
    ) -> ResolvedWatchlistMatch | None:
        """Watchlist row whose stored prefix LEADS ``drone_id``, or None.

        ``drone_id`` is the captured ANSI/CTA-2063-A Remote-ID serial
        in canonical form (uppercase ASCII alphanumeric, separators
        already stripped — see kismet._coerce_drone_id_prefix). The
        stored watchlist patterns are Longest-Common-Prefix fragments
        of registered serial ranges, so matching is leading-substring,
        not equality: a real wire serial is longer than the stored
        prefix and equality would miss every device (Argus MAC-357).
        The longest leading prefix wins for the most-specific
        attribution — see _lookup_drone_id_prefix_match. Used by
        rules.evaluate's watchlist_drone_id_prefix branch when
        rule.patterns is empty (delegation mode). Falsy ``drone_id``
        short-circuits to None.
        """
        if not drone_id:
            return None
        return self._lookup_drone_id_prefix_match(drone_id)

    def get_recent_alert_for_rule_and_mac(
        self,
        rule_name: str,
        mac: str | None,
        since_ts: int,
    ) -> dict | None:
        """Newest alert for this rule+mac inside the window, delivered or not.

        ⚠️ ``notified_at`` and ``notify_attempts`` are in the projection
        because the dedup caller needs them to tell two very different states
        apart: "the operator has already been told about this" (suppress) and
        "a row exists but nobody has been told" (retry). Keying dedup on row
        EXISTENCE alone was Wave 5 Finding 12 — one failed send silently
        swallowed the alert for the whole window.

        ⛔ ``notify_abandoned_at`` is in the projection for a THIRD state that
        neither of those covers: written, not delivered, and deliberately
        stopped being retried (migration 027, Finding 50 — an operator reset).
        The predicate is deliberately NOT narrowed here. This method also
        serves the main dedup, where "an abandoned row is not recent" would
        change which alerts dedup against each other; the abandonment is a
        fact about DELIVERY, so it is the delivery caller's to act on.
        ``_retry_watchful_escalation`` is that caller.
        """
        row = self._conn.execute(
            """
            SELECT id, ts, rule_name, mac, message, severity, acknowledged,
                   notified_at, notify_attempts, notify_abandoned_at
            FROM alerts
            WHERE rule_name = ?
              AND ts >= ?
              AND ((? IS NOT NULL AND mac = ?) OR (? IS NULL AND mac IS NULL))
            ORDER BY ts DESC
            LIMIT 1
            """,
            (rule_name, since_ts, mac, mac, mac),
        ).fetchone()
        return dict(row) if row else None

    def mark_alert_notified(self, alert_id: int, *, now_ts: int) -> None:
        """Record that the operator was successfully told about ``alert_id``.

        Called only after the notifier reports success. Until this runs the
        row is invisible to dedup, so the next poll retries rather than
        assuming delivery.
        """
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE alerts SET notified_at = ? WHERE id = ?",
                (int(now_ts), int(alert_id)),
            )

    def record_alert_notify_attempt(
        self, alert_id: int, *, expected_attempts: int | None = None
    ) -> int | None:
        """Increment and return this alert's delivery-attempt counter.

        Bounds the retry loop: without it a server that is down for the whole
        dedup window would be re-tried on every tick (60 times at the default
        interval), and each attempt costs a blocking HTTP timeout on the poll
        path.

        ⚠️ UPDATE-then-SELECT rather than `UPDATE ... RETURNING`, deliberately.
        RETURNING needs SQLite >= 3.35 (2021-03), and this runs on the ALERT
        HOT PATH -- every alert, every poll. Debian bullseye ships 3.34, and
        Raspberry Pi OS images derived from it are squarely in this project's
        stated target. The repo does depend on 3.35 elsewhere (DROP COLUMN in
        the down migrations), but only under an explicit `lynceus-validate
        rollback`, never during normal operation; putting that floor on the
        capture loop would turn "your SQLite is old" into "no alert ever
        fires". Both statements share the transaction, so the read cannot
        observe another writer's increment.

        ⛔ ``expected_attempts`` makes this a COMPARE-AND-SWAP: a writer that
        decided from a row another writer has since counted or delivered may
        not send. It cannot see a send still running, because the row then
        reads like a failed one; ``poller._taken_for_send`` covers that inside
        one process. Deciding to
        deliver is a READ -- ``notified_at IS NULL`` and ``notify_attempts <
        NOTIFY_MAX_ATTEMPTS``, both off
        ``get_recent_alert_for_rule_and_mac`` -- and nothing re-asserted it at
        the send. ``process_observation`` runs in the poll loop AND in the
        ``ble-bridge`` thread, which holds its own ``Database`` on its own
        connection, so ``self._lock`` does not serialise them. Both could read
        the same undelivered row and both send it. Measured, one detection
        delivered to both writers:

            CONTROL   sequential, one connection    sends=1
            TREATMENT two connections, interleaved  sends=2

        ⭐ Finding 58 closed exactly this shape on the alert-INSERT arm, with
        ``add_alert_if_none_since``. Its docstring says the retry arm is
        "deliberately untouched" -- correctly, because routing a re-send
        through a conditional INSERT would turn it into a silent skip (Wave 5
        Finding 12). The retry arm needs the opposite primitive: not "insert
        only if absent" but "count only if nobody has since". The counter that
        already bounds the retry serves for that, so the CAS costs no column
        and no migration.

        Returns the new attempt count, or ``None`` when the claim was LOST --
        another writer counted an attempt first, or it is already delivered.
        ⚠️ ``None`` is a definite loss, not an error. A caller must still send
        when this RAISES: bookkeeping may never cost a notification
        (``test_bookkeeping_failure_does_not_cost_the_notification``), and the
        two outcomes are deliberately distinguishable.

        With ``expected_attempts`` omitted the behaviour is exactly as before
        -- an unconditional increment that cannot fail to claim.
        """
        with self._lock, self._conn:
            if expected_attempts is None:
                self._conn.execute(
                    "UPDATE alerts SET notify_attempts = notify_attempts + 1 "
                    "WHERE id = ?",
                    (int(alert_id),),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE alerts SET notify_attempts = notify_attempts + 1 "
                    "WHERE id = ? AND notified_at IS NULL AND notify_attempts = ?",
                    (int(alert_id), int(expected_attempts)),
                )
                if cur.rowcount == 0:
                    return None
            row = self._conn.execute(
                "SELECT notify_attempts FROM alerts WHERE id = ?",
                (int(alert_id),),
            ).fetchone()
        return int(row["notify_attempts"]) if row else 0

    # --- Heartbeat (migration 025) -----------------------------------------
    #
    # Deliberately mirrors the four alert-delivery methods above. The heartbeat
    # exists to make silence falsifiable, so it must not be built on the
    # fire-and-forget path whose failure mode is silence.

    def insert_heartbeat(self, *, ts: int, healthy: bool, message: str) -> int:
        """Record a composed heartbeat, undelivered. Returns its id."""
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO heartbeats(ts, healthy, message, notify_attempts) "
                "VALUES (?, ?, ?, 0)",
                (int(ts), 1 if healthy else 0, message),
            )
        return int(cur.lastrowid)

    def latest_heartbeat(self, *, not_after: int | None = None) -> dict | None:
        """The most recent heartbeat row, delivered or not.

        This is the RETRY CANDIDATE: whether a retry is owed is decided from
        this row's ``notified_at`` and ``notify_attempts``.

        ⚠️ Pass ``not_after`` from any scheduling path. Ordering is ``ts DESC``,
        so a heartbeat composed during a forward clock jump stays the "most
        recent" row long after the clock is corrected. It then shadows every
        genuinely-newest row in retry selection, and because its own attempts
        are already spent the caller falls straight through and composes yet
        another heartbeat -- which is in turn shadowed. Measured with a down
        topic: 200 corrected ticks produced 197 new rows and 200 delivery
        attempts, each row abandoned after a single try. That defeats the
        bounded retry entirely, which is the defect `test_retries_are_bounded`
        exists to prevent.

        Unbounded by default because callers that merely inspect state (tests,
        the /settings panel) should see the real newest row.
        """
        if not_after is None:
            row = self._conn.execute(
                "SELECT id, ts, healthy, message, notified_at, notify_attempts "
                "FROM heartbeats ORDER BY ts DESC, id DESC LIMIT 1"
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT id, ts, healthy, message, notified_at, notify_attempts "
                "FROM heartbeats WHERE ts <= ? ORDER BY ts DESC, id DESC LIMIT 1",
                (int(not_after),),
            ).fetchone()
        return dict(row) if row else None

    def record_heartbeat_notify_attempt(self, heartbeat_id: int) -> int:
        """Increment and return this heartbeat's delivery-attempt counter.

        ⚠️ UPDATE-then-SELECT, not ``UPDATE ... RETURNING`` -- same reason as
        ``record_alert_notify_attempt``: RETURNING needs SQLite >= 3.35 and
        Debian bullseye (a stated target for the Pi deployment) ships 3.34.
        """
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE heartbeats SET notify_attempts = notify_attempts + 1 WHERE id = ?",
                (int(heartbeat_id),),
            )
            row = self._conn.execute(
                "SELECT notify_attempts FROM heartbeats WHERE id = ?",
                (int(heartbeat_id),),
            ).fetchone()
        return int(row["notify_attempts"]) if row else 0

    def mark_heartbeat_notified(self, heartbeat_id: int, *, now_ts: int) -> None:
        """Record that the operator actually received ``heartbeat_id``.

        Until this runs, the row is undelivered and the next tick retries it.
        The interval clock runs from DELIVERY, not from composition -- a
        heartbeat nobody received has not proved anything.
        """
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE heartbeats SET notified_at = ? WHERE id = ?",
                (int(now_ts), int(heartbeat_id)),
            )

    def count_undelivered_heartbeats(self) -> int:
        """Heartbeats composed but never delivered, for /settings.

        A non-zero count here is louder than the same count for alerts: it
        means the channel the operator relies on for *everything* is broken.
        """
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM heartbeats WHERE notified_at IS NULL"
        ).fetchone()
        return int(row["n"]) if row else 0

    def latest_delivered_heartbeat_ts(
        self, *, not_after: int | None = None
    ) -> int | None:
        """When the operator was last actually told the daemon was alive.

        ``not_after`` bounds the answer to deliveries at or before that
        timestamp. Scheduling MUST pass it: a forward clock jump stamps a
        delivery in the future, and an unbounded ``MAX(notified_at)`` then
        returns that future row forever, which drives the heartbeat storm
        documented at ``poller.maybe_emit_heartbeat``'s future-anchor trap.

        The default is unbounded because the web UI's health panel wants the
        literal truth -- an operator diagnosing a clock problem needs to SEE
        the future timestamp, not a sanitised one.
        """
        if not_after is None:
            row = self._conn.execute(
                "SELECT MAX(notified_at) AS ts FROM heartbeats "
                "WHERE notified_at IS NOT NULL"
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT MAX(notified_at) AS ts FROM heartbeats "
                "WHERE notified_at IS NOT NULL AND notified_at <= ?",
                (int(not_after),),
            ).fetchone()
        return int(row["ts"]) if row and row["ts"] is not None else None

    def latest_alert_ts(self) -> int | None:
        """Timestamp of the most recent alert, or None if there has never been
        one. Used by the heartbeat's "last alert Nh ago" clause, which is how
        an operator judges whether a quiet period is normal for their site."""
        row = self._conn.execute("SELECT MAX(ts) AS ts FROM alerts").fetchone()
        return int(row["ts"]) if row and row["ts"] is not None else None

    def count_sightings_since(self, since_ts: int) -> int:
        """Sightings recorded since ``since_ts`` -- the heartbeat's evidence
        that ingest is actually working, rather than merely that the process
        is running."""
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM sightings WHERE ts >= ?", (int(since_ts),)
        ).fetchone()
        return int(row["n"]) if row else 0

    def list_retryable_alerts(
        self, *, since_ts: int, until_ts: int, max_attempts: int, limit: int
    ) -> list[dict]:
        """Undelivered alerts a tick-level retry may claim, oldest first.

        Rows that already had a failed attempt, and rows at 0 attempts left
        over from before ``mark_leftover_alerts``: their writer is gone. A
        newer row at 0 attempts belongs to the writer that just created it.
        This is by id, not age, because ``ts`` is the start of a tick. Watchful
        escalations are excluded because ``_retry_watchful_escalation`` owns
        their retry, with its own priority. Acknowledged rows are excluded:
        the operator has already seen them.
        """
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, ts, severity, message, notify_attempts, matched_watchlist_id "
                "FROM alerts "
                "WHERE notified_at IS NULL AND notify_abandoned_at IS NULL "
                "AND acknowledged = 0 "
                "AND (notify_attempts >= 1 OR id <= ?) AND notify_attempts < ? "
                "AND ts >= ? AND ts <= ? "
                "AND (rule_type IS NULL OR rule_type != 'watchful_recurrence') "
                "ORDER BY ts LIMIT ?",
                (
                    self._leftover_alert_max_id,
                    int(max_attempts),
                    int(since_ts),
                    int(until_ts),
                    int(limit),
                ),
            ).fetchall()
        return [dict(r) for r in rows]

    def summarise_unpushed_alerts(
        self,
        *,
        after_id: int | None,
        floor_ts: int,
        recent_since_ts: int,
        retry_since_ts: int,
        until_ts: int,
        max_attempts: int,
    ) -> dict | None:
        """What the summary of unpushed alerts needs to know, in one row.

        Counts undelivered, unacknowledged, unabandoned alerts with an id above
        ``after_id``. ``None`` starts after the newest alert older than
        ``floor_ts``. ``pending`` is how many of them are too recent to report:
        stamped between ``recent_since_ts`` and ``until_ts``, or, for a row the
        repeat of its hit can still retry, since ``retry_since_ts``.

        ``None`` means wait: ``after_id`` is None and the newest alert by id is
        stamped after ``until_ts``, so this clock is behind and ``floor_ts``
        would leave nothing out.
        """
        with self._lock:
            if after_id is None:
                newest = self._conn.execute(
                    "SELECT ts FROM alerts ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if newest is not None and newest[0] > until_ts:
                    return None
                after_id = self._conn.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM alerts WHERE ts < ?", (int(floor_ts),)
                ).fetchone()[0]
            # The "+" keeps SQLite on the small index of undelivered rows: nearly
            # every alert is unacknowledged, so that index is as big as the table.
            row = self._conn.execute(
                "SELECT COUNT(*), MAX(id), MAX(ts), MIN(ts), COALESCE(SUM(ts <= ? AND ts >= "
                "CASE WHEN notify_attempts < ? "
                "AND COALESCE(rule_type, '') != 'watchful_recurrence' "
                "THEN ? ELSE ? END), 0) "
                "FROM alerts "
                "WHERE notified_at IS NULL AND notify_abandoned_at IS NULL "
                "AND +acknowledged = 0 AND +id > ?",
                (
                    int(until_ts),
                    int(max_attempts),
                    int(retry_since_ts),
                    int(recent_since_ts),
                    int(after_id),
                ),
            ).fetchone()
        return {
            "after_id": int(after_id),
            "count": int(row[0]),
            "max_id": row[1],
            "last_ts": row[2],
            "first_ts": row[3],
            "pending": int(row[4]),
        }

    #: Highest alert id that existed when the poller started; 0 elsewhere.
    _leftover_alert_max_id = 0

    def mark_leftover_alerts(self) -> None:
        """Call once at poller start, before anything in this process can write
        an alert."""
        with self._lock:
            row = self._conn.execute("SELECT COALESCE(MAX(id), 0) FROM alerts").fetchone()
        self._leftover_alert_max_id = int(row[0])

    def count_undelivered_alerts(self, *, since_ts: int | None = None) -> int:
        """Alerts written, never successfully notified, and not abandoned.

        Surfaced on /settings and in the heartbeat so a broken ntfy topic or
        auth token is visible as a number rather than as silence -- which is
        the one thing an operator of this tool must never have to guess at.

        ⛔ ``notify_abandoned_at IS NULL`` is the ONLY narrowing, and it is a
        suppression on a safety counter, so it is scoped as tightly as it can
        be: exactly one path writes that column (a watchful reset, migration
        027, Finding 50), on exactly the escalation the operator was looking at
        when they clicked. Everything else keeps counting forever.

        ⛔ Both callers pass no ``since_ts`` and that is deliberate. Windowing
        this counter would make a genuinely broken ntfy topic age quietly out of
        the report, which is the exact silence it exists to break. The parameter
        exists for callers that want a bounded question; do not "fix" a
        persistent complaint by reaching for it.
        """
        sql = (
            "SELECT COUNT(*) AS n FROM alerts "
            "WHERE notified_at IS NULL AND notify_abandoned_at IS NULL"
        )
        params: list = []
        if since_ts is not None:
            sql += " AND ts >= ?"
            params.append(int(since_ts))
        row = self._conn.execute(sql, params).fetchone()
        return int(row["n"]) if row else 0

    def get_most_recent_alert_id_for_mac(self, mac: str) -> int | None:
        """Return the id of the newest alert for ``mac``, or None.

        Backs the device-detail "watch this device" action: watchful
        tracking is created from an alert (``create_watchful_from_alert``),
        so the device page resolves the most-recent alert for the MAC to
        use as the watchful row's source. Exact-MAC match (alerts.mac is
        stored normalized); ordering is ts DESC then id DESC so the
        newest alert wins deterministically when two share a ts.
        """
        if not isinstance(mac, str) or not mac:
            return None
        row = self._conn.execute(
            "SELECT id FROM alerts WHERE mac = ? ORDER BY ts DESC, id DESC LIMIT 1",
            (mac,),
        ).fetchone()
        return int(row["id"]) if row else None

    # ---- import_runs (per-import freshness metadata) ----------------

    def record_import_run(
        self,
        *,
        imported_at: int,
        exported_at: int | None,
        source: str | None,
        record_count: int | None,
    ) -> int:
        """Persist one row to ``import_runs`` for a successful import.

        Powers the staleness signal — the startup log line + the
        /settings card both read the most-recent row from this table.
        Called by ``lynceus-import-argus`` after a successful write
        (NOT on --dry-run; nothing wrote, so nothing to record).

        ``exported_at`` is the Argus-side timestamp parsed from the
        CSV's ``# meta:`` line; ``None`` when the meta line is
        absent or unparseable. ``imported_at`` is the local-clock
        moment of write — always set; the integer Unix epoch matches
        the rest of the schema's timestamp convention.
        """
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO import_runs(imported_at, exported_at, source, record_count) "
                "VALUES (?, ?, ?, ?)",
                (imported_at, exported_at, source, record_count),
            )
            return int(cur.lastrowid)

    def get_latest_import_run(self) -> dict | None:
        """Return the most-recent ``import_runs`` row, or ``None``
        when no imports have been recorded.

        Selection is by descending ``imported_at`` (the local clock
        moment of write), NOT by ``exported_at`` — an operator who
        re-imports an older CSV on top of a newer one is
        deliberately reverting to the older corpus, and the
        "freshness" indicator should reflect the active import. The
        index ``idx_import_runs_imported_at`` from migration 012
        makes this a single-row lookup.
        """
        row = self._conn.execute(
            "SELECT id, imported_at, exported_at, source, record_count "
            "FROM import_runs ORDER BY imported_at DESC, id DESC LIMIT 1"
        ).fetchone()
        return dict(row) if row else None

    def watchlist_pattern_type_counts(self) -> dict[str, int]:
        """Return ``{pattern_type: count}`` for all rows in
        ``watchlist``. Every pattern_type the schema admits appears
        as a key (zero when no rows of that type exist) so callers
        can render a stable layout without per-type presence
        checks."""
        counts = {pt: 0 for pt in self._WATCHLIST_PATTERN_TYPES}
        rows = self._conn.execute(
            "SELECT pattern_type, COUNT(*) AS c FROM watchlist GROUP BY pattern_type"
        ).fetchall()
        for row in rows:
            pt = row["pattern_type"]
            if pt in counts:
                counts[pt] = int(row["c"])
        return counts

    def get_state(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM poller_state WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_state(self, key: str, value: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO poller_state(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def increment_state(self, key: str, by: int = 1) -> None:
        """Add ``by`` to an integer poller_state value in ONE statement.

        The poll loop and the BLE bridge thread hold separate connections, so a
        get_state/set_state pair from each can interleave and lose a count.
        """
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO poller_state(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET "
                "value = CAST(CAST(value AS INTEGER) + ? AS TEXT)",
                (key, str(by), by),
            )

    def list_state_prefix(self, prefix: str) -> list[tuple[str, str]]:
        rows = self._conn.execute(
            "SELECT key, value FROM poller_state WHERE substr(key, 1, ?) = ? ORDER BY key",
            (len(prefix), prefix),
        ).fetchall()
        return [(r[0], r[1]) for r in rows]

    def delete_state_prefix(self, prefix: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "DELETE FROM poller_state WHERE substr(key, 1, ?) = ?", (len(prefix), prefix)
            )

    def delete_state(self, key: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM poller_state WHERE key = ?", (key,))

    def strongest_recent_sightings(self, since_ts: int, limit: int = 50) -> list[dict]:
        """One row per device heard since ``since_ts``: its LATEST real RSSI,
        strongest first.

        For the home presence walk test, where the operator walks away from
        the scanner: a peak over the window would stay stuck at the reading
        from where they started. An RSSI of 0 or NULL is no reading and is
        left out.
        """
        rows = self._conn.execute(
            "SELECT s.mac, s.rssi AS rssi, s.ts AS last_ts, "
            "d.device_type, d.is_randomized, d.oui_vendor, d.ble_name "
            "FROM sightings s JOIN devices d ON d.mac = s.mac "
            "WHERE s.id = ("
            "  SELECT s2.id FROM sightings s2 WHERE s2.mac = s.mac AND s2.ts >= ? "
            "  AND s2.rssi IS NOT NULL AND s2.rssi < 0 ORDER BY s2.ts DESC, s2.id DESC LIMIT 1"
            ") "
            "ORDER BY rssi DESC, s.mac LIMIT ?",
            (since_ts, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def healthcheck(self) -> dict:
        """Return a small dict useful for the /healthz endpoint."""
        cur = self._conn.cursor()
        cur.execute("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
        schema_version = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM devices")
        device_count = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM alerts")
        alert_count = cur.fetchone()[0]
        cur.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0")
        unacked_alert_count = cur.fetchone()[0]
        return {
            "schema_version": int(schema_version),
            "device_count": int(device_count),
            "alert_count": int(alert_count),
            "unacked_alert_count": int(unacked_alert_count),
        }

    # --- Read-only queries for the web UI ---------------------------------
    #
    # All methods below are read-only, parameterized, and validate their
    # arguments before they hit SQL. They return plain dicts (or lists of
    # dicts) rather than sqlite3.Row objects so the templating layer doesn't
    # have to know about the row factory.

    _ALERT_SEVERITIES = ("low", "med", "high")
    _DEVICE_TYPES = ("wifi", "ble", "bt_classic", "remote_id")
    # Cap for the per-alert triage note (alerts.note). 4096 chars
    # accommodates multi-paragraph triage rationale without inviting
    # the column to become an unbounded text dump -- a longer write-up
    # belongs in an external system (operator notebook, ticket).
    # Enforced server-side; the template textarea sets the same cap
    # via maxlength but the server is the source of truth.
    _ALERT_NOTE_MAX_CHARS = 4096

    @staticmethod
    def _validate_pagination(limit: int, offset: int, *, max_limit: int = 1000) -> None:
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise ValueError("limit must be int")
        if not isinstance(offset, int) or isinstance(offset, bool):
            raise ValueError("offset must be int")
        if limit < 1 or limit > max_limit:
            raise ValueError(f"limit must be in [1, {max_limit}]")
        if offset < 0:
            raise ValueError("offset must be >= 0")

    def list_alerts(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        severity: str | None = None,
        acknowledged: bool | None = None,
        since_ts: int | None = None,
        until_ts: int | None = None,
        search: str | None = None,
        rule_type: str | None = None,
        q: str | None = None,
        has_note: str | None = None,
        has_action: str | None = None,
        actioned_macs: tuple[str, ...] = (),
        actioned_oui_prefixes: tuple[str, ...] = (),
        actioned_mac_ranges: tuple[str, ...] = (),
    ) -> list[dict]:
        self._validate_pagination(limit, offset)
        if severity is not None and severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")

        # list_alerts is the lighter sibling of list_alerts_with_match
        # (no watchlist join columns in the result). Filter shape stays
        # identical so /alerts ack-all-visible can mirror the page's
        # filter set exactly -- "ack all matching" must not diverge
        # from "I can see these on the page."
        clauses, params = self._alert_filter_clauses(
            severity=severity,
            acknowledged=acknowledged,
            since_ts=since_ts,
            until_ts=until_ts,
            search=search,
            rule_type=rule_type,
            q=q,
            has_note=has_note,
            has_action=has_action,
            actioned_macs=actioned_macs,
            actioned_oui_prefixes=actioned_oui_prefixes,
            actioned_mac_ranges=actioned_mac_ranges,
            alias="a",
        )
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT a.id, a.ts, a.rule_name, a.rule_type, a.mac, a.message, "
            # notified_at carries delivery state (migration 024): NULL means
            # the alert was written but nobody was ever told. Projected here
            # so callers can distinguish "you were paged about this" from
            # "this is sitting in the database unseen" -- the distinction
            # Wave 5 Finding 12 turned on.
            f"a.severity, a.acknowledged, a.notified_at "
            f"{self._ALERTS_FROM_FOR_FILTERS} "
            f"{where} ORDER BY a.ts DESC, a.id DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def count_alerts(
        self,
        *,
        severity: str | None = None,
        acknowledged: bool | None = None,
        since_ts: int | None = None,
        until_ts: int | None = None,
        search: str | None = None,
        rule_type: str | None = None,
        q: str | None = None,
        has_note: str | None = None,
        has_action: str | None = None,
        actioned_macs: tuple[str, ...] = (),
        actioned_oui_prefixes: tuple[str, ...] = (),
        actioned_mac_ranges: tuple[str, ...] = (),
        mac: str | None = None,
    ) -> int:
        # COUNT and the page query (list_alerts_with_match) must
        # apply the same filters or "K total" is a lie and the
        # pagination math breaks. Both call _alert_filter_clauses
        # with alias="a" and use the same _ALERTS_FROM_FOR_FILTERS
        # FROM clause -- single source of truth.
        if severity is not None and severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")
        clauses, params = self._alert_filter_clauses(
            severity=severity,
            acknowledged=acknowledged,
            since_ts=since_ts,
            until_ts=until_ts,
            search=search,
            rule_type=rule_type,
            q=q,
            has_note=has_note,
            has_action=has_action,
            actioned_macs=actioned_macs,
            actioned_oui_prefixes=actioned_oui_prefixes,
            actioned_mac_ranges=actioned_mac_ranges,
            mac=mac,
            alias="a",
        )
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"SELECT COUNT(*) {self._ALERTS_FROM_FOR_FILTERS} {where}"
        return int(self._conn.execute(sql, params).fetchone()[0])

    # Shared FROM clause for count_alerts + list_alerts_with_match.
    # The LEFT JOINs are unconditional because the q-substring
    # filter touches m.vendor; even when q is unset the JOINs cost
    # one indexed lookup per matched row (negligible at our scale)
    # and the cost of an inconsistent COUNT-vs-page filter shape
    # would be much worse (pagination math becomes a lie).
    _ALERTS_FROM_FOR_FILTERS = (
        "FROM alerts a "
        "LEFT JOIN watchlist w ON w.id = a.matched_watchlist_id "
        "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id"
    )

    # has_note accepted values. "all" / None / unrecognized -> no
    # clause; the handler clamps invalid input to None before
    # reaching here. Kept narrow on purpose -- expanding to fuzzy
    # forms (e.g. note_contains=X) would conflate the indicator-on-
    # list workflow with full-text search.
    _ALERT_HAS_NOTE_VALUES = ("with_note", "without_note")

    # has_action accepted values. Same clamp posture as has_note --
    # any other value (including None / "all" / typo) becomes the
    # no-op default. The handler resolves the YAML-side allowlist
    # signal into actioned_macs / actioned_oui_prefixes before
    # calling here; this layer never reads files.
    _ALERT_HAS_ACTION_VALUES = ("with_action", "without_action")

    @staticmethod
    def _alert_filter_clauses(
        *,
        severity: str | None,
        acknowledged: bool | None,
        since_ts: int | None,
        until_ts: int | None,
        search: str | None,
        rule_type: str | None = None,
        q: str | None = None,
        has_note: str | None = None,
        has_action: str | None = None,
        actioned_macs: tuple[str, ...] = (),
        actioned_oui_prefixes: tuple[str, ...] = (),
        actioned_mac_ranges: tuple[str, ...] = (),
        mac: str | None = None,
        alias: str = "",
    ) -> tuple[list[str], list]:
        prefix = f"{alias}." if alias else ""
        clauses: list[str] = []
        params: list = []
        if mac is not None and mac != "":
            # Exact equality, deliberately NOT the `q` filter below.
            # `q` is a SEARCH predicate: a substring match across mac +
            # message + vendor, three columns OR'd together. It answers
            # "show me alerts mentioning this", which is the right
            # question for a list view and the wrong one for a document
            # that asserts these alerts belong to this device. Row
            # ownership needs equality on the row's own mac column.
            #
            # ⚠️ Checked rather than assumed: no rule message this
            # product currently emits quotes a SECOND device's address,
            # every one interpolates `obs.mac`. But `rule.description` is
            # externally sourced (the Argus importer populates it), so
            # deriving identity from message text is wrong in principle
            # even where it happens to work today. Same defect class as
            # #220, a pattern matched by the wrong operator.
            # Callers that want the fuzzy behaviour still have `q`.
            clauses.append(f"{prefix}mac = ?")
            params.append(mac)
        if severity is not None:
            clauses.append(f"{prefix}severity = ?")
            params.append(severity)
        if acknowledged is not None:
            clauses.append(f"{prefix}acknowledged = ?")
            params.append(1 if acknowledged else 0)
        if since_ts is not None:
            clauses.append(f"{prefix}ts >= ?")
            params.append(since_ts)
        if until_ts is not None:
            clauses.append(f"{prefix}ts <= ?")
            params.append(until_ts)
        if search is not None and search != "":
            like = _contains_pattern(search.lower())
            clauses.append(
                f"(LOWER({prefix}message) LIKE ? ESCAPE '\\' "
                f"OR LOWER({prefix}rule_name) LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like])
        if rule_type is not None and rule_type != "":
            # NULL-rule_type rows (alerts written pre-migration-015)
            # are excluded from any rule_type=<specific> filter -- the
            # honest answer for "we don't know what type this was."
            clauses.append(f"{prefix}rule_type = ?")
            params.append(rule_type)
        if q is not None and q != "":
            # q matches MAC + message (catches SSID for ssid-typed
            # rules whose message embeds the SSID) + manufacturer
            # (via the watchlist_metadata JOIN, alias m).
            qlike = _contains_pattern(q.lower())
            clauses.append(
                f"(LOWER(COALESCE({prefix}mac, '')) LIKE ? ESCAPE '\\' "
                f"OR LOWER({prefix}message) LIKE ? ESCAPE '\\' "
                "OR LOWER(COALESCE(m.vendor, '')) LIKE ? ESCAPE '\\')"
            )
            params.extend([qlike, qlike, qlike])
        if has_note == "with_note":
            clauses.append(f"{prefix}note IS NOT NULL")
        elif has_note == "without_note":
            clauses.append(f"{prefix}note IS NULL")
        if has_action in ("with_action", "without_action"):
            # Three OR'd signals: per-alert snooze (allowlist_ui.yaml
            # mac/oui match), permanent allowlist (allowlist.yaml
            # mac/oui match), and watchful tracking (mac-scoped
            # transitive: every alert from a MAC under an active
            # watchful_recurrence row inherits the action status,
            # because that's the suppression effect the operator
            # opted into). Snooze and allowlist signals are pre-
            # resolved into actioned_macs / actioned_oui_prefixes
            # by the handler (which loads the YAML files) -- this
            # layer never reads files. Rule_type_snoozes (migration
            # 017) intentionally excluded: a system-wide setting,
            # not a per-alert engagement.
            action_clauses: list[str] = []
            action_params: list = []
            if actioned_macs:
                placeholders = ",".join("?" for _ in actioned_macs)
                action_clauses.append(f"{prefix}mac IN ({placeholders})")
                action_params.extend(actioned_macs)
            for oui in actioned_oui_prefixes:
                action_clauses.append(f"{prefix}mac LIKE ?")
                action_params.append(f"{oui}:%")
            for pattern in actioned_mac_ranges:
                # Delegates to the connection-registered SQL function
                # set up in Database.__init__. Per-pattern clause keeps
                # the in/range semantics aligned with the alert-detail
                # page (mac_in_mac_range is the same helper both sides
                # call) and stays correct for /28 and /36 — the only
                # lengths parse_mac_range_pattern admits.
                #
                # NULL-mac guard: the IN()/LIKE clauses above propagate
                # NULL safely (SQL NULL semantics), but mac_in_mac_range
                # is a Python UDF that calls .replace on its arg and
                # raises on None. NULL-mac alerts can't match a mac-
                # keyed signal anyway, so short-circuit with IS NOT NULL
                # before the function is ever invoked. The without_action
                # branch below already wraps `combined` with a `mac IS
                # NULL OR NOT ...` outer guard, but SQLite isn't
                # guaranteed to short-circuit the OR before evaluating
                # the inner UDF — the inner guard is the load-bearing
                # one.
                action_clauses.append(
                    f"({prefix}mac IS NOT NULL "
                    f"AND mac_in_mac_range({prefix}mac, ?))"
                )
                action_params.append(pattern)
            action_clauses.append(
                "EXISTS (SELECT 1 FROM watchful_recurrence wr "
                f"WHERE wr.mac = {prefix}mac "
                "AND wr.archived_at IS NULL)"
            )
            combined = "(" + " OR ".join(action_clauses) + ")"
            if has_action == "with_action":
                clauses.append(combined)
            else:
                # NULL-mac alerts can't match any mac-keyed signal;
                # the OR collapses to NULL there and NOT NULL stays
                # NULL, silently dropping NULL-mac rows from BOTH
                # with_action and without_action result sets. Add
                # an explicit mac-is-null branch so without_action
                # behaves as "no action signal applies" rather than
                # "has mac and no signal applies."
                clauses.append(f"({prefix}mac IS NULL OR NOT {combined})")
            params.extend(action_params)
        # Any other value (including None / "all" / typo) is the
        # no-op default -- same silent-fallback semantic as rule_type
        # and window.
        return clauses, params

    def get_alert(self, alert_id: int) -> dict | None:
        row = self._conn.execute(
            "SELECT id, ts, rule_name, rule_type, mac, message, severity, "
            "acknowledged, note, note_updated_at FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()
        if row is None:
            return None
        alert = dict(row)
        if alert["mac"]:
            dev_row = self._conn.execute(
                "SELECT * FROM devices WHERE mac = ?", (alert["mac"],)
            ).fetchone()
            alert["device"] = dict(dev_row) if dev_row else None
        else:
            alert["device"] = None
        return alert

    _ALERT_WITH_MATCH_FILTER_KEYS = (
        "limit",
        "offset",
        "severity",
        "acknowledged",
        "since_ts",
        "until_ts",
        "search",
        "rule_type",
        "q",
        "has_note",
        "has_action",
        "actioned_macs",
        "actioned_oui_prefixes",
        "actioned_mac_ranges",
        "mac",
    )

    _ALERT_WITH_MATCH_SELECT = (
        "SELECT "
        "a.id AS id, a.ts AS ts, a.rule_name AS rule_name, "
        "a.rule_type AS rule_type, a.mac AS mac, "
        "a.message AS message, a.severity AS severity, "
        "a.acknowledged AS acknowledged, "
        "a.matched_watchlist_id AS matched_watchlist_id, "
        "a.note AS note, a.note_updated_at AS note_updated_at, "
        "w.id AS w_id, w.pattern AS w_pattern, "
        "w.pattern_type AS w_pattern_type, w.severity AS w_severity, "
        "w.description AS w_description, "
        "m.id AS m_id, m.argus_record_id AS m_argus_record_id, "
        "m.device_category AS m_device_category, m.confidence AS m_confidence, "
        "m.vendor AS m_vendor, m.source AS m_source, "
        "m.source_url AS m_source_url, m.source_excerpt AS m_source_excerpt, "
        "m.fcc_id AS m_fcc_id, m.geographic_scope AS m_geographic_scope, "
        "m.first_seen AS m_first_seen, m.last_verified AS m_last_verified, "
        "m.notes AS m_notes, m.created_at AS m_created_at, "
        "m.updated_at AS m_updated_at "
        "FROM alerts a "
        "LEFT JOIN watchlist w ON w.id = a.matched_watchlist_id "
        "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id"
    )

    @staticmethod
    def _alert_match_row_to_dict(row) -> dict:
        alert = {
            "id": row["id"],
            "ts": row["ts"],
            "rule_name": row["rule_name"],
            "rule_type": row["rule_type"],
            "mac": row["mac"],
            "message": row["message"],
            "severity": row["severity"],
            "acknowledged": row["acknowledged"],
            "matched_watchlist_id": row["matched_watchlist_id"],
            "note": row["note"],
            "note_updated_at": row["note_updated_at"],
        }
        if row["w_id"] is not None:
            alert["watchlist"] = {
                "id": row["w_id"],
                "pattern": row["w_pattern"],
                "pattern_type": row["w_pattern_type"],
                "severity": row["w_severity"],
                "description": row["w_description"],
            }
        else:
            alert["watchlist"] = None
        if row["m_id"] is not None:
            alert["watchlist_metadata"] = {
                "id": row["m_id"],
                "argus_record_id": row["m_argus_record_id"],
                "device_category": row["m_device_category"],
                "confidence": row["m_confidence"],
                "vendor": row["m_vendor"],
                "source": row["m_source"],
                "source_url": row["m_source_url"],
                "source_excerpt": row["m_source_excerpt"],
                "fcc_id": row["m_fcc_id"],
                "geographic_scope": row["m_geographic_scope"],
                "first_seen": row["m_first_seen"],
                "last_verified": row["m_last_verified"],
                "notes": row["m_notes"],
                "created_at": row["m_created_at"],
                "updated_at": row["m_updated_at"],
            }
        else:
            alert["watchlist_metadata"] = None
        return alert

    def get_alert_with_match(self, alert_id: int) -> dict | None:
        self._validate_alert_id(alert_id)
        row = self._conn.execute(
            f"{self._ALERT_WITH_MATCH_SELECT} WHERE a.id = ?",
            (alert_id,),
        ).fetchone()
        if row is None:
            return None
        return self._alert_match_row_to_dict(row)

    def get_evidence_for_alert(self, alert_id: int) -> dict | None:
        """Return the evidence snapshot for an alert, or None when absent.

        ``kismet_record`` and ``rssi_history`` come back already JSON-decoded
        so the caller (and the templating layer) does not need to know about
        the on-disk JSON columns. A malformed JSON column is reported via the
        ``kismet_record_corrupt`` / ``rssi_history_corrupt`` flags rather than
        raising — defense-in-depth so a single bad row cannot crash the
        alert detail page. The web handler is responsible for logging the
        warning when it sees a corrupt flag.
        """
        self._validate_alert_id(alert_id)
        row = self._conn.execute(
            "SELECT id, alert_id, mac, captured_at, kismet_record_json, "
            "rssi_history_json, gps_lat, gps_lon, gps_alt, gps_captured_at, "
            "do_not_publish "
            "FROM evidence_snapshots WHERE alert_id = ? ORDER BY id ASC LIMIT 1",
            (alert_id,),
        ).fetchone()
        if row is None:
            return None
        kismet_record: dict | None
        kismet_corrupt = False
        raw_kismet = row["kismet_record_json"]
        try:
            decoded = json.loads(raw_kismet) if raw_kismet else None
            kismet_record = decoded if isinstance(decoded, dict) else None
            if raw_kismet and kismet_record is None:
                kismet_corrupt = True
        except (json.JSONDecodeError, TypeError, ValueError):
            kismet_record = None
            kismet_corrupt = True
        rssi_history: list | None
        rssi_corrupt = False
        raw_rssi = row["rssi_history_json"]
        try:
            decoded = json.loads(raw_rssi) if raw_rssi else None
            rssi_history = decoded if isinstance(decoded, list) else None
            if raw_rssi and rssi_history is None:
                rssi_corrupt = True
        except (json.JSONDecodeError, TypeError, ValueError):
            rssi_history = None
            rssi_corrupt = True
        return {
            "id": row["id"],
            "alert_id": row["alert_id"],
            "mac": row["mac"],
            "captured_at": row["captured_at"],
            "kismet_record": kismet_record,
            "kismet_record_corrupt": kismet_corrupt,
            "rssi_history": rssi_history,
            "rssi_history_corrupt": rssi_corrupt,
            "gps_lat": row["gps_lat"],
            "gps_lon": row["gps_lon"],
            "gps_alt": row["gps_alt"],
            "gps_captured_at": row["gps_captured_at"],
            # do_not_publish is a v0.5.0 forward-compat column — no
            # producers in v0.4.0. Surfaced in the dict so future
            # consumers (public-feed export) can read it without a
            # second query.
            "do_not_publish": row["do_not_publish"],
        }

    def list_alerts_with_match(self, filters: dict | None = None) -> list[dict]:
        filters = filters or {}
        unknown = set(filters) - set(self._ALERT_WITH_MATCH_FILTER_KEYS)
        if unknown:
            raise ValueError(f"unknown filter keys: {sorted(unknown)}")

        limit = filters.get("limit", 100)
        offset = filters.get("offset", 0)
        self._validate_pagination(limit, offset)
        severity = filters.get("severity")
        if severity is not None and severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")

        clauses, params = self._alert_filter_clauses(
            severity=severity,
            acknowledged=filters.get("acknowledged"),
            since_ts=filters.get("since_ts"),
            until_ts=filters.get("until_ts"),
            search=filters.get("search"),
            rule_type=filters.get("rule_type"),
            q=filters.get("q"),
            has_note=filters.get("has_note"),
            has_action=filters.get("has_action"),
            actioned_macs=filters.get("actioned_macs", ()),
            actioned_oui_prefixes=filters.get("actioned_oui_prefixes", ()),
            actioned_mac_ranges=filters.get("actioned_mac_ranges", ()),
            mac=filters.get("mac"),
            alias="a",
        )
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            f"{self._ALERT_WITH_MATCH_SELECT} {where} "
            "ORDER BY a.ts DESC, a.id DESC LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        rows = self._conn.execute(sql, params).fetchall()
        return [self._alert_match_row_to_dict(r) for r in rows]

    def _stream(self, sql: str, params: list) -> Iterator[sqlite3.Row]:
        """Yield rows from a read-only connection opened just for this query.

        A half-read SELECT holds its connection on an old view of the database.
        On the shared connection that froze the whole web UI while a CSV was
        downloading: pages missed new alerts, and every write failed with
        "database is locked" once another process had written.
        """
        if self._path == ":memory:":  # tests only; no second connection can see it
            yield from self._conn.execute(sql, params)
            return
        # Starlette may run each step of a streamed response on another thread.
        conn = sqlite3.connect(
            f"{Path(self._path).resolve().as_uri()}?mode=ro",
            uri=True,
            detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES,
            check_same_thread=False,
        )
        try:
            conn.row_factory = sqlite3.Row
            conn.create_function(
                "mac_in_mac_range", 2, mac_in_mac_range, deterministic=True
            )
            yield from conn.execute(sql, params)
        finally:
            conn.close()

    def iter_alerts_with_match(self, filters: dict | None = None):
        # Streaming sibling of ``list_alerts_with_match`` for the
        # /alerts.csv export route. Same filter shape, same projection,
        # same ORDER BY -- but no LIMIT/OFFSET, and yields one dict at
        # a time so the export response can stream without buffering
        # the full result set. The sqlite3 cursor iterates rows lazily
        # at the C level, so memory stays roughly constant in the
        # row size for arbitrarily large filtered sets.
        filters = filters or {}
        unknown = set(filters) - set(self._ALERT_WITH_MATCH_FILTER_KEYS) - {"limit", "offset"}
        if unknown:
            raise ValueError(f"unknown filter keys: {sorted(unknown)}")
        severity = filters.get("severity")
        if severity is not None and severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")
        clauses, params = self._alert_filter_clauses(
            severity=severity,
            acknowledged=filters.get("acknowledged"),
            since_ts=filters.get("since_ts"),
            until_ts=filters.get("until_ts"),
            search=filters.get("search"),
            rule_type=filters.get("rule_type"),
            q=filters.get("q"),
            has_note=filters.get("has_note"),
            has_action=filters.get("has_action"),
            actioned_macs=filters.get("actioned_macs", ()),
            actioned_oui_prefixes=filters.get("actioned_oui_prefixes", ()),
            actioned_mac_ranges=filters.get("actioned_mac_ranges", ()),
            mac=filters.get("mac"),
            alias="a",
        )
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            f"{self._ALERT_WITH_MATCH_SELECT} {where} "
            "ORDER BY a.ts DESC, a.id DESC"
        )
        # closing(): a cancelled download must free the connection at once.
        with contextlib.closing(self._stream(sql, params)) as rows:
            for row in rows:
                yield self._alert_match_row_to_dict(row)

    def active_watchful_macs(self) -> frozenset[str]:
        # MACs with a non-archived watchful_recurrence row. Used by the
        # /alerts.csv export to compute the per-row action_taken column
        # without paying a per-row EXISTS subquery. One query, one
        # in-memory frozenset; cheap to recompute per export request.
        rows = self._conn.execute(
            "SELECT DISTINCT mac FROM watchful_recurrence WHERE archived_at IS NULL"
        ).fetchall()
        return frozenset(r["mac"] for r in rows)

    def _device_filter_sql(
        self,
        device_type: str | None,
        randomized: bool | None,
        probing: bool | None,
        q: str | None = None,
    ) -> tuple[str, list]:
        """Build the shared WHERE clause + params for list/count_devices.

        Both callers route through here so the page query and its
        COUNT(*) stay consistent -- a filter added here applies
        identically to both, and pagination can't drift.

        ``device_type='bluetooth'`` is a query-only alias expanding to
        the two stored BT subtypes; it is never a stored value (the
        schema CHECK doesn't admit it). ``probing`` filters on whether a
        device carries any stored probe SSID. The stored "no probes"
        value is NULL (merge_device_probe_ssids writes NULL, not '[]'),
        but the predicate also tolerates '' / '[]' so a hand-edited or
        legacy row can't land in the wrong bucket.

        ``q`` is a free-text search mirroring the /watchful ``q`` filter
        (substring LIKE), widened to the identity columns the devices
        table surfaces: ``mac``, ``ble_name``, ``oui_vendor``, and the
        device's last SSID -- the same ``ORDER BY ts DESC, id DESC
        LIMIT 1`` correlated subquery the list query renders in the
        "Last SSID" column, so a hit always corresponds to a value the
        operator can see in the row. SQLite ``LIKE`` is case-insensitive
        for ASCII, so "sony" matches a "Sony" vendor/name. The four
        OR'd terms AND-combine with the type/randomized/probing filters
        above, so search composes with them rather than replacing them.
        """
        clauses: list[str] = []
        params: list = []
        if device_type is not None:
            if device_type == "bluetooth":
                clauses.append("device_type IN ('ble', 'bt_classic')")
            elif device_type in self._DEVICE_TYPES:
                clauses.append("device_type = ?")
                params.append(device_type)
            else:
                raise ValueError(
                    f"device_type must be one of {self._DEVICE_TYPES} or 'bluetooth'"
                )
        if randomized is not None:
            clauses.append("is_randomized = ?")
            params.append(1 if randomized else 0)
        if probing is not None:
            if probing:
                clauses.append(
                    "(probe_ssids IS NOT NULL AND probe_ssids != '' "
                    "AND probe_ssids != '[]')"
                )
            else:
                clauses.append(
                    "(probe_ssids IS NULL OR probe_ssids = '' "
                    "OR probe_ssids = '[]')"
                )
        if q:
            like = _contains_pattern(q)
            clauses.append(
                "(mac LIKE ? ESCAPE '\\' OR ble_name LIKE ? ESCAPE '\\' "
                "OR oui_vendor LIKE ? ESCAPE '\\' "
                "OR (SELECT ssid FROM sightings WHERE sightings.mac = devices.mac "
                "ORDER BY ts DESC, id DESC LIMIT 1) LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like, like])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    def list_devices(
        self,
        *,
        limit: int = 200,
        offset: int = 0,
        device_type: str | None = None,
        randomized: bool | None = None,
        probing: bool | None = None,
        q: str | None = None,
        sort: str = DEVICES_DEFAULT_SORT,
        direction: str = DEVICES_DEFAULT_DIR,
    ) -> list[dict]:
        self._validate_pagination(limit, offset)
        where, params = self._device_filter_sql(device_type, randomized, probing, q)
        # last_rssi / last_ssid via correlated subqueries: the
        # idx_sightings_mac_ts index makes each lookup an indexed seek
        # to the most recent sighting per device. id DESC breaks ties
        # when two sightings share a timestamp so callers always see
        # the same row. LEFT-join semantics (NULL when no sighting
        # exists) fall out naturally — devices with zero sightings
        # surface NULL and the template renders an em-dash.
        #
        # Server-side column sort: ``sort``/``direction`` select a
        # whitelisted ORDER BY fragment from DEVICES_SORT_EXPRESSIONS
        # (never the raw param), silently falling back to the default
        # key so a stale/garbage ?sort= can neither 500 nor inject. The
        # PK ``mac`` is the stable secondary key, dropped when it is
        # already the primary to avoid a redundant ``mac, mac``. The
        # default (last_seen / desc) reproduces the prior hardcoded
        # ``ORDER BY last_seen DESC, mac`` exactly.
        order_expr = DEVICES_SORT_EXPRESSIONS.get(
            sort, DEVICES_SORT_EXPRESSIONS[DEVICES_DEFAULT_SORT]
        )
        order_dir = "ASC" if direction == "asc" else "DESC"
        tiebreak = "" if order_expr == "mac" else ", mac"
        sql = (
            "SELECT mac, device_type, first_seen, last_seen, sighting_count, "
            "oui_vendor, is_randomized, notes, probe_ssids, ble_name, "
            "ble_device_class, "
            "(SELECT rssi FROM sightings WHERE sightings.mac = devices.mac "
            "ORDER BY ts DESC, id DESC LIMIT 1) AS last_rssi, "
            "(SELECT ssid FROM sightings WHERE sightings.mac = devices.mac "
            "ORDER BY ts DESC, id DESC LIMIT 1) AS last_ssid "
            f"FROM devices {where} ORDER BY {order_expr} {order_dir}{tiebreak} "
            "LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def count_devices(
        self,
        *,
        device_type: str | None = None,
        randomized: bool | None = None,
        probing: bool | None = None,
        q: str | None = None,
    ) -> int:
        where, params = self._device_filter_sql(device_type, randomized, probing, q)
        sql = f"SELECT COUNT(*) FROM devices {where}"
        return int(self._conn.execute(sql, params).fetchone()[0])

    # --- /probes aggregation (read-only) ---------------------------------
    #
    # The aggregated Probes tab reads devices.probe_ssids two ways. The
    # "device" grouping is cheap: the SSIDs already live on the row, so
    # list_probe_devices is just list_devices narrowed to rows that carry
    # probes. The "ssid" grouping inverts that -- which devices probed each
    # network -- which means unnesting the JSON array across every device
    # with json_each. Pagination there runs on the *grouped* result, so a
    # request only ever materializes the current page's SSIDs and their
    # (capped) device lists, never every probe in the table.

    def _probe_device_filter_sql(self, q: str | None) -> tuple[str, list]:
        """WHERE clause + params shared by count/list_probe_devices.

        Base predicate restricts to devices carrying at least one stored
        probe SSID (mirrors the ``probing=True`` branch of
        _device_filter_sql: NULL is the canonical "none", but '' / '[]'
        are tolerated for hand-edited rows). ``q`` adds an OR over the
        device identity columns *and* the probe_ssids JSON text, so a
        substring search on a network name surfaces the devices that
        probed for it without unnesting -- the SSIDs are right there in
        the column.
        """
        clauses = [
            "(probe_ssids IS NOT NULL AND probe_ssids != '' "
            "AND probe_ssids != '[]')"
        ]
        params: list = []
        if q:
            like = _contains_pattern(q)
            clauses.append(
                "(mac LIKE ? ESCAPE '\\' OR ble_name LIKE ? ESCAPE '\\' "
                "OR oui_vendor LIKE ? ESCAPE '\\' "
                "OR probe_ssids LIKE ? ESCAPE '\\')"
            )
            params.extend([like, like, like, like])
        return "WHERE " + " AND ".join(clauses), params

    def count_probe_devices(self, *, q: str | None = None) -> int:
        """Count devices carrying at least one stored probe SSID.

        The pagination total for the device-grouped /probes view. ``q``
        is the same free-text filter as ``list_probe_devices``.
        """
        where, params = self._probe_device_filter_sql(q)
        return int(
            self._conn.execute(
                f"SELECT COUNT(*) FROM devices {where}", params
            ).fetchone()[0]
        )

    def count_devices_by_ble_device_class(self) -> dict[str, int]:
        """Per-class device counts for the decoded Apple Continuity class.

        Only the passive BLE bridge ever populates ``ble_device_class`` —
        the Kismet classic-HCI path surfaces no advertisement payload to
        decode and leaves it NULL — so a non-empty result is direct
        evidence the bridge is capturing and decoding, which is what the
        /settings panel reports. NULL rows are excluded because they mean
        "no Continuity data", not a class.
        """
        rows = self._conn.execute(
            "SELECT ble_device_class, COUNT(*) FROM devices "
            "WHERE ble_device_class IS NOT NULL "
            "GROUP BY ble_device_class ORDER BY COUNT(*) DESC"
        ).fetchall()
        return {str(row[0]): int(row[1]) for row in rows}

    def list_probe_devices(
        self, *, limit: int = 200, offset: int = 0, q: str | None = None
    ) -> list[dict]:
        """Devices carrying probe SSIDs, newest-seen first (device grouping).

        Each row carries the raw ``probe_ssids`` JSON the webui decodes
        with the ``probe_ssids_list`` filter (safe-by-default on malformed
        payloads), plus the identity columns the device label derives
        from. Ordered ``last_seen DESC, mac`` to match the /devices list.
        """
        self._validate_pagination(limit, offset)
        where, params = self._probe_device_filter_sql(q)
        sql = (
            "SELECT mac, device_type, first_seen, last_seen, oui_vendor, "
            "ble_name, probe_ssids "
            f"FROM devices {where} ORDER BY last_seen DESC, mac LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def _probe_ssid_filter_sql(self, q: str | None) -> tuple[str, list]:
        """WHERE clause + params for the json_each SSID-grouped queries.

        Restricts to device rows that carry probes AND whose payload is a
        valid JSON array -- the json_valid/json_type guard makes a single
        malformed or non-array row skip silently instead of throwing
        "malformed JSON" and 500-ing the whole page, matching the
        webui's defensive ``_probe_ssids_list`` decode. When ``q`` is set
        it filters the unnested SSID values (substring LIKE on the
        network name).
        """
        clauses = [
            "d.probe_ssids IS NOT NULL AND d.probe_ssids != '' "
            "AND d.probe_ssids != '[]'",
            "json_valid(d.probe_ssids)",
            "json_type(d.probe_ssids) = 'array'",
        ]
        params: list = []
        if q:
            clauses.append("j.value LIKE ? ESCAPE '\\'")
            params.append(_contains_pattern(q))
        return "WHERE " + " AND ".join(clauses), params

    def count_probe_ssids(self, *, q: str | None = None) -> int:
        """Count distinct probe SSIDs across all devices (SSID-grouped total).

        Unnests ``devices.probe_ssids`` with json_each and counts the
        distinct values, applying the same ``q`` SSID filter as
        ``list_probe_ssids`` so the page count and the page stay
        consistent.
        """
        where, params = self._probe_ssid_filter_sql(q)
        sql = (
            "SELECT COUNT(DISTINCT j.value) "
            "FROM devices d, json_each(d.probe_ssids) j " + where
        )
        return int(self._conn.execute(sql, params).fetchone()[0])

    def list_probe_ssids(
        self, *, limit: int = 200, offset: int = 0, q: str | None = None
    ) -> list[dict]:
        """Distinct probe SSIDs with device counts (SSID-grouped page).

        Unnests with json_each, groups by SSID value, and returns the
        page ordered by ``device_count DESC, ssid``. LIMIT/OFFSET run on
        the grouped result, so a request materializes only the page's
        SSIDs -- not every probe. Pair with
        ``list_devices_for_probe_ssids`` to fill in each group's devices.
        Returns dicts of ``{ssid, device_count}``.
        """
        self._validate_pagination(limit, offset)
        where, params = self._probe_ssid_filter_sql(q)
        sql = (
            "SELECT j.value AS ssid, COUNT(DISTINCT d.mac) AS device_count "
            "FROM devices d, json_each(d.probe_ssids) j " + where
            + " GROUP BY j.value ORDER BY device_count DESC, j.value "
            "LIMIT ? OFFSET ?"
        )
        params.extend([limit, offset])
        return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def list_devices_for_probe_ssids(
        self, ssids, *, per_ssid_cap: int = PROBE_SSID_DEVICES_CAP
    ) -> dict[str, list[dict]]:
        """Devices that probed each of ``ssids`` (SSID-grouped reveal data).

        One bounded query for the whole page's SSIDs (``j.value IN
        (...)``), capped to ``per_ssid_cap`` devices per SSID via a
        row-numbered window ordered newest-seen first -- so a single
        popular network can't materialize an unbounded device list. The
        same json_valid/json_type guard as the count/list queries keeps a
        malformed row from throwing. Returns ``{ssid: [device dict, ...]}``;
        an empty ``ssids`` returns ``{}`` without touching the DB.
        """
        ssids = list(ssids)
        if not ssids:
            return {}
        if (
            not isinstance(per_ssid_cap, int)
            or isinstance(per_ssid_cap, bool)
            or per_ssid_cap < 1
        ):
            raise ValueError("per_ssid_cap must be a positive int")
        placeholders = ",".join("?" * len(ssids))
        sql = (
            "SELECT ssid, mac, device_type, oui_vendor, ble_name FROM ("
            "SELECT j.value AS ssid, d.mac AS mac, d.device_type AS device_type, "
            "d.oui_vendor AS oui_vendor, d.ble_name AS ble_name, "
            "ROW_NUMBER() OVER (PARTITION BY j.value "
            "ORDER BY d.last_seen DESC, d.mac) AS rn "
            "FROM devices d, json_each(d.probe_ssids) j "
            "WHERE d.probe_ssids IS NOT NULL AND d.probe_ssids != '' "
            "AND d.probe_ssids != '[]' AND json_valid(d.probe_ssids) "
            "AND json_type(d.probe_ssids) = 'array' "
            f"AND j.value IN ({placeholders})"
            ") WHERE rn <= ? ORDER BY ssid, rn"
        )
        params = ssids + [per_ssid_cap]
        out: dict[str, list[dict]] = {}
        for r in self._conn.execute(sql, params).fetchall():
            out.setdefault(r["ssid"], []).append(
                {
                    "mac": r["mac"],
                    "device_type": r["device_type"],
                    "oui_vendor": r["oui_vendor"],
                    "ble_name": r["ble_name"],
                }
            )
        return out

    def get_device_with_sightings(self, mac: str, *, sighting_limit: int = 100) -> dict | None:
        if not isinstance(sighting_limit, int) or isinstance(sighting_limit, bool):
            raise ValueError("sighting_limit must be int")
        if sighting_limit < 1 or sighting_limit > 1000:
            raise ValueError("sighting_limit must be in [1, 1000]")
        dev_row = self._conn.execute(
            "SELECT mac, device_type, first_seen, last_seen, sighting_count, "
            "oui_vendor, is_randomized, notes, ble_device_class "
            "FROM devices WHERE mac = ?",
            (mac,),
        ).fetchone()
        if dev_row is None:
            return None
        sight_rows = self._conn.execute(
            "SELECT id, ts, rssi, ssid, location_id FROM sightings "
            "WHERE mac = ? ORDER BY ts DESC, id DESC LIMIT ?",
            (mac, sighting_limit),
        ).fetchall()
        return {
            "device": dict(dev_row),
            "sightings": [dict(r) for r in sight_rows],
        }

    def list_sightings_for_mac(
        self,
        mac: str,
        *,
        since_ts: int | None = None,
        until_ts: int | None = None,
        limit: int = 1000,
    ) -> list[dict]:
        """The most recent sightings for one device WITHIN a window.

        ⛔ Not the same as filtering ``get_device_with_sightings`` after
        the fact, and the difference is a wrong document rather than a
        slow one. That method takes the newest ``sighting_limit`` rows
        for the device and knows nothing about a window, so a caller
        asking for an old window on a busy device gets the newest rows,
        filters them all away, and reports zero sightings for a period
        that has plenty. Applying the window in SQL is the only way the
        limit means "the newest rows IN THE WINDOW".
        """
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise ValueError("limit must be int")
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be in [1, 1000]")
        clauses = ["mac = ?"]
        params: list = [mac]
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(int(since_ts))
        if until_ts is not None:
            clauses.append("ts <= ?")
            params.append(int(until_ts))
        params.append(limit)
        rows = self._conn.execute(
            "SELECT id, ts, rssi, ssid, location_id, gps_lat, gps_lon, gps_alt FROM sightings "
            f"WHERE {' AND '.join(clauses)} ORDER BY ts DESC, id DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def gps_places_for_mac(
        self,
        mac: str,
        *,
        since_ts: int | None = None,
        until_ts: int | None = None,
        limit: int = 500,
    ) -> dict:
        """Every stored position for one device in a window, grouped by place.

        A place is the position rounded to 4 decimal places (about 11 m).
        Grouped in SQL over the whole window, so the case file's 1000-row
        sighting cap does not hide where the device was seen. Returns
        ``places`` (oldest first, at most ``limit``), ``total_places`` and
        ``without_position`` (sightings in the window with no fix).
        """
        clauses = ["mac = ?"]
        params: list = [mac]
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(int(since_ts))
        if until_ts is not None:
            clauses.append("ts <= ?")
            params.append(int(until_ts))
        where = " AND ".join(clauses)
        with self._lock:
            rows = self._conn.execute(
                "SELECT ROUND(gps_lat, 4) AS lat, ROUND(gps_lon, 4) AS lon,"
                " COUNT(*) AS sightings, MIN(ts) AS first_seen, MAX(ts) AS last_seen"
                f" FROM sightings WHERE {where} AND gps_lat IS NOT NULL AND gps_lon IS NOT NULL"
                " GROUP BY ROUND(gps_lat, 4), ROUND(gps_lon, 4)"
                " ORDER BY first_seen, lat, lon",
                params,
            ).fetchall()
            missing = self._conn.execute(
                f"SELECT COUNT(*) FROM sightings WHERE {where}"
                " AND (gps_lat IS NULL OR gps_lon IS NULL)",
                params,
            ).fetchone()[0]
        places = [dict(r) for r in rows]
        return {
            "places": places[:limit],
            "total_places": len(places),
            "without_position": int(missing),
        }

    def summarize_sightings_for_mac(
        self, mac: str, *, since_ts: int | None = None, until_ts: int | None = None
    ) -> dict:
        """Per-location aggregates and a true row count for one device.

        ⛔ Not derivable from what the caller already has, which is why
        this exists. ``get_device_with_sightings`` returns at most
        ``sighting_limit`` of the most recent rows, so a per-location
        summary built from those is wrong exactly when the cap bites.
        And ``devices.sighting_count`` is a lifetime counter incremented
        on every upsert; retention deletes sighting ROWS without
        decrementing it, so using it as "how many rows are there" would
        report pruning as capping. The case file has to keep those two
        apart, because one is a cap this export chose and the other is
        data that no longer exists.

        Counts rows, honours the same window as the rest of the export,
        and is read-only.
        """
        clauses = ["mac = ?"]
        params: list = [mac]
        if since_ts is not None:
            clauses.append("ts >= ?")
            params.append(int(since_ts))
        if until_ts is not None:
            clauses.append("ts <= ?")
            params.append(int(until_ts))
        where = " AND ".join(clauses)
        rows = self._conn.execute(
            "SELECT location_id, COUNT(*) AS n, MIN(ts) AS first_ts, MAX(ts) AS last_ts "
            f"FROM sightings WHERE {where} "
            "GROUP BY location_id ORDER BY first_ts ASC, location_id ASC",
            params,
        ).fetchall()
        locations = [
            {
                "location_id": str(r["location_id"]),
                "sighting_count": int(r["n"]),
                "first_seen": int(r["first_ts"]),
                "last_seen": int(r["last_ts"]),
            }
            for r in rows
        ]
        return {
            "total": sum(loc["sighting_count"] for loc in locations),
            "locations": locations,
        }

    def list_watchlist(self) -> list[dict]:
        rows = self._conn.execute(
            "SELECT id, pattern, pattern_type, severity, description "
            "FROM watchlist ORDER BY pattern_type, pattern"
        ).fetchall()
        return [dict(r) for r in rows]

    def add_watchlist(
        self,
        *,
        pattern: str,
        pattern_type: str,
        severity: str,
        description: str | None = None,
        metadata: dict | None = None,
    ) -> tuple[int, bool]:
        """Insert a watchlist row, idempotent on ``(pattern, pattern_type)``
        **for any pattern this method will store at all**.

        ⚠️ Validation runs BEFORE the existing-row lookup, so the idempotence
        above does not extend to patterns this method refuses. A `mac_range`
        it cannot derive columns from, or an `oui` on a reserved prefix, raises
        `ValueError` **even when an identical row is already present** — such
        rows exist in every deployment because `cli/import_argus.py` inserts
        through ``insert_watchlist_if_absent`` and bypasses this method entirely (221 of the 444
        bundled `oui` rows are on locally-administered prefixes; see
        docs/AUDIT_REGISTER.md Finding 37).

        ⭐ That ordering is deliberate, not an oversight. "This row could never
        fire" is the more useful answer than "it already exists", and callers
        already handle it: `cli/seed_watchlist.py` logs the reason and counts
        the entry as skipped, exactly as it would for a duplicate, so a seed
        run is not aborted by one such line. The docstring is what was wrong —
        it promised idempotence unconditionally, and a caller written against
        that promise would not expect a raise on a row it had just seen.

        Returns ``(watchlist_id, inserted)``. ``inserted`` is ``False``
        when a row for the same ``(pattern, pattern_type)`` already
        existed: its id is returned and severity is left untouched -- a
        re-add never silently downgrades an existing entry. The table
        has no UNIQUE constraint on the pair (migration 001), so the
        check-then-insert is the dedup. A row that is already there is
        returned without the write lock, so that works while another program
        is writing. A new row is checked again and inserted in one ``unit()``,
        so two writers cannot both insert. That also means a new row cannot be
        added inside an open ``transaction()`` or ``unit()``.

        ``metadata`` is what ``upsert_metadata`` takes. A new row and its
        metadata are saved in the same unit, or neither is. An existing row
        gets the metadata too.

        This is the sanctioned write surface for the device-detail
        "add to watchlist" operator action. It mirrors the CLI seed
        path (``seed_watchlist._get_or_insert_watchlist_id``) but lives
        on the Database API so the web layer never issues raw SQL.
        """
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("pattern must be a non-empty str")
        if pattern_type not in self._WATCHLIST_PATTERN_TYPES:
            raise ValueError(
                f"pattern_type must be one of {self._WATCHLIST_PATTERN_TYPES}"
            )
        if severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")
        # mac_range is matched from the DERIVED columns, never from
        # ``pattern``. ``_lookup_mac_range_matches`` queries the migration-011
        # partial index on (mac_range_prefix_length, mac_range_prefix), so a
        # row written with those NULL is stored, listed by /settings, counted
        # by /healthz.json -- and can never match an observation. Before this,
        # only the Argus importer populated them, so every hand-seeded and
        # UI-created mac_range row was inert. Measured 2026-08-15: the seeder
        # logged "inserted mac_range/3c:5a:b4:d/28 (high)" and the row never
        # fired, even with the argus_mac_range rule enabled.
        #
        # Same failure mode the comment above ``normalize_pattern`` in
        # seed_watchlist names -- "a row stored in non-canonical form silently
        # never matches" -- one layer further in.
        mac_range_prefix: str | None = None
        mac_range_prefix_length: int | None = None
        if pattern_type == "mac_range":
            try:
                mac_range_prefix, mac_range_prefix_length = parse_mac_range_pattern(pattern)
            except ValueError as exc:
                # Fail closed. Storing a row nothing can match is worse than
                # refusing it: the operator is told they are being watched over
                # and they are not.
                raise ValueError(
                    f"mac_range pattern {pattern!r} is not a shape lynceus can "
                    f"match ({exc}); refusing to store a watchlist row that "
                    "could never fire"
                ) from exc
        if pattern_type == "oui":
            # Fail closed, same reasoning as mac_range above and the same
            # operator harm: `rules.evaluate`'s watchlist_oui branch calls
            # `_is_reserved_oui_mac` on the OBSERVATION and drops the hit
            # before the DB is consulted -- so a row on a reserved prefix is
            # accepted here, listed on /watchlist beside working entries, and
            # can never fire. Measured 2026-08-15: `resolve_matched_oui_for_eval`
            # FOUND the row and the guard discarded it afterwards.
            #
            # ⚠️ This does NOT replace that guard and must not be read as
            # doing so. `cli/import_argus.py` inserts watchlist rows through
            # `insert_watchlist_if_absent`, bypassing this method entirely. This closes the
            # OPERATOR-facing paths (web UI, seeder) so a person is told
            # immediately instead of being silently ignored later.
            #
            # ⛔ An earlier draft of this comment justified the guard by
            # "~40 rows with pattern=00:00:00" in the bundled snapshot,
            # copied from `import_argus.py`'s placeholder-skip comment.
            # Measured 2026-08-15 on the shipped default_watchlist.csv
            # (schema_version=31, exported 2026-06-03): across all 41,508
            # rows, `identifier == '00:00:00'` appears **ZERO** times. That
            # importer skip matches the exact string, so it drops nothing
            # from this snapshot.
            #
            # The guard's real workload is bigger and a different shape --
            # of 444 bundled `oui` rows, 221 are LOCALLY-ADMINISTERED, and
            # the importer does not filter those. They land in every
            # deployment and can never match, because the eval-time guard
            # drops the observation before the DB is consulted. So the guard
            # is needed MORE than the old comment claimed, for other rows.
            # See docs/AUDIT_REGISTER.md, Finding 37.
            from lynceus.rules import _is_reserved_oui_mac

            reserved, reason = _is_reserved_oui_mac(f"{pattern}:00:00:00")
            if reserved:
                # `_is_reserved_oui_mac` echoes the prefix back as its reason
                # for the exact-match classes, which reads as a tautology in a
                # log line the operator actually sees ("is 00:00:00"). The
                # seeder surfaces this verbatim as
                # "skipping entry oui/00:00:00: ...", so say what the class IS.
                why = (
                    reason
                    if reason and reason.startswith("locally-administered")
                    else "a reserved prefix (placeholder, broadcast or multicast)"
                )
                raise ValueError(
                    f"oui pattern {pattern!r} is {why}; lynceus never matches "
                    f"one against an observation, so this row could never fire"
                )
        # Our lock, so another thread's unfinished insert is not read here.
        with self._lock:
            existing = self.get_watchlist_entry_by_pattern(pattern, pattern_type)
        if existing is not None:
            if metadata is not None:
                self.upsert_metadata(int(existing["id"]), metadata)
            return int(existing["id"]), False
        with self.unit() as conn:
            watchlist_id, inserted = insert_watchlist_if_absent(
                conn,
                (
                    pattern,
                    pattern_type,
                    severity,
                    description,
                    mac_range_prefix,
                    mac_range_prefix_length,
                ),
            )
            if metadata is not None:
                Database._write_metadata(conn, watchlist_id, metadata)
        return watchlist_id, inserted

    def get_watchlist_entry_by_pattern(
        self, pattern: str, pattern_type: str
    ) -> dict | None:
        """Return the watchlist row for ``(pattern, pattern_type)``, or None.

        Used by the device-detail panel to render current membership
        ("on watchlist (severity X)") and to re-render after an add.
        First match by id ascending; the table permits duplicates (no
        UNIQUE constraint) but the add path is dedup-guarded.
        """
        if not isinstance(pattern, str) or not pattern:
            return None
        row = self._conn.execute(
            "SELECT id, pattern, pattern_type, severity, description "
            "FROM watchlist WHERE pattern = ? AND pattern_type = ? "
            "ORDER BY id ASC LIMIT 1",
            (pattern, pattern_type),
        ).fetchone()
        return dict(row) if row else None

    # --- watchlist_metadata (Argus side table) ----------------------------

    # ⛔ THE SINGLE SOURCE OF TRUTH for watchlist pattern types. Import this;
    # do not re-declare it.
    #
    # This tuple must match the ``pattern_type`` CHECK constraint on the
    # ``watchlist`` table exactly, and
    # ``tests/test_watchlist_pattern_type_manifest.py`` asserts that against the
    # live schema so a migration cannot silently outgrow it.
    #
    # 🪤 It already had, twice, and the failure was silent in the direction that
    # matters. Migration 019 added ``ssid_pattern`` and migration 021 added
    # ``imei_tac``; this tuple stayed at eight. Because
    # ``watchlist_pattern_type_counts`` seeds its dict from these keys and then
    # only fills keys it already has, rows of an unlisted type are counted as
    # zero rather than reported. Measured on three seeded rows of three types:
    # watchlist holds 3, the reported total is 1. ``/healthz.json`` under-reports
    # the operator's watchlist and ``/settings`` hides the rows entirely --
    # "your watchlist has 1 entry" when it has 3, in a tool whose whole job is
    # knowing what it is watching.
    #
    # There were three independently-drifted copies of this list (here,
    # ``webui/app.py``, ``cli/seed_watchlist.py``), which is why a single
    # definition is worth more than a correct one.
    _WATCHLIST_PATTERN_TYPES = (
        "mac",
        "oui",
        "ssid",
        "ssid_pattern",
        "ble_uuid",
        "mac_range",
        "ble_manufacturer_id",
        "drone_id_prefix",
        "ble_local_name",
        "imei_tac",
    )
    _METADATA_OPTIONAL_FIELDS = (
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
    )
    _METADATA_ALLOWED_FIELDS = (
        "argus_record_id",
        "device_category",
        *_METADATA_OPTIONAL_FIELDS,
    )

    def upsert_metadata(self, watchlist_id: int, fields: dict) -> int:
        """Insert or update one row's metadata; returns the metadata id.

        A call that would change nothing returns without the write lock, so
        that works while another program is writing. Anything else is checked
        and written in one ``unit()``, so two writers cannot both find nothing
        and insert, and cannot be done inside an open ``transaction()`` or
        ``unit()``.
        """
        # Our lock, so another thread's unfinished write is not read here.
        with self._lock:
            stored = self.get_metadata_by_watchlist_id(watchlist_id)
        if (
            stored is not None
            # Anything _write_metadata would refuse goes on to it.
            and fields.get("argus_record_id")
            and fields.get("device_category")
            and set(fields) <= set(self._METADATA_ALLOWED_FIELDS)
            and all(stored[k] == v for k, v in fields.items())
        ):
            return int(stored["id"])
        with self.unit() as conn:
            return Database._write_metadata(conn, watchlist_id, fields)

    @staticmethod
    def _write_metadata(conn: sqlite3.Connection, watchlist_id: int, fields: dict) -> int:
        """``upsert_metadata``'s check and write, on the caller's connection."""
        if not isinstance(watchlist_id, int) or isinstance(watchlist_id, bool):
            raise ValueError("watchlist_id must be int")
        if not isinstance(fields, dict):
            raise ValueError("fields must be a dict")
        if not fields.get("argus_record_id"):
            raise ValueError("fields['argus_record_id'] is required")
        if not fields.get("device_category"):
            raise ValueError("fields['device_category'] is required")
        unknown = set(fields) - set(Database._METADATA_ALLOWED_FIELDS)
        if unknown:
            raise ValueError(f"unknown metadata fields: {sorted(unknown)}")

        now_ts = int(time.time())
        existing = conn.execute(
            "SELECT id FROM watchlist_metadata WHERE watchlist_id = ?",
            (watchlist_id,),
        ).fetchone()
        if existing is None:
            cols = ["watchlist_id", *fields.keys(), "created_at", "updated_at"]
            values = [watchlist_id, *fields.values(), now_ts, now_ts]
            placeholders = ", ".join("?" for _ in cols)
            cur = conn.execute(
                f"INSERT INTO watchlist_metadata({', '.join(cols)}) VALUES ({placeholders})",
                values,
            )
            return int(cur.lastrowid)
        # Content-equality short-circuit: fetch the stored row's
        # values for exactly the requested field set and skip the
        # UPDATE when every requested field already matches. Excludes
        # ``id`` / ``created_at`` / ``updated_at`` by construction
        # — they are never in the caller-provided ``fields`` dict
        # (rejected at the _METADATA_ALLOWED_FIELDS whitelist check
        # above). This makes the function idempotent against an
        # unchanged row — no UPDATE fires, ``updated_at`` does not
        # bump — as layered defense behind the import_argus
        # peer-collide and within-import dup gates. ``fields.keys()``
        # is whitelist-validated above, so direct interpolation into
        # the SELECT column list is safe.
        select_cols = ", ".join(fields.keys())
        stored = conn.execute(
            f"SELECT {select_cols} FROM watchlist_metadata WHERE id = ?",
            (existing["id"],),
        ).fetchone()
        if stored is not None and all(
            stored[k] == v for k, v in fields.items()
        ):
            return int(existing["id"])
        set_clause = ", ".join(f"{k} = ?" for k in fields)
        values = [*fields.values(), now_ts, watchlist_id]
        conn.execute(
            f"UPDATE watchlist_metadata SET {set_clause}, updated_at = ? "
            f"WHERE watchlist_id = ?",
            values,
        )
        return int(existing["id"])

    def get_metadata_by_watchlist_id(self, watchlist_id: int) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM watchlist_metadata WHERE watchlist_id = ?",
            (watchlist_id,),
        ).fetchone()
        return dict(row) if row else None

    def get_metadata_by_argus_record_id(self, argus_record_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT * FROM watchlist_metadata WHERE argus_record_id = ?",
            (argus_record_id,),
        ).fetchone()
        return dict(row) if row else None

    def get_watchlist_with_metadata(self, watchlist_id: int) -> dict | None:
        # Single-row sibling of ``list_watchlist_with_metadata``: same
        # column projection, but indexed by ``w.id`` so the /watchlist/<id>
        # detail route does not have to load every row (the full Argus
        # import lands ~22k rows; ``list_watchlist_with_metadata`` returns
        # all of them and the route would then filter in Python).
        # ``metadata_id`` is the alias the route uses to detect a present
        # JOIN partner.
        row = self._conn.execute(
            "SELECT "
            "w.id AS id, w.pattern, w.pattern_type, w.severity, w.description, "
            "w.mac_range_prefix, w.mac_range_prefix_length, "
            "m.id AS metadata_id, m.argus_record_id, m.device_category, "
            "m.confidence, m.vendor, m.source, m.source_url, m.source_excerpt, "
            "m.fcc_id, m.geographic_scope, m.first_seen, m.last_verified, "
            "m.notes, m.created_at, m.updated_at "
            "FROM watchlist w "
            "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id "
            "WHERE w.id = ? LIMIT 1",
            (watchlist_id,),
        ).fetchone()
        return dict(row) if row else None

    def list_watchlist_with_metadata(
        self,
        filters: dict | None = None,
    ) -> list[dict]:
        filters = filters or {}
        unknown = set(filters) - {"pattern_type", "severity", "device_category"}
        if unknown:
            raise ValueError(f"unknown filter keys: {sorted(unknown)}")
        pattern_type = filters.get("pattern_type")
        severity = filters.get("severity")
        device_category = filters.get("device_category")
        if pattern_type is not None and pattern_type not in self._WATCHLIST_PATTERN_TYPES:
            raise ValueError(f"pattern_type must be one of {self._WATCHLIST_PATTERN_TYPES}")
        if severity is not None and severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")

        clauses: list[str] = []
        params: list = []
        if pattern_type is not None:
            clauses.append("w.pattern_type = ?")
            params.append(pattern_type)
        if severity is not None:
            clauses.append("w.severity = ?")
            params.append(severity)
        if device_category is not None:
            clauses.append("m.device_category = ?")
            params.append(device_category)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT "
            "w.id AS id, w.pattern, w.pattern_type, w.severity, w.description, "
            "w.mac_range_prefix, w.mac_range_prefix_length, "
            "m.id AS metadata_id, m.argus_record_id, m.device_category, "
            "m.confidence, m.vendor, m.source, m.source_url, m.source_excerpt, "
            "m.fcc_id, m.geographic_scope, m.first_seen, m.last_verified, "
            "m.notes, m.created_at, m.updated_at "
            "FROM watchlist w "
            "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id "
            f"{where} "
            "ORDER BY w.pattern_type, w.pattern"
        )
        rows = self._conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    # --- Filtered + paginated watchlist for /watchlist list page ----------
    #
    # The full Argus import lands ~22k rows in ``watchlist``. The
    # pre-rc5 ``list_watchlist_with_metadata`` returns every row to
    # Python and sorts there; that does not scale past a few thousand
    # rows. ``list_watchlist_filtered`` is the paginated sibling: a
    # COUNT query for the footer and a LIMIT/OFFSET'd SELECT for the
    # page, both sharing ``_build_watchlist_filter_clauses`` so the
    # two never diverge (same invariant /alerts ack-all-visible
    # depends on). The ``device_category=__none__`` sentinel selects
    # rows with no metadata JOIN partner -- the "uncategorized"
    # bucket for yaml-seeded / bundled rows the operator may want
    # to triage separately from Argus-imported rows.

    _WATCHLIST_UNCATEGORIZED_SENTINEL = "__none__"

    @staticmethod
    def _build_watchlist_filter_clauses(
        *,
        q: str | None,
        pattern_type: str | None,
        severity: str | None,
        device_category: str | None,
    ) -> tuple[list[str], list]:
        """Build the shared WHERE clauses + bind params for
        list_watchlist_filtered's COUNT and SELECT halves.

        Treats empty strings as "absent" (the route layer passes
        "" through for unset form fields). The ``q`` clause matches
        case-insensitively against pattern, vendor (the "manufacturer"
        column in the prompt's vocabulary), argus_record_id, and
        device_category -- the four columns an operator is likely to
        type into the search box. COALESCE collapses NULLs to "" so
        a NULL vendor on a yaml-seeded row doesn't blow the predicate.
        """
        clauses: list[str] = []
        params: list = []
        if pattern_type is not None and pattern_type != "":
            clauses.append("w.pattern_type = ?")
            params.append(pattern_type)
        if severity is not None and severity != "":
            clauses.append("w.severity = ?")
            params.append(severity)
        if device_category is not None and device_category != "":
            if device_category == Database._WATCHLIST_UNCATEGORIZED_SENTINEL:
                clauses.append("m.device_category IS NULL")
            else:
                clauses.append("m.device_category = ?")
                params.append(device_category)
        if q is not None and q != "":
            qlike = _contains_pattern(q.lower())
            clauses.append(
                "("
                "LOWER(w.pattern) LIKE ? ESCAPE '\\' "
                "OR LOWER(COALESCE(m.vendor, '')) LIKE ? ESCAPE '\\' "
                "OR LOWER(COALESCE(m.argus_record_id, '')) LIKE ? ESCAPE '\\' "
                "OR LOWER(COALESCE(m.device_category, '')) LIKE ? ESCAPE '\\'"
                ")"
            )
            params.extend([qlike, qlike, qlike, qlike])
        return clauses, params

    _WATCHLIST_FROM_FOR_FILTERS = (
        "FROM watchlist w "
        "LEFT JOIN watchlist_metadata m ON m.watchlist_id = w.id"
    )

    # The sort key matches the pre-rc5 Python-side
    # ``_watchlist_sort_key`` (severity desc by importance then pattern
    # alphabetical). ``w.id`` is the deterministic tiebreaker so two
    # rows with identical (severity, pattern) do not flicker between
    # pages on repeat renders. SQLite returns the same row order for
    # COUNT-clamped LIMIT/OFFSET pagination only when ORDER BY is
    # total; the id tiebreaker makes it so.
    _WATCHLIST_ORDER_BY = (
        "ORDER BY CASE w.severity "
        "WHEN 'high' THEN 0 WHEN 'med' THEN 1 WHEN 'low' THEN 2 ELSE 3 END, "
        "w.pattern, w.id"
    )

    def list_watchlist_filtered(
        self,
        *,
        q: str | None = None,
        pattern_type: str | None = None,
        severity: str | None = None,
        device_category: str | None = None,
        page: int = 1,
        per_page: int = 50,
    ) -> tuple[list[WatchlistRow], int]:
        """Return ``(rows for page, total matching count)``.

        The COUNT query and the page SELECT share
        ``_build_watchlist_filter_clauses`` and
        ``_WATCHLIST_FROM_FOR_FILTERS`` -- single filter-builder
        invariant, mirroring /alerts. ``page`` is 1-indexed and is
        floored at 1 here; out-of-range clamping against the total
        is the caller's job (the route uses the shared
        ``build_pagination`` helper for that).
        """
        if (
            pattern_type is not None
            and pattern_type != ""
            and pattern_type not in self._WATCHLIST_PATTERN_TYPES
        ):
            raise ValueError(f"pattern_type must be one of {self._WATCHLIST_PATTERN_TYPES}")
        if severity is not None and severity != "" and severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")
        if not isinstance(page, int) or isinstance(page, bool) or page < 1:
            raise ValueError("page must be a positive int")
        if not isinstance(per_page, int) or isinstance(per_page, bool) or per_page < 1:
            raise ValueError("per_page must be a positive int")

        clauses, params = self._build_watchlist_filter_clauses(
            q=q,
            pattern_type=pattern_type,
            severity=severity,
            device_category=device_category,
        )
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        count_sql = f"SELECT COUNT(*) {self._WATCHLIST_FROM_FOR_FILTERS} {where}"
        total = int(self._conn.execute(count_sql, params).fetchone()[0])

        offset = (page - 1) * per_page
        page_sql = (
            "SELECT "
            "w.id AS id, w.pattern, w.pattern_type, w.severity, w.description, "
            "w.mac_range_prefix, w.mac_range_prefix_length, "
            "m.vendor, m.confidence, m.device_category, m.argus_record_id "
            f"{self._WATCHLIST_FROM_FOR_FILTERS} "
            f"{where} {self._WATCHLIST_ORDER_BY} LIMIT ? OFFSET ?"
        )
        page_params = [*params, per_page, offset]
        rows = self._conn.execute(page_sql, page_params).fetchall()
        return [
            WatchlistRow(
                id=int(r["id"]),
                pattern=r["pattern"],
                pattern_type=r["pattern_type"],
                severity=r["severity"],
                description=r["description"],
                mac_range_prefix=r["mac_range_prefix"],
                mac_range_prefix_length=r["mac_range_prefix_length"],
                vendor=r["vendor"],
                confidence=r["confidence"],
                device_category=r["device_category"],
                argus_record_id=r["argus_record_id"],
            )
            for r in rows
        ], total

    def iter_watchlist_filtered(
        self,
        *,
        q: str | None = None,
        pattern_type: str | None = None,
        severity: str | None = None,
        device_category: str | None = None,
    ):
        # Streaming sibling of ``list_watchlist_filtered`` for the
        # /watchlist.csv export. Same filter shape, same ORDER BY,
        # no LIMIT/OFFSET, yields one dict per row over the sqlite3
        # cursor so the export stays roughly constant-memory across
        # the full ~22k-row Argus corpus. Column projection is wider
        # than the list helper: includes source_url, source_excerpt,
        # fcc_id, geographic_scope, first_seen, last_verified, and
        # notes from watchlist_metadata so operators get the full
        # Argus provenance for offline triage.
        if (
            pattern_type is not None
            and pattern_type != ""
            and pattern_type not in self._WATCHLIST_PATTERN_TYPES
        ):
            raise ValueError(f"pattern_type must be one of {self._WATCHLIST_PATTERN_TYPES}")
        if severity is not None and severity != "" and severity not in self._ALERT_SEVERITIES:
            raise ValueError(f"severity must be one of {self._ALERT_SEVERITIES}")
        clauses, params = self._build_watchlist_filter_clauses(
            q=q,
            pattern_type=pattern_type,
            severity=severity,
            device_category=device_category,
        )
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT "
            "w.id AS id, w.pattern, w.pattern_type, w.severity, w.description, "
            "w.mac_range_prefix, w.mac_range_prefix_length, "
            "m.argus_record_id, m.device_category, m.confidence, m.vendor, "
            "m.source, m.source_url, m.source_excerpt, m.fcc_id, "
            "m.geographic_scope, m.first_seen, m.last_verified, m.notes "
            f"{self._WATCHLIST_FROM_FOR_FILTERS} "
            f"{where} {self._WATCHLIST_ORDER_BY}"
        )
        # closing(): a cancelled download must free the connection at once.
        with contextlib.closing(self._stream(sql, params)) as rows:
            for row in rows:
                yield dict(row)

    def distinct_watchlist_device_categories(self) -> list[str]:
        """Return the sorted distinct non-NULL ``device_category``
        values in ``watchlist_metadata``, for the filter-bar
        dropdown on /watchlist.

        Live query is acceptable at current scale (22k rows, a
        SELECT DISTINCT on a non-indexed column completes in
        single-digit milliseconds on SQLite). If the cardinality
        becomes pathological for any reason, a cached snapshot at
        import time is the obvious follow-up. NULL is excluded
        from the result set because the route exposes "no
        category" via the ``__none__`` sentinel option instead.
        """
        rows = self._conn.execute(
            "SELECT DISTINCT device_category FROM watchlist_metadata "
            "WHERE device_category IS NOT NULL "
            "ORDER BY device_category"
        ).fetchall()
        return [r["device_category"] for r in rows]

    # --- Alert acknowledgement actions and stats --------------------------

    @staticmethod
    def _validate_alert_id(alert_id: int) -> None:
        if not isinstance(alert_id, int) or isinstance(alert_id, bool):
            raise ValueError("alert_id must be a positive int")
        if alert_id < 1:
            raise ValueError("alert_id must be a positive int")

    @staticmethod
    def _validate_actor_and_note(actor: str, note: str | None) -> str:
        if not isinstance(actor, str):
            raise ValueError("actor must be a non-empty string")
        cleaned = actor.strip()
        if not cleaned:
            raise ValueError("actor must be a non-empty string")
        if note is not None:
            if not isinstance(note, str):
                raise ValueError("note must be a string")
            if len(note) > 500:
                raise ValueError("note must be <= 500 chars")
        return cleaned

    def update_alert_note(
        self,
        alert_id: int,
        note_text: str,
        *,
        now_ts: int | None = None,
    ) -> bool:
        """Set or clear the operator triage note for an alert.

        ``note_text`` is plain text. Empty / whitespace-only input
        CLEARS the note (sets both columns to NULL); a non-empty
        value writes the stripped text plus an updated_at timestamp.
        ``now_ts`` defaults to ``int(time.time())`` -- server-side
        clock is the single source of truth for the timestamp.

        Returns True if the alert existed and was updated, False if
        ``alert_id`` did not match a row. Length-validation
        (``_ALERT_NOTE_MAX_CHARS``) raises ``ValueError`` before any
        DB write so an over-cap submission cannot partially apply.

        Distinct from ``alert_actions.note`` (the per-ack/unack
        action-history note) and from ``watchlist_metadata.notes``
        (Argus-imported metadata). This column is one persistent
        triage conclusion per alert; the action history continues
        to record per-event notes orthogonally.
        """
        self._validate_alert_id(alert_id)
        if not isinstance(note_text, str):
            raise ValueError("note_text must be a string")
        if len(note_text) > self._ALERT_NOTE_MAX_CHARS:
            raise ValueError(
                f"note_text must be <= {self._ALERT_NOTE_MAX_CHARS} chars "
                f"(got {len(note_text)})"
            )
        stripped = note_text.strip()
        if not stripped:
            persist: str | None = None
            ts_value: int | None = None
        else:
            persist = stripped
            ts_value = now_ts if now_ts is not None else int(time.time())
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE alerts SET note = ?, note_updated_at = ? WHERE id = ?",
                (persist, ts_value, alert_id),
            )
            return cur.rowcount > 0

    def _set_alert_ack(
        self,
        alert_id: int,
        *,
        action: str,
        actor: str,
        note: str | None,
        ts: int,
    ) -> bool:
        self._validate_alert_id(alert_id)
        actor_clean = self._validate_actor_and_note(actor, note)
        target_flag = 1 if action == "ack" else 0
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT acknowledged FROM alerts WHERE id = ?", (alert_id,)
            ).fetchone()
            if row is None:
                return False
            self._conn.execute(
                "UPDATE alerts SET acknowledged = ? WHERE id = ?",
                (target_flag, alert_id),
            )
            self._conn.execute(
                "INSERT INTO alert_actions(alert_id, action, ts, actor, note) "
                "VALUES (?, ?, ?, ?, ?)",
                (alert_id, action, ts, actor_clean, note),
            )
            return True

    def acknowledge_alert(
        self,
        alert_id: int,
        *,
        actor: str,
        note: str | None = None,
        ts: int,
    ) -> bool:
        return self._set_alert_ack(alert_id, action="ack", actor=actor, note=note, ts=ts)

    def unacknowledge_alert(
        self,
        alert_id: int,
        *,
        actor: str,
        note: str | None = None,
        ts: int,
    ) -> bool:
        return self._set_alert_ack(alert_id, action="unack", actor=actor, note=note, ts=ts)

    def bulk_acknowledge_alerts(
        self,
        alert_ids: list[int],
        *,
        actor: str,
        note: str | None = None,
        ts: int,
    ) -> dict:
        if not isinstance(alert_ids, list):
            raise ValueError("alert_ids must be a list of ints")
        if len(alert_ids) == 0:
            raise ValueError("alert_ids must be non-empty")
        if len(alert_ids) > 1000:
            raise ValueError("alert_ids must contain at most 1000 ids")
        for aid in alert_ids:
            self._validate_alert_id(aid)
        actor_clean = self._validate_actor_and_note(actor, note)

        requested = len(alert_ids)
        unique_ids = list(dict.fromkeys(alert_ids))
        acknowledged = 0
        already_acked = 0
        missing = 0
        action_rows = 0
        with self._lock, self._conn:
            for aid in unique_ids:
                row = self._conn.execute(
                    "SELECT acknowledged FROM alerts WHERE id = ?", (aid,)
                ).fetchone()
                if row is None:
                    missing += 1
                    continue
                if row["acknowledged"] == 1:
                    already_acked += 1
                else:
                    self._conn.execute(
                        "UPDATE alerts SET acknowledged = 1 WHERE id = ?",
                        (aid,),
                    )
                    acknowledged += 1
                self._conn.execute(
                    "INSERT INTO alert_actions(alert_id, action, ts, actor, note) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (aid, "ack", ts, actor_clean, note),
                )
                action_rows += 1
        return {
            "requested": requested,
            "acknowledged": acknowledged,
            "already_acked": already_acked,
            "missing": missing,
            "action_rows_written": action_rows,
        }

    def list_alert_actions(self, alert_id: int, *, limit: int = 50) -> list[dict]:
        self._validate_alert_id(alert_id)
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise ValueError("limit must be int")
        if limit < 1 or limit > 1000:
            raise ValueError("limit must be in [1, 1000]")
        rows = self._conn.execute(
            "SELECT id, action, ts, actor, note FROM alert_actions "
            "WHERE alert_id = ? ORDER BY ts DESC, id DESC LIMIT ?",
            (alert_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def alert_severity_counts(self, *, since_ts: int | None = None) -> dict:
        counts = {"low": 0, "med": 0, "high": 0}
        if since_ts is None:
            sql = "SELECT severity, COUNT(*) FROM alerts GROUP BY severity"
            params: tuple = ()
        else:
            sql = "SELECT severity, COUNT(*) FROM alerts WHERE ts >= ? GROUP BY severity"
            params = (since_ts,)
        for sev, count in self._conn.execute(sql, params).fetchall():
            if sev in counts:
                counts[sev] = int(count)
        return counts

    def count_alerts_grouped_by_rule_name(
        self, *, since_ts: int | None = None
    ) -> dict[str, RuleStats]:
        """Return ``{rule_name: RuleStats}`` for alerts in the time window.

        Single aggregation query — one round-trip regardless of how
        many distinct ``rule_name`` values exist. ``since_ts`` is an
        epoch-seconds lower bound (inclusive, matches the
        ``alerts.ts >= ?`` shape used elsewhere); ``None`` means
        all-time aggregation. Rules that never fired in the window
        are absent from the dict — callers default missing entries
        to ``RuleStats(count=0, last_fired_ts=None)`` rather than
        filling them in here (keeps the dict small and the rendering
        loop branch-free at the call site).

        ``rule_name`` is the operator-visible identifier from
        rules.yaml — the same string that lands in
        ``alerts.rule_name`` at write time. Pre-migration-015 rows
        with NULL ``rule_type`` still count toward their
        ``rule_name`` aggregate; this helper deliberately ignores
        ``rule_type`` so the count reflects the operator's
        rules.yaml view, not the post-rc5 type-axis subset.

        Backed by the ``idx_alerts_ts`` index for the ``ts >= ?``
        clause; the ``GROUP BY rule_name`` is unindexed but
        operates over the already-filtered range. At current scale
        (rules.yaml typically dozens of entries, alerts table small
        enough that filtered aggregates are sub-100ms) live-querying
        on every /rules render is cheaper than any caching scheme.
        """
        if since_ts is None:
            sql = (
                "SELECT rule_name, COUNT(*), MAX(ts) "
                "FROM alerts GROUP BY rule_name"
            )
            params: tuple = ()
        else:
            sql = (
                "SELECT rule_name, COUNT(*), MAX(ts) "
                "FROM alerts WHERE ts >= ? GROUP BY rule_name"
            )
            params = (since_ts,)
        out: dict[str, RuleStats] = {}
        for rule_name, count, max_ts in self._conn.execute(sql, params).fetchall():
            if rule_name is None:
                # Defensive: alerts.rule_name is NOT NULL in the
                # schema, but a hand-edited DB or a future column
                # relaxation should not crash the /rules page.
                continue
            out[str(rule_name)] = RuleStats(
                count=int(count),
                last_fired_ts=int(max_ts) if max_ts is not None else None,
            )
        return out

    def count_alerts_grouped_by_rule_type(
        self, *, since_ts: int | None = None
    ) -> dict[str, RuleStats]:
        """Return ``{rule_type: RuleStats}`` for alerts in the time window.

        Type-axis sibling of ``count_alerts_grouped_by_rule_name`` --
        same time-window filter, same fire-count + last-fired shape,
        but bucketed by ``alerts.rule_type`` instead of ``rule_name``.
        Operators use this on /rules to see total fires at the type
        level without mentally summing per-rule_name rows.

        Pre-migration-015 rows with NULL ``rule_type`` are filtered
        out: they can't be bucketed cleanly into a type aggregate.
        This is the deliberate inverse of
        ``count_alerts_grouped_by_rule_name`` (which keeps them under
        their ``rule_name``); the per-type view is post-rc5 only.

        Backed by ``idx_alerts_ts`` for the ``ts >= ?`` clause; the
        ``GROUP BY rule_type`` is unindexed but operates over the
        already-filtered range. RuleType cardinality is bounded by
        the literal set in ``rules.RuleType`` (currently 9 values),
        so the grouping work is constant-bounded regardless of
        alert volume.
        """
        if since_ts is None:
            sql = (
                "SELECT rule_type, COUNT(*), MAX(ts) "
                "FROM alerts WHERE rule_type IS NOT NULL "
                "GROUP BY rule_type"
            )
            params: tuple = ()
        else:
            sql = (
                "SELECT rule_type, COUNT(*), MAX(ts) "
                "FROM alerts WHERE ts >= ? AND rule_type IS NOT NULL "
                "GROUP BY rule_type"
            )
            params = (since_ts,)
        out: dict[str, RuleStats] = {}
        for rule_type, count, max_ts in self._conn.execute(sql, params).fetchall():
            if rule_type is None:
                continue
            out[str(rule_type)] = RuleStats(
                count=int(count),
                last_fired_ts=int(max_ts) if max_ts is not None else None,
            )
        return out

    def add_rule_type_snooze(
        self,
        rule_type: str,
        expires_at: int,
        added_at: int,
        note: str | None = None,
    ) -> bool:
        """Insert (or replace) the rule_type snooze row.

        Upsert semantic: re-snoozing a rule_type that already has an
        active snooze overwrites ``expires_at`` / ``added_at`` /
        ``note`` rather than failing — the operator
        clicking "snooze 24h" on an already-snoozed rule_type wants
        the new window applied, not an error. Returns True on success.

        Caller computes ``expires_at = now_ts + duration_seconds`` so
        the duration-whitelist enforcement lives at the POST-route
        layer; this helper trusts the value passed in.

        Validates ``rule_type`` is a non-empty string. The webui-side
        validates against the ``rules.RuleType`` literal set; this
        helper rejects only the trivially-invalid case so a direct
        caller (e.g. a future CLI surface) doesn't accidentally insert
        an empty string as a primary key.
        """
        if not isinstance(rule_type, str) or not rule_type:
            raise ValueError("rule_type must be a non-empty string")
        if not isinstance(expires_at, int) or isinstance(expires_at, bool):
            raise ValueError("expires_at must be an int (epoch seconds)")
        if not isinstance(added_at, int) or isinstance(added_at, bool):
            raise ValueError("added_at must be an int (epoch seconds)")
        with self._lock, self._conn:
            # ⛔ An upsert, not `INSERT OR REPLACE`. The two are equivalent
            # for this row today -- both statements set all four columns -- so
            # this is a change of MECHANISM, not of behaviour, and it buys two
            # things.
            #
            # 1. `REPLACE` is invisible to `sqlite3.set_authorizer`: it reports
            #    `SQLITE_INSERT` on the table with no column and no delete,
            #    indistinguishable from a legitimate insert. An upsert reports
            #    `SQLITE_UPDATE` per column, so the runtime gate that
            #    SPEC_unit_of_work.md §7 is built on can actually see it.
            # 2. `REPLACE` deletes the old row first. It is only harmless here
            #    because the statement happens to name every column; add a
            #    column to `rule_type_snoozes` and a re-snooze would silently
            #    reset it to its default. The upsert touches what it names.
            self._conn.execute(
                "INSERT INTO rule_type_snoozes("
                "rule_type, expires_at, added_at, note) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(rule_type) DO UPDATE SET "
                "expires_at = excluded.expires_at, "
                "added_at = excluded.added_at, "
                "note = excluded.note",
                (rule_type, expires_at, added_at, note),
            )
        return True

    def remove_rule_type_snooze(self, rule_type: str) -> bool:
        """Delete the snooze row for ``rule_type``.

        Returns True if a row existed and was deleted, False if no
        snooze existed. The webui "unsnooze" POST handler is idempotent
        — operators double-clicking the button get a 303 either way
        and the template re-renders against current state.
        """
        if not isinstance(rule_type, str) or not rule_type:
            raise ValueError("rule_type must be a non-empty string")
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM rule_type_snoozes WHERE rule_type = ?",
                (rule_type,),
            )
        return cur.rowcount > 0

    def list_active_rule_type_snoozes(self, now_ts: int) -> list[RuleTypeSnooze]:
        """Return all snoozes whose ``expires_at > now_ts``.

        Expired-but-not-yet-deleted rows are filtered here (the
        cleanup_expired_rule_type_snoozes physical delete runs on
        poller cycle, so between cycles a stale row may briefly exist
        in the table without gating any alerts). The /rules render
        consumes this list and shows the rendered badge / unsnooze
        button only for active rows.

        Sorted by ``rule_type ASC`` for deterministic render order;
        the /rules page iterates rules.yaml entries against this list
        via a dict membership test, so the sort order is for tests
        that read the full active set.
        """
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        rows = self._conn.execute(
            "SELECT rule_type, expires_at, added_at, note "
            "FROM rule_type_snoozes WHERE expires_at > ? "
            "ORDER BY rule_type ASC",
            (now_ts,),
        ).fetchall()
        return [
            RuleTypeSnooze(
                rule_type=str(r["rule_type"]),
                expires_at=int(r["expires_at"]),
                added_at=int(r["added_at"]),
                note=r["note"],
            )
            for r in rows
        ]

    def repair_future_dated_rule_type_snoozes(self, now_ts: int) -> list[tuple[str, int]]:
        """Re-base snoozes written by a process whose clock was wrong.

        ⛔ The web UI is a SEPARATE PROCESS from the poller. It has no
        `ClockAnchor` and no `clock_trusted` gate — `webui/app.py` computes
        `expires_at = int(time.time()) + duration_seconds` and persists that
        absolute deadline. So an operator clicking "snooze 24h" while the host
        clock is wrong stores a deadline that is wrong by the same amount.
        Measured with the clock +91 days fast: the 24-hour snooze stayed active
        for 92 DAYS after NTP corrected it. They silenced something for a day
        and it was silent for three months.

        ⭐ No new column is needed, which is the point. `add_rule_type_snooze`
        already persists BOTH `expires_at` and `added_at`, and its own docstring
        says the caller computes `expires_at = now_ts + duration_seconds` — so
        `expires_at - added_at` IS the operator's intended duration, already
        stored. A row whose `added_at` lies in the future was written on a
        jumped clock; re-basing it onto a trusted clock preserves exactly the
        window that was asked for.

        ⚠️ Keyed on `added_at`, not on `expires_at`. A future `expires_at` is
        the NORMAL state of a live snooze and re-basing on that would reset
        every healthy one on every tick. `added_at` in the future is not
        reachable by any correct write.

        ⚠️ Caller MUST pass a trusted `now_ts` — this is a repair, and repairing
        against a bad clock is how you corrupt the rows that were fine. It is
        also why this runs BEFORE `cleanup_expired_rule_type_snoozes`: a
        re-based row must not be deleted by the same tick that fixed it.

        Returns ``[(rule_type, intended_duration_seconds), ...]`` for the rows
        it re-based, so the caller can log what the operator will actually see.
        """
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        rows = self._conn.execute(
            "SELECT rule_type, added_at, expires_at FROM rule_type_snoozes "
            "WHERE added_at > ?",
            (now_ts,),
        ).fetchall()
        repaired: list[tuple[str, int]] = []
        if not rows:
            return repaired
        with self._lock, self._conn:
            for row in rows:
                duration = int(row["expires_at"]) - int(row["added_at"])
                # A non-positive duration means the row is not merely
                # future-dated, it is incoherent. Leave it: the ordinary expiry
                # path deletes it, and inventing a window the operator never
                # chose would be worse than letting it lapse.
                if duration <= 0:
                    continue
                # ⛔ COMPARE-AND-SWAP on the values we actually read, not just
                # on the primary key. The SELECT above runs outside this
                # transaction, and `add_rule_type_snooze` is INSERT OR REPLACE
                # in a SEPARATE PROCESS -- so between the read and this write
                # the operator can replace the row. Keyed only on `rule_type`,
                # this UPDATE then stamped the FRESH row with the STALE row's
                # duration: a new 1h snooze silently became 24h, i.e. 23 extra
                # hours of suppression nobody asked for. That is the dangerous
                # direction, because a suppressed alert is a follower not
                # reported. Found by a cold read of the composed subsystem.
                cur = self._conn.execute(
                    "UPDATE rule_type_snoozes SET added_at = ?, expires_at = ? "
                    "WHERE rule_type = ? AND added_at = ? AND expires_at = ?",
                    (
                        now_ts,
                        now_ts + duration,
                        row["rule_type"],
                        int(row["added_at"]),
                        int(row["expires_at"]),
                    ),
                )
                # rowcount 0 means the row changed under us; the operator's
                # newer write wins and we must NOT report a repair we did not
                # make -- the return value drives an operator-facing WARNING.
                if cur.rowcount:
                    repaired.append((str(row["rule_type"]), duration))
        return repaired

    def repair_future_dated_watchful_snoozes(self, now_ts: int) -> list[tuple[str, int]]:
        """Third instance of the same defect, and the most harmful.

        `create_watchful_from_alert` computes
        `snooze_expires_at = now_ts + snooze_duration_seconds` from the WEB
        process's clock, which has no `ClockAnchor`.

        ⚠️ `snooze_expires_at` gates the ORIGINAL alert pipeline for that MAC
        (OQ-3) -- not merely the recurrence escalation. Measured with the web
        clock +91 days fast, on a device the operator had explicitly watchlisted
        as HIGH severity:

            day  1: high-severity notifications = 0
            day 30: high-severity notifications = 0
            day 60: high-severity notifications = 0

        ⇒ A "watch this device, snooze its alerts for 24 hours" silences the
        operator's own stalker alert for 92 DAYS.

        ⭐ Repairable for the same reason as the other two: `created_at` is
        persisted next to `snooze_expires_at`, so their difference is the
        duration the operator actually chose.

        ⚠️ `snooze_expires_at IS NULL` is the "forever" option, a deliberate
        permanent suppression with no duration to preserve. Left untouched --
        inventing a window would convert the operator's explicit choice into a
        snooze that silently expires.

        Returns ``[(mac, intended_duration_seconds), ...]`` for rows re-based.
        """
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        rows = self._conn.execute(
            "SELECT id, mac, created_at, snooze_expires_at FROM watchful_recurrence "
            "WHERE created_at > ? AND snooze_expires_at IS NOT NULL "
            "AND archived_at IS NULL",
            (now_ts,),
        ).fetchall()
        repaired: list[tuple[str, int]] = []
        if not rows:
            return repaired
        with self._lock, self._conn:
            for row in rows:
                duration = int(row["snooze_expires_at"]) - int(row["created_at"])
                if duration <= 0:
                    continue
                # ⛔ COMPARE-AND-SWAP, same reason as the rule_type sibling: the
                # SELECT above ran outside this transaction, and the WEB UI is a
                # SEPARATE PROCESS -- so the lock cannot help here and the row can
                # change underneath. Keyed only on `id`, this stamped the OLD
                # duration onto whatever the operator had just written.
                cur = self._conn.execute(
                    "UPDATE watchful_recurrence SET snooze_expires_at = ? "
                    "WHERE id = ? AND snooze_expires_at = ?",
                    (now_ts + duration, int(row["id"]), int(row["snooze_expires_at"])),
                )
                # Reporting a repair that did not happen puts a false line in the
                # operator's log, which is the same class of defect as the repair.
                if cur.rowcount:
                    repaired.append((str(row["mac"]), duration))
        return repaired

    def repair_future_dated_watchful_baselines(self, now_ts: int) -> list[tuple[str, int]]:
        """Clamp a `last_seen_at` that a wrong clock pushed into the future.

        ⛔ A FOURTH site, and it bypasses the gate #69 added. `last_seen_at` is
        the baseline for the 24-hour recurrence debounce
        (`gap = observed_at - last_seen_at`), so #69 gated the POLLER's write to
        it. `reset_watchful_recurrence` writes the same column from the WEB
        process, which has no anchor.

        Measured — the operator clicks "reset" on an escalated entry while the
        host clock is +91 days fast, then the clock is corrected:

            real sighting at day  4: counted=False
            real sighting at day 30: counted=False
            real sighting at day 91: counted=False
            real sighting at day 92: counted=True

        ⇒ Their intent in clicking reset is "start watching this device fresh".
        The tool did the opposite: it stopped watching for three months.

        ⚠️ Unlike the three deadline sites there is no duration to preserve --
        `last_seen_at` is a POINT, not a window. A device cannot have been seen
        in the future, so the honest repair is to clamp to the trusted clock,
        which is also exactly what "start fresh" meant.

        ⚠️ Deliberately does NOT touch `created_at`, even though the same reset
        can push it forward. `repair_future_dated_watchful_snoozes` keys on
        `created_at > now_ts` to recognise a row written on a jumped clock --
        clamping it here would erase that provenance and silently disable the
        other repair.

        Returns ``[(mac, seconds_clamped), ...]``.
        """
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        rows = self._conn.execute(
            "SELECT id, mac, last_seen_at FROM watchful_recurrence "
            "WHERE last_seen_at > ? AND archived_at IS NULL",
            (now_ts,),
        ).fetchall()
        repaired: list[tuple[str, int]] = []
        if not rows:
            return repaired
        with self._lock, self._conn:
            for row in rows:
                # ⛔ COMPARE-AND-SWAP. `last_seen_at` is the SOLE lifecycle clock
                # for an unactioned entry, so a stale-read overwrite can move a row
                # the operator just reset straight into the archive window -- the
                # fail-CLOSED direction (Finding 51's shape, arriving from the other
                # side). Cross-process, so the lock does not cover it.
                cur = self._conn.execute(
                    "UPDATE watchful_recurrence SET last_seen_at = ? "
                    "WHERE id = ? AND last_seen_at = ?",
                    (now_ts, int(row["id"]), int(row["last_seen_at"])),
                )
                if cur.rowcount:
                    repaired.append(
                        (str(row["mac"]), int(row["last_seen_at"]) - now_ts)
                    )
        return repaired

    def find_impossible_rule_type_snoozes(self, now_ts: int) -> list[ImpossibleSnooze]:
        """Expired snoozes whose ``added_at`` predates this database's own first migration.

        Returns ``[(rule_type, added_at, duration_seconds), ...]``.

        ⛔ **`expires_at <= now_ts` is REQUIRED and is not a tidiness filter.**
        Without it this reported rows that were still IN FORCE, while the
        caller's message told the operator their snooze *"has already passed"*
        and *"is being discarded"* -- **both false, about a snooze they could
        watch working.** Scoping the query to exactly the rows the purge is
        about to delete makes the message true about the row's fate, and means
        each row is normally reported once rather than on every poll cycle
        forever.

        ⚠️ **"Once" is not a guarantee, and the earlier wording claimed it
        was.** The bound comes from the purge deleting the row immediately
        afterwards; report and purge are two statements, not one transaction.
        If the DELETE fails (locked, read-only, I/O error) or the process stops
        between them, the row survives and is reported again next tick. Making
        that airtight needs durable reported-state or an atomic
        ``DELETE … RETURNING``; it is bounded-in-practice, not by construction.
        Found by a cold cross-model read of the merged change; reproduced in
        `internal/session1-harnesses/verify_sol_f41.py` before it was believed.

        ⚠️ **This is a DISAGREEMENT between the row and the schema history, not
        a proof about the clock.** ``applied_at`` is stamped by the same host
        clock (see below), so a database migrated while the clock read AHEAD
        gives a floor above legitimate later writes. The caller must phrase it
        as a disagreement and must not assert which side is wrong, nor that the
        snooze suppressed nothing -- it may well have been in force for the
        whole period before the clock was corrected.

        ⭐ **This is an ORDERING fact, not a clock judgement**, which is why it
        works where clock reasoning does not. A row cannot have been written
        before the schema that holds it existed. Finding 41 recorded a
        post-hoc repair as *"believed impossible -- an ``added_at`` in the past
        is indistinguishable from an ordinary old row"*. It is distinguishable
        for one population, and this is the discriminator.

        ⚠️ **The blind spot, which must be published beside it:**
        ``schema_migrations.applied_at`` is stamped ``int(time.time())`` by the
        SAME host clock. So this catches an install whose clock was RIGHT when
        the database was created and later moved BACKWARD -- a dead RTC
        battery, the common shape. It is **silent** on an install whose clock
        was wrong from the very first migration, because the floor is then
        wrong by the same amount. That is the RTC-less-Pi residual Finding 41
        names, and nothing here closes it.

        ⛔ ``MIN(applied_at)`` deliberately, not the version that created
        ``rule_type_snoozes``: hardcoding a migration number has broken five
        call sites across four files on this project before.

        ⛔ **It is NOT "conservative", and the docstring said it was.** The
        original text here claimed the minimum "can only flag FEWER rows, never
        more", i.e. no false positives. That is false, and the counter-example
        is ordinary: a database migrated while the clock read AHEAD (bad RTC or
        timezone at provisioning) stamps a floor in the future, so every
        legitimate later write sits below it. Measured -- a healthy 24h snooze
        flagged, active, and not purged. **Being a subset of a faulty heuristic
        does not make a heuristic sound.** The `expires_at <= now_ts` scope
        above is what keeps that case from producing a false message, not the
        choice of MIN.

        ⛔ **Never raises.** A diagnostic that can change what its caller does
        is the defect this project has now shipped twice -- once emptying an
        allowlist, once taking the daemon down at startup. On any failure this
        reports nothing and the caller's behaviour is exactly unchanged.
        """
        try:
            row = self._conn.execute("SELECT MIN(applied_at) FROM schema_migrations").fetchone()
            if row is None or row[0] is None:
                return []
            floor = int(row[0])
            return [
                ImpossibleSnooze(str(rt), int(added), int(exp) - int(added))
                for rt, added, exp in self._conn.execute(
                    "SELECT rule_type, added_at, expires_at FROM rule_type_snoozes "
                    "WHERE added_at < ? AND expires_at <= ?",
                    (floor, now_ts),
                )
            ]
        except Exception:  # noqa: BLE001 -- see above; a report must never decide
            return []

    def find_impossible_watchful_snoozes(
        self, now_ts: int
    ) -> list[ImpossibleWatchfulSnooze]:
        """Expired watchful snoozes on entries created before this database was.

        The second of the four deadline backends to get a BACKWARD reporter
        (Finding 56). ``repair_future_dated_watchful_snoozes`` catches a clock
        that jumped FORWARD; nothing saw the backward case, and the backward
        case is the one that silently delivers **none** of the snooze the
        operator asked for. Measured, for a 24h snooze on a clock 6 years
        behind that was later corrected: `operator gets 0.0h of 24.0h`, with
        no message anywhere.

        Same ordering discriminator as ``find_impossible_rule_type_snoozes``,
        and it works here for the same reason: a row cannot have been written
        before the schema that holds it existed. The provenance column is
        ``created_at`` -- **not** ``snooze_expires_at`` and **not**
        ``last_seen_at``, both of which are deliberately re-written and clamped
        and so carry no information about when the row was born.

        ⛔ **A NULL ``snooze_expires_at`` means snoozed FOREVER** (``poller.py``:
        ``snooze_active = snooze_expires_at is None or snooze_expires_at >
        now_ts``), **not "no snooze"**. A forever-snooze has no deadline to be
        wrong about, and reporting one would tell the operator their working
        suppression had failed.

        ⚠️ The explicit ``IS NOT NULL`` below is **redundant and cannot fail on
        its own** -- SQLite's ``NULL <= x`` is NULL, never true, so the deadline
        comparison already excludes forever-snoozes. It is kept as a statement
        of intent and as cover for anyone making that comparison NULL-tolerant
        (a ``COALESCE`` would report every forever-snooze on the install), and
        it is called out as redundant here so nobody reads it as load-bearing.
        Its plant SURVIVED, which is how this was noticed.

        ⛔ **``snooze_expires_at <= now_ts`` is REQUIRED for the same reason
        #139 had to add it to the sibling.** A snooze written on a behind clock
        can still be IN FORCE if its duration outruns the error -- the operator
        is getting less than they asked for, but they are getting something,
        and telling them it "has already passed" would be false about a
        suppression they can watch working.

        ⚠️ Inherits every caveat of the sibling, and they are not repeated
        lightly: this is a DISAGREEMENT between the row and the schema history,
        not proof about which clock was wrong; ``applied_at`` is stamped by the
        same host clock, so a database migrated while the clock read AHEAD puts
        the floor above legitimate later writes (the caller must phrase it as a
        disagreement); and an install whose clock has been wrong since its
        FIRST migration is invisible to all of this.

        ⛔ **Never raises.** A diagnostic that can change what its caller does is
        a defect this project has shipped twice. On any failure this reports
        nothing and the caller behaves exactly as before.
        """
        try:
            row = self._conn.execute(
                "SELECT MIN(applied_at) FROM schema_migrations"
            ).fetchone()
            if row is None or row[0] is None:
                return []
            floor = int(row[0])
            return [
                ImpossibleWatchfulSnooze(
                    int(eid), str(mac), int(created), int(exp) - int(created)
                )
                for eid, mac, created, exp in self._conn.execute(
                    "SELECT id, mac, created_at, snooze_expires_at "
                    "FROM watchful_recurrence "
                    "WHERE created_at < ? "
                    "AND snooze_expires_at IS NOT NULL "
                    "AND snooze_expires_at <= ? "
                    "AND archived_at IS NULL",
                    (floor, now_ts),
                )
            ]
        except Exception:  # noqa: BLE001 -- see above; a report must never decide
            return []

    def cleanup_expired_rule_type_snoozes(self, now_ts: int) -> int:
        """Physically delete snoozes whose ``expires_at <= now_ts``.

        Called from the poller cycle. Between cycles, the gate-time
        ``is_rule_type_snoozed`` filter on ``expires_at > now_ts``
        already ignores expired rows — this is housekeeping, not
        correctness. Returns the count of rows deleted (caller can
        log if non-zero).
        """
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM rule_type_snoozes WHERE expires_at <= ?",
                (now_ts,),
            )
        return cur.rowcount

    def is_rule_type_snoozed(
        self, rule_type: str, now_ts: int
    ) -> RuleTypeSnooze | None:
        """Single-row lookup for the alert-emit gate.

        Returns the live ``RuleTypeSnooze`` when one exists with
        ``expires_at > now_ts``; returns ``None`` for any of:
        - no row exists for this rule_type (the common case — no
          snooze applies)
        - a row exists but has expired (``expires_at <= now_ts``;
          gate gracefully ignores until cleanup runs)

        The gate calls this on every emitted RuleHit. The PK lookup
        is sub-millisecond; checking ``expires_at`` inline in SQL
        means a single round-trip without a follow-up filter.
        """
        if not isinstance(rule_type, str) or not rule_type:
            return None
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        row = self._conn.execute(
            "SELECT rule_type, expires_at, added_at, note "
            "FROM rule_type_snoozes WHERE rule_type = ? AND expires_at > ?",
            (rule_type, now_ts),
        ).fetchone()
        if row is None:
            return None
        return RuleTypeSnooze(
            rule_type=str(row["rule_type"]),
            expires_at=int(row["expires_at"]),
            added_at=int(row["added_at"]),
            note=row["note"],
        )

    # ------------------------------------------------------------------
    # watchful_recurrence helpers (migration 018)
    #
    # Four operations: lookup-active-by-mac, record-sighting,
    # escalate, auto-archive. Phase 1 entries are created via
    # direct INSERT in tests; Phase 2's operator UI will add a
    # create helper. None of the helpers below assume "escalated
    # is terminal" -- a Phase 2 reset-from-escalated transition
    # (clears escalated_at, resets sighting_count) interoperates
    # cleanly with all four (record_watchful_sighting keeps
    # counting; escalate_watchful_recurrence will fire again on a
    # second threshold cross; auto-archive applies regardless of
    # prior escalation state).
    # ------------------------------------------------------------------

    WATCHFUL_RECURRENCE_DEBOUNCE_SECONDS = 86400
    WATCHFUL_RECURRENCE_ARCHIVE_QUIET_SECONDS = 86400 * 90
    WATCHFUL_RECURRENCE_ESCALATION_THRESHOLD = 4

    def get_active_watchful_recurrence_by_mac(
        self, mac: str
    ) -> WatchfulRecurrence | None:
        """Resolve the active watchful entry for ``mac``, or None.

        "Active" means ``archived_at IS NULL``. Archived rows are
        retained in the table for audit but are not surfaced to
        the gate. The caller (poller) checks ``snooze_expires_at``
        independently when deciding whether the escalation alert
        should be suppressed by the snooze; the row's lifecycle
        does not depend on ``snooze_expires_at`` (per OQ-3).

        Returns the first matching row by ``id`` ASC. The
        application layer enforces at most one active row per MAC
        (no partial-unique index in migration 018 -- see header).
        If multiple active rows somehow exist, the oldest wins,
        which is the safer default for a tracking-style surface.
        """
        if not isinstance(mac, str) or not mac:
            return None
        row = self._conn.execute(
            "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
            "sighting_count, snooze_expires_at, escalated_at, archived_at, "
            "source_alert_id, matched_watchlist_id, confirmed_safe, "
            "flagged_for_investigation, operator_note, reset_count "
            "FROM watchful_recurrence "
            "WHERE mac = ? AND archived_at IS NULL "
            "ORDER BY id ASC LIMIT 1",
            (mac,),
        ).fetchone()
        if row is None:
            return None
        return _row_to_watchful_recurrence(row)

    def record_watchful_sighting(
        self, entry_id: int, observed_at: int
    ) -> WatchfulSightingOutcome | None:
        """Record an observation against a watchful entry.

        Returns ``None`` if the entry doesn't exist or has been
        archived between the gate's lookup and this call (the
        concurrent-archive race documented in the design doc). On
        success returns a ``WatchfulSightingOutcome`` whose
        ``counted`` field is True when the observation triggered a
        count increment (gap >= 24h) and False otherwise.

        The 24-hour debounce boundary is inclusive: an observation
        exactly 86400 seconds after ``last_seen_at`` counts. This
        matches the OQ-3 resolution's inclusive-boundary phrasing
        and differs from the design doc's strict-greater-than
        framing.

        Under-debounce observations are TRUE no-ops at the DB
        layer (``last_seen_at`` is not bumped). This is what makes
        same-cycle dedup organic: the first counted observation in
        a cycle updates ``last_seen_at = now_ts``; any subsequent
        observation in the same cycle has ``gap == 0`` and is
        rejected as under-debounce.

        ⛔ **That paragraph was true only of a SINGLE writer, and it was
        written when there was one.** There are two: the poll loop and the
        ``ble-bridge`` thread, which holds its own ``Database`` on its own
        connection, so ``self._lock`` does not serialise them. The SELECT above
        precedes any write and therefore sits outside the write transaction, so
        both writers could read the same ``last_seen_at``, both compute
        ``gap >= 24h``, and both increment -- one observation counted twice.
        The compare-and-swap below is what makes the paragraph true again; the
        loser now returns ``counted=False``, which is exactly what "organic
        same-cycle dedup" was always supposed to mean.

        Independent of ``escalated_at``: the count keeps
        incrementing after escalation so the /watchful UI (Phase
        2) can show the climbing count, and so a Phase 2
        reset-from-escalated transition (clears escalated_at,
        resets sighting_count) can drive a fresh fourth-sighting
        cross without helper changes.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(observed_at, int) or isinstance(observed_at, bool):
            raise ValueError("observed_at must be an int (epoch seconds)")
        with self._lock, self._conn:
            row = self._conn.execute(
                "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
                "sighting_count, snooze_expires_at, escalated_at, archived_at, "
                "source_alert_id, matched_watchlist_id, confirmed_safe, "
                "flagged_for_investigation, operator_note, reset_count "
                "FROM watchful_recurrence "
                "WHERE id = ? AND archived_at IS NULL",
                (entry_id,),
            ).fetchone()
            if row is None:
                return None
            gap = observed_at - int(row["last_seen_at"])
            if gap < self.WATCHFUL_RECURRENCE_DEBOUNCE_SECONDS:
                return WatchfulSightingOutcome(
                    counted=False,
                    entry=_row_to_watchful_recurrence(row),
                )
            # ⛔ COMPARE-AND-SWAP on `last_seen_at`, which is the value the
            # debounce decision above was made from. Without it this method's
            # own promise -- "the first counted observation in a cycle updates
            # last_seen_at; any subsequent observation in the same cycle has
            # gap == 0 and is rejected" -- holds only for a SINGLE writer.
            # `process_observation` has two: the poll loop and the `ble-bridge`
            # thread, which holds its OWN `Database` on its own connection, so
            # `self._lock` does not serialise them. The SELECT above happens
            # before any write and so sits outside the write transaction, and
            # both writers can read the same `last_seen_at` and both increment.
            #
            # Measured, one observation delivered to both writers
            # (`internal/session1-harnesses/f41_sighting_debounce_probe.py`):
            #
            #   CONTROL   sequential, one connection   counted True, False  +1
            #   TREATMENT two connections, interleaved counted True, True   +2
            #
            # ⚠️ The direction is the serious one. Over-counting reaches the
            # escalation threshold on fewer real recurrences than the operator
            # was promised, i.e. a FABRICATED "this device appears to be
            # following you" -- which `poll_once` calls unrecoverable, because
            # `escalated_at` is permanent and the operator's trust more so.
            #
            # `archived_at IS NULL` is re-asserted for the same reason: the web
            # UI is a separate PROCESS and can archive the entry between the
            # SELECT and here, and bumping a row the operator has closed is a
            # write behind their back.
            cur = self._conn.execute(
                "UPDATE watchful_recurrence "
                "SET last_seen_at = ?, sighting_count = sighting_count + 1 "
                "WHERE id = ? AND last_seen_at = ? AND archived_at IS NULL",
                (observed_at, entry_id, int(row["last_seen_at"])),
            )
            if cur.rowcount == 0:
                # Another writer counted this cycle first, or archived the
                # entry. Re-read and report it as the under-debounce no-op it
                # now is; inventing a count here is the defect.
                current = self._conn.execute(
                    "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
                    "sighting_count, snooze_expires_at, escalated_at, "
                    "archived_at, source_alert_id, matched_watchlist_id, "
                    "confirmed_safe, flagged_for_investigation, operator_note, "
                    "reset_count FROM watchful_recurrence WHERE id = ?",
                    (entry_id,),
                ).fetchone()
                if current is None or current["archived_at"] is not None:
                    return None
                return WatchfulSightingOutcome(
                    counted=False,
                    entry=_row_to_watchful_recurrence(current),
                )
            new_row = self._conn.execute(
                "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
                "sighting_count, snooze_expires_at, escalated_at, archived_at, "
                "source_alert_id, matched_watchlist_id, confirmed_safe, "
                "flagged_for_investigation, operator_note, reset_count "
                "FROM watchful_recurrence WHERE id = ?",
                (entry_id,),
            ).fetchone()
        return WatchfulSightingOutcome(
            counted=True,
            entry=_row_to_watchful_recurrence(new_row),
        )

    def escalate_watchful_recurrence(
        self,
        entry_id: int,
        escalated_at: int,
        *,
        expected_reset_count: int | None = None,
    ) -> WatchfulRecurrence | None:
        """Set ``escalated_at`` on the entry if currently NULL.

        ⛔ ``expected_reset_count`` makes this a COMPARE-AND-SWAP over the entry
        GENERATION, and it is not optional hygiene. ``process_observation`` runs
        concurrently in two places -- the poll loop and the ``ble-bridge``
        thread, which holds its **own** ``Database`` on its own connection
        ("WAL second writer"), so ``self._lock`` does not serialise them. Two
        handlers can therefore both be mid-crossing for generation *g* while the
        web process resets the entry to *g+1*. Keyed only on ``id``, the slower
        handler's stamp then lands on generation *g+1*, which has emitted no
        alert of its own -- and because the first-crossing branch requires
        ``escalated_at IS NULL``, that generation's genuine escalation is
        suppressed **permanently**. Measured with an interleaving probe against
        a control that survives: ``internal/session1-harnesses/``
        ``f44_coldread_probe.py``.

        ⭐ Same defect shape as Finding 53, where two watchful repairs did
        ``SELECT`` outside the transaction and then ``UPDATE`` keyed only on
        ``id``. That fix added a CAS to the repairs; this is the next
        first-match, and the stamp is the third site of the same pattern.

        Callers that know which generation they decided about MUST pass it. The
        default of ``None`` preserves the old behaviour for the one caller that
        genuinely has no generation in hand (tests constructing state directly).

        Returns the post-update row when the transition fired (the
        caller emits the escalation alert in that case), or
        ``None`` when the entry was already escalated, has been
        archived, or doesn't exist. The WHERE-clause guard makes
        this idempotent: a second call for the same entry-id is a
        no-op, which is what drives the design doc's
        "fire once per escalation" rule.

        Phase 2 reset-from-escalated clears ``escalated_at`` back
        to NULL; the next threshold-cross will then call this
        helper again and the WHERE-clause guard will accept the
        new write. No special "re-escalate" path is needed.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(escalated_at, int) or isinstance(escalated_at, bool):
            raise ValueError("escalated_at must be an int (epoch seconds)")
        if expected_reset_count is not None and (
            not isinstance(expected_reset_count, int)
            or isinstance(expected_reset_count, bool)
        ):
            raise ValueError("expected_reset_count must be an int or None")
        sql = (
            "UPDATE watchful_recurrence SET escalated_at = ? "
            "WHERE id = ? "
            "AND escalated_at IS NULL "
            "AND archived_at IS NULL"
        )
        params: list = [escalated_at, entry_id]
        if expected_reset_count is not None:
            sql += " AND reset_count = ?"
            params.append(expected_reset_count)
        with self._lock, self._conn:
            cur = self._conn.execute(sql, params)
            if cur.rowcount == 0:
                return None
            row = self._conn.execute(
                "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
                "sighting_count, snooze_expires_at, escalated_at, archived_at, "
                "source_alert_id, matched_watchlist_id, confirmed_safe, "
                "flagged_for_investigation, operator_note, reset_count "
                "FROM watchful_recurrence WHERE id = ?",
                (entry_id,),
            ).fetchone()
        return _row_to_watchful_recurrence(row) if row is not None else None

    # ------------------------------------------------------------------
    # Generation-keyed escalation ledger (migration 026, Finding 44)
    #
    # `watchful_escalations` records that an escalation ALERT ROW was
    # emitted for one (entry, generation) pair, where the generation is the
    # entry's `reset_count`. It exists because the row write and the
    # `escalated_at` stamp are two transactions and a failure between them
    # used to cost one duplicate escalation.
    # ------------------------------------------------------------------

    def watchful_generation_escalated_at(
        self, entry_id: int, generation: int
    ) -> int | None:
        """When did this generation emit its escalation alert, if it did?

        Returns the reservation's ``created_at`` -- the instant the escalation
        alert row was written -- or ``None`` if this generation has not
        escalated. Read-only. The poller consults this at a threshold crossing
        to tell "this entry has never escalated" from "it escalated and the
        stamp did not land", which ``escalated_at IS NULL`` alone cannot
        distinguish.

        ⛔ It returns the TIMESTAMP and not a bool, and that is a correctness
        requirement rather than a convenience. The recovery path stamps this
        value into ``escalated_at``, and ``_retry_watchful_escalation`` feeds
        ``escalated_at`` to ``get_recent_alert_for_rule_and_mac`` as its
        ``since_ts``, which filters ``ts >= since_ts``. Stamping the RECOVERY
        time instead would put the stamp days after the alert row's own ``ts``,
        the lookup would never match that row again, and the escalation would
        become permanently undeliverable -- silently. The original timestamp
        keeps the stamp meaning what it says: when this generation escalated.

        ⚠️ This is NOT the dedup guard -- ``add_watchful_escalation_alert``'s
        UNIQUE constraint is. A separate SELECT could always be overtaken
        between the read and the write by the web UI, which is a different
        PROCESS and so not covered by ``self._lock``.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(generation, int) or isinstance(generation, bool):
            raise ValueError("generation must be an int")
        with self._lock:
            row = self._conn.execute(
                "SELECT created_at FROM watchful_escalations "
                "WHERE entry_id = ? AND generation = ? LIMIT 1",
                (entry_id, generation),
            ).fetchone()
        return int(row["created_at"]) if row is not None else None

    def add_watchful_escalation_alert(
        self,
        entry_id: int,
        generation: int,
        *,
        ts: int,
        mac: str,
        message: str,
        severity: str,
        matched_watchlist_id: int | None = None,
    ) -> int | None:
        """Reserve the generation and write the escalation alert, atomically.

        Returns the new ``alerts.id``, or ``None`` when this generation has
        already emitted an escalation -- in which case NOTHING is written and
        the caller must not deliver anything. The caller still stamps
        ``escalated_at``: a ``None`` here means the row exists and only the
        stamp is missing, and re-driving the DELIVERY of that existing row is
        ``_retry_watchful_escalation``'s job, which needs the stamp.

        ⭐ The reservation is inserted FIRST and the alert row second, and the
        order is load-bearing. ``sqlite3``'s context manager commits on a
        clean exit, so catching the IntegrityError and returning would COMMIT
        anything already written in the block -- with the alert INSERT first,
        that is precisely the duplicate alert row this method exists to
        prevent. Reserving first makes the losing path write nothing at all.

        ⚠️ ``PRAGMA foreign_keys`` is ON, so a bad ``entry_id`` raises
        IntegrityError too. The existence re-check distinguishes the two: a
        genuine dedup hit has a row for this pair, a broken reference does
        not, and only the first is an ordinary outcome. Swallowing both would
        report "already escalated" for an entry that does not exist, and the
        escalation would be silently dropped -- the failure direction this
        whole finding is about.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(generation, int) or isinstance(generation, bool):
            raise ValueError("generation must be an int")
        if not isinstance(ts, int) or isinstance(ts, bool):
            raise ValueError("ts must be an int (epoch seconds)")
        with self._lock, self._conn:
            try:
                # ⛔ INSERT ... SELECT, not VALUES: the reservation is
                # conditional on the entry STILL being at this generation and
                # still unescalated. Without that condition a handler holding a
                # stale read emits for a generation the operator has already
                # moved past. The sharp case is a generation CONSUMED BY A
                # SNOOZE: it is stamped (so a reset is legal) but has no ledger
                # row (the ledger records EMISSION, and a snoozed crossing
                # emits nothing), so the UNIQUE constraint does not catch the
                # stale insert. Measured: an escalation the operator had both
                # SNOOZED and RESET was written and delivered, which is exactly
                # what `test_a_snoozed_escalation_is_consumed_and_never_
                # resurrected` exists to forbid.
                #
                # `archived_at IS NULL` rides along for the same reason: the
                # web UI is a separate PROCESS and can dismiss the entry while
                # a handler is mid-crossing.
                cur = self._conn.execute(
                    "INSERT INTO watchful_escalations"
                    "(entry_id, generation, alert_id, created_at) "
                    "SELECT ?, ?, NULL, ? FROM watchful_recurrence "
                    "WHERE id = ? AND reset_count = ? "
                    "AND escalated_at IS NULL AND archived_at IS NULL",
                    (entry_id, generation, ts, entry_id, generation),
                )
                if cur.rowcount == 0:
                    # The generation moved, was consumed, or the entry was
                    # archived. Emit nothing and write nothing. The caller's
                    # ledger lookup finds no row for this generation either, so
                    # it leaves the entry unescalated and the next crossing
                    # decides afresh on current state.
                    return None
            except sqlite3.IntegrityError:
                # ⭐ Necessarily the UNIQUE(entry_id, generation) collision, so
                # this generation has already emitted. It used to re-SELECT to
                # tell that from a FOREIGN KEY failure on a nonexistent entry,
                # because the reservation was an `INSERT ... VALUES` and both
                # arrived as IntegrityError. The `INSERT ... SELECT` above
                # cannot reference a row that does not exist -- a missing entry
                # yields ZERO ROWS and returns above -- so the foreign key can
                # no longer fire here and that re-check became unreachable.
                # Removed rather than left in place: a guard that cannot fail
                # is a claim nobody is checking, and its stated justification
                # had stopped being true.
                return None
            reservation_id = cur.lastrowid
            alert_id = self._insert_alert_row(
                ts=ts,
                rule_name="watchful_recurrence",
                mac=mac,
                message=message,
                severity=severity,
                matched_watchlist_id=matched_watchlist_id,
                rule_type="watchful_recurrence",
            )
            self._conn.execute(
                "UPDATE watchful_escalations SET alert_id = ? WHERE id = ?",
                (alert_id, reservation_id),
            )
        return alert_id

    def _abandon_watchful_escalation_alert(
        self,
        entry_id: int,
        *,
        generation: int,
        mac: str,
        escalated_at: int,
        now_ts: int,
    ) -> int | None:
        """Mark this generation's UNDELIVERED escalation alert as abandoned.

        Finding 50. Returns the alert id that was marked, or ``None`` when there
        was nothing to mark. ⛔ The caller MUST already hold ``self._lock`` and
        be inside ``with self._conn:`` -- the mark and the reset are one
        transaction so the entry state and the alert's abandonment cannot
        disagree.

        ⭐ Two ways to name the row, and the fallback is the one that serves
        upgrading installs:

        1. the migration-026 ledger's ``alert_id`` for (entry, generation) --
           exact, and immune to any reasoning about timestamps;
        2. failing that, the same lookup ``_retry_watchful_escalation`` uses:
           newest ``watchful_recurrence`` alert for this MAC at or after
           ``escalated_at``. Installs that escalated BEFORE 026 landed have no
           ledger row, and they are precisely the ones carrying a permanent
           complaint today.

        ⚠️ ``notified_at IS NULL`` is in the UPDATE, so a DELIVERED escalation is
        never touched. Marking one would be a lie in the safe-looking direction:
        it would read as "abandoned" on a row the operator actually received,
        and would make the abandoned set stop meaning what it says.
        """
        row = self._conn.execute(
            "SELECT alert_id FROM watchful_escalations "
            "WHERE entry_id = ? AND generation = ? AND alert_id IS NOT NULL",
            (entry_id, generation),
        ).fetchone()
        alert_id = int(row["alert_id"]) if row is not None else None
        if alert_id is None:
            legacy = self._conn.execute(
                "SELECT id FROM alerts "
                "WHERE rule_name = 'watchful_recurrence' AND mac = ? "
                "AND ts >= ? AND notified_at IS NULL "
                "ORDER BY ts DESC, id DESC LIMIT 1",
                (mac, escalated_at),
            ).fetchone()
            alert_id = int(legacy["id"]) if legacy is not None else None
        if alert_id is None:
            return None
        cur = self._conn.execute(
            "UPDATE alerts SET notify_abandoned_at = ? "
            "WHERE id = ? AND notified_at IS NULL "
            "AND notify_abandoned_at IS NULL",
            (now_ts, alert_id),
        )
        return alert_id if cur.rowcount == 1 else None

    def auto_archive_watchful_recurrence(self, now_ts: int) -> int:
        """Archive watchful entries that haven't been counted in 90d.

        The boundary is inclusive: an entry whose
        ``last_seen_at + 90d == now_ts`` is archived. Returns the
        count of rows transitioned.

        Per OQ-3 this is the SOLE lifecycle clock for unactioned
        entries -- ``snooze_expires_at`` is not consulted. An
        entry whose 30-day snooze expired without any recurrence
        therefore continues to occupy a row until 90 days of
        silence accumulate, which the operator sees as a single
        archive transition at day 90 rather than a snooze-driven
        dismiss at day 30 plus an archive at day 90.

        Applies regardless of ``escalated_at``: an escalated entry
        that ages out hits ``archived``. The audit predicate
        ``escalated_at IS NOT NULL AND archived_at IS NOT NULL``
        distinguishes "escalated then aged out unaddressed" from
        "never escalated, archived after 90d quiet" (per OQ-7).

        Idempotent and cheap: indexed on ``archived_at`` (sweep
        target), bounded by the watchful table's small steady-
        state size.
        """
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        cutoff = now_ts - self.WATCHFUL_RECURRENCE_ARCHIVE_QUIET_SECONDS
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE watchful_recurrence SET archived_at = ? "
                "WHERE archived_at IS NULL AND last_seen_at <= ?",
                (now_ts, cutoff),
            )
        return cur.rowcount

    # ------------------------------------------------------------------
    # Phase 2 operator-action helpers (migration 018 dormant columns)
    #
    # Six surfaces wire into Phase 2a's POST routes:
    #
    #   dismiss               -> archived_at = now (idempotent)
    #   promote               -> allowlist write + archived_at = now
    #   reset                 -> escalated_at NULL, count=1, reset_count++
    #   flag-for-investigate  -> flag + note, NO archive
    #   confirmed-safe        -> flag + note + archive
    #   create-from-alert     -> new row from an alerts.id
    #
    # The auto-archive sweep (above) and these operator writes coexist
    # cleanly: the sweep's `WHERE archived_at IS NULL` filter renders
    # operator-archived rows invisible. No housekeeping change needed.
    # ------------------------------------------------------------------

    def dismiss_watchful_recurrence(self, entry_id: int, now_ts: int) -> bool:
        """Operator dismiss: archive the entry, no other state change.

        Idempotent on already-archived (per Phase 2a spec): a second
        call returns False without raising. The DB UPDATE's
        ``archived_at IS NULL`` guard makes the second call a no-op
        and the rowcount tells us which case we hit.

        Returns True if this call performed the archive, False if the
        row was already archived. Caller distinguishes "not found"
        via a separate existence check (the route layer renders 404
        before invoking this helper).
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE watchful_recurrence SET archived_at = ? "
                "WHERE id = ? AND archived_at IS NULL",
                (now_ts, entry_id),
            )
        return cur.rowcount == 1

    def promote_watchful_to_allowlist(
        self,
        entry_id: int,
        *,
        allowlist_path,
        legacy_allowlist_path=None,
        pattern: str,
        pattern_type: str,
        note: str | None,
        expires_at: int | None,
        now_ts: int,
    ) -> bool:
        """Operator promote: allowlist write + watchful archive, atomic.

        Two effects must happen together: the allowlist file gains an
        entry (so the MAC stops alerting permanently) and the
        watchful row's ``archived_at`` is set (so the operator UI
        stops listing it). The "atomic" intent: the operator never
        sees a half-done state -- both happen, or neither.

        Achieving this against a yaml file + sqlite row is a
        best-effort coupling, not a true distributed transaction.
        What that buys is a CHOICE of which way it fails, and the two
        directions are not equally bad:

          yaml first, DB write raises
              the entry stays active, the device is allowlisted
              anyway, and it is SILENCED permanently while the
              operator's UI says they are watching it.
          DB first, yaml write raises
              compensate; worst case the entry is archived and
              nothing was allowlisted, so the device KEEPS ALERTING.

        So the DB row is claimed first. Ordering:

          1. Precondition check: the row exists and is active. If
             archived or missing, raise before any side effect.
          2. DB UPDATE under ``WHERE archived_at IS NULL``. A
             concurrent archive between (1) and (2) gives rowcount 0;
             nothing has been written outside the DB yet, so there is
             nothing to roll back and we raise.
          3. Allowlist write. If this raises, un-archive the row and
             re-raise. If the un-archive ALSO fails, that is logged at
             ERROR naming the exact state the operator is in, because
             it is the one outcome they cannot infer from the UI.

        ⚠️ The previous ordering wrote the yaml first. It reasoned
        about (3) failing and about the concurrent-archive case, but
        not about the DB write itself raising -- a lock timeout, a
        busy database, a full disk -- which propagates out of the
        ``with`` and leaves the yaml entry behind. A suppression
        nobody asked for is the one failure this product cannot let
        through quietly: its symptom is silence, and silence is also
        what a quiet RF environment looks like.

        The allowlist module is imported inside the function rather
        than at the top of db.py so the foundation module retains no
        compile-time dependency on the operator-UI layer. (db.py is
        a leaf; allowlist.py builds on it conceptually even if it
        does not import it today.)

        Returns True on success. Raises ``ValueError`` if the entry
        is already archived or does not exist; raises
        ``RuntimeError`` if the row was concurrently archived
        between the precondition check and the DB write.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        if not isinstance(pattern, str) or not pattern:
            raise ValueError("pattern must be a non-empty string")
        if not isinstance(pattern_type, str) or not pattern_type:
            raise ValueError("pattern_type must be a non-empty string")

        from lynceus.allowlist import AllowlistEntry, add_ui_entry

        row = self._conn.execute(
            "SELECT archived_at FROM watchful_recurrence WHERE id = ?",
            (entry_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"watchful entry {entry_id} does not exist")
        if row["archived_at"] is not None:
            raise ValueError(f"watchful entry {entry_id} is already archived")

        entry = AllowlistEntry(
            pattern=pattern,
            pattern_type=pattern_type,
            note=note,
            added_at=now_ts,
            expires_at=expires_at,
        )
        # ⛔ ARCHIVE FIRST, then write the file. The two orders fail in
        # opposite directions and only one of them is survivable:
        #
        #   yaml first, DB write raises -> the entry is still active, the
        #       device is allowlisted anyway, and it is now SILENCED
        #       permanently while the operator's UI says they are watching it.
        #   DB first, yaml write raises -> compensate; worst case the entry is
        #       archived and nothing was allowlisted, so the device KEEPS
        #       ALERTING and the operator can watch it again.
        #
        # The old ordering reasoned about the yaml write failing and about the
        # row being concurrently archived, but not about the DB write itself
        # raising -- a lock timeout, a busy database, a full disk -- which
        # propagates out of the `with` and leaves the yaml entry behind. A
        # suppression nobody asked for is the one failure this product cannot
        # let through quietly, because its symptom is silence.
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE watchful_recurrence SET archived_at = ? "
                "WHERE id = ? AND archived_at IS NULL",
                (now_ts, entry_id),
            )
            if cur.rowcount == 0:
                # Concurrent archive between our precondition check and the
                # UPDATE. Nothing has been written outside the DB yet, so
                # there is nothing to roll back.
                raise RuntimeError(
                    f"watchful entry {entry_id} was concurrently archived during promote"
                )
        try:
            add_ui_entry(allowlist_path, entry, legacy_allowlist_path)
        except Exception:
            # Compensate: the archive claimed a promote that did not happen.
            try:
                with self._lock, self._conn:
                    self._conn.execute(
                        "UPDATE watchful_recurrence SET archived_at = NULL "
                        "WHERE id = ? AND archived_at = ?",
                        (entry_id, now_ts),
                    )
            except Exception:
                # ⚠️ Named precisely, because the operator has to be able to
                # act on it. The device is NOT allowlisted -- it keeps
                # alerting, which is the safe direction -- but the entry has
                # vanished from the watchful list and only this line says why.
                logger.error(
                    "watchful entry %s was archived, the allowlist write then "
                    "failed, AND un-archiving it failed too. The device is NOT "
                    "allowlisted (it will keep alerting) but the entry is no "
                    "longer listed; re-create it from the alert to resume "
                    "tracking.",
                    entry_id,
                    exc_info=True,
                )
            raise
        return True

    def reset_watchful_recurrence(
        self, entry_id: int, now_ts: int
    ) -> WatchfulRecurrence | None:
        """Operator reset-from-escalated: walk the entry back to tracking.

        Per OQ-8 the only state reset is meaningful from is
        ``escalated`` -- the operator saw the escalation alert,
        decided it was a known-benign pattern, and wants the count
        cleared so the next ~4 sightings won't re-escalate
        immediately. Resetting from ``tracking`` would be a no-op
        operator action (count already low); resetting from
        ``archived`` would resurrect a closed entry behind the
        operator's back. Both are rejected via ``ValueError``.

        On success the row becomes::

            escalated_at    -> NULL
            sighting_count  -> 1
            last_seen_at    -> MAX(last_seen_at, now_ts)
            reset_count     -> reset_count + 1

        ⛔ **And this generation's escalation alert, if it was never delivered,
        is marked ABANDONED in the same transaction** (migration 027, Finding
        50). Clearing ``escalated_at`` is what removes the retry path --
        ``_retry_watchful_escalation`` returns immediately on
        ``escalated_at is None`` -- so up to 3 of 4 delivery attempts are left
        unspent with nothing that can ever spend them. Without the mark, the row
        stays ``notified_at IS NULL`` forever and every reset adds a
        **permanent, unclearable** line to the heartbeat's *"N alert(s) written
        but never delivered"*, on the one surface whose value depends on the
        operator still reading it.

        ⚠️ **Abandoned is not delivered.** ``notified_at`` stays NULL, because
        stamping it would assert ntfy delivered the alert and nothing here
        established that. What licenses "abandoned" is narrower and is a claim
        about the UI: the reset control renders only on an ESCALATED entry, so
        the operator was looking at that escalation when they clicked.

        ⛔ **``last_seen_at`` is clamped so a reset can never move an entry
        BACKWARDS, and that is a safety property, not tidiness.** It is the
        SOLE lifecycle clock for an unactioned entry:
        ``auto_archive_watchful_recurrence`` archives anything >= 90 days
        stale by this column. The web route that calls this
        (``watchful_reset_post``) is the one duration-adjacent write with no
        ``refuse_if_clock_behind`` gate, so a reset performed while the host
        clock reads behind used to write an ancient ``last_seen_at`` and the
        next poll archived the entry. Measured: `archived=1, tracked=False`
        against a control that survives. **The operator clicks the button
        meaning "I am still watching this device" and the system stopped
        watching it** -- and unlike the rest of Finding 41's family that is the
        FAIL-CLOSED direction, because what is dropped is the tracking of a
        possible follower. Registered as Finding 51.

        ⚠️ **The clamp bounds the damage; it does not restore intent.** On a
        behind clock the entry keeps whatever staleness it already had, so an
        entry that was ALREADY past the archive window still archives. Nothing
        local can do better: if the clock is wrong there is no trustworthy
        "now" to move it to, and inventing one would be the same defect in the
        other direction. Refusing the write outright belongs at the route, next
        to the other five.

        Returns the post-update ``WatchfulRecurrence`` or raises
        ``ValueError`` if the entry does not exist or is not
        currently escalated. The next time the device is observed,
        the existing Phase 1 escalation machinery (record-sighting
        debounce + escalate guard) takes over with no special
        re-escalation path required.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        with self._lock, self._conn:
            # Read the pre-reset state FIRST: `escalated_at` and `reset_count`
            # both change below, and both are needed to name the escalation
            # alert this reset is abandoning.
            before = self._conn.execute(
                "SELECT mac, escalated_at, reset_count "
                "FROM watchful_recurrence "
                "WHERE id = ? AND escalated_at IS NOT NULL "
                "AND archived_at IS NULL",
                (entry_id,),
            ).fetchone()
            cur = self._conn.execute(
                "UPDATE watchful_recurrence SET "
                "escalated_at = NULL, sighting_count = 1, "
                "last_seen_at = MAX(last_seen_at, ?), "
                "reset_count = reset_count + 1 "
                "WHERE id = ? "
                "AND escalated_at IS NOT NULL "
                "AND archived_at IS NULL",
                (now_ts, entry_id),
            )
            if cur.rowcount == 0:
                raise ValueError(
                    f"watchful entry {entry_id} is not in the escalated state"
                )
            if before is not None:
                self._abandon_watchful_escalation_alert(
                    entry_id,
                    generation=int(before["reset_count"]),
                    mac=str(before["mac"]),
                    escalated_at=int(before["escalated_at"]),
                    now_ts=now_ts,
                )
            row = self._conn.execute(
                "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
                "sighting_count, snooze_expires_at, escalated_at, archived_at, "
                "source_alert_id, matched_watchlist_id, confirmed_safe, "
                "flagged_for_investigation, operator_note, reset_count "
                "FROM watchful_recurrence WHERE id = ?",
                (entry_id,),
            ).fetchone()
        return _row_to_watchful_recurrence(row) if row is not None else None

    def flag_watchful_for_investigation(
        self, entry_id: int, note: str | None, now_ts: int
    ) -> bool:
        """Operator: mark the entry as 'under investigation', keep tracking.

        Distinct from confirmed-safe and dismiss: the operator wants
        to keep watching but flag the entry visibly for later. The
        row stays active (``archived_at`` unchanged) so future
        sightings continue to count and escalate per Phase 1
        behavior. Sets ``flagged_for_investigation = 1`` and
        replaces ``operator_note``.

        ``now_ts`` is accepted for API symmetry with the other
        operator-action helpers; this surface does not currently
        stamp it anywhere (the v1 row has no
        ``flagged_at`` column). Future-compat: if a per-action
        timestamp column lands, the signature is already shaped to
        carry it.

        Returns True on success. Raises ``ValueError`` if the entry
        is archived or does not exist -- a flag on a closed entry
        would be invisible in the UI and is rejected to avoid
        silent no-ops.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        if note is not None and not isinstance(note, str):
            raise ValueError("note must be a string or None")
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE watchful_recurrence SET "
                "flagged_for_investigation = 1, operator_note = ? "
                "WHERE id = ? AND archived_at IS NULL",
                (note, entry_id),
            )
            if cur.rowcount == 0:
                raise ValueError(
                    f"watchful entry {entry_id} does not exist or is archived"
                )
        return True

    def mark_watchful_confirmed_safe(
        self, entry_id: int, note: str | None, now_ts: int
    ) -> bool:
        """Operator: mark the entry as confirmed-not-suspicious and close it.

        Distinct from ``promote_watchful_to_allowlist``: the
        operator's signal here is "this specific entry is benign",
        not "never alert me on this MAC again". No allowlist entry
        is created -- the same MAC appearing tomorrow can still
        raise a watchlist hit and a new watchful entry. Confirmed-
        safe is a per-entry annotation plus an archive, nothing
        more.

        Sets ``confirmed_safe = 1``, replaces ``operator_note``,
        and sets ``archived_at = now_ts``. Returns True on success.
        Raises ``ValueError`` if the entry is already archived or
        does not exist.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        if note is not None and not isinstance(note, str):
            raise ValueError("note must be a string or None")
        with self._lock, self._conn:
            cur = self._conn.execute(
                "UPDATE watchful_recurrence SET "
                "confirmed_safe = 1, operator_note = ?, archived_at = ? "
                "WHERE id = ? AND archived_at IS NULL",
                (note, now_ts, entry_id),
            )
            if cur.rowcount == 0:
                raise ValueError(
                    f"watchful entry {entry_id} does not exist or is archived"
                )
        return True

    def create_watchful_from_alert(
        self,
        alert_id: int,
        snooze_duration_seconds: int | None,
        now_ts: int,
    ) -> int | None:
        """Operator triage from /alerts: create a watchful entry.

        Reads ``mac`` and ``matched_watchlist_id`` from the source
        alert (the get_alert path does not include
        matched_watchlist_id, so the SELECT is local). Refuses to
        create if the source alert has no MAC -- watchful tracking
        is MAC-keyed.

        ``snooze_duration_seconds`` is the operator-chosen alert
        suppression window: e.g. 86400 for 24h, 604800 for 7d,
        2592000 for 30d, or ``None`` for forever. This populates
        ``snooze_expires_at`` (alert-gating only -- per OQ-3 it
        does not drive the row's lifecycle clock). The
        forever-snooze case is ``NULL`` in the column, which the
        existing poll-time gate already treats as "no expiry".

        Returns the new row's id. Returns ``None`` if the source
        alert does not exist. Raises ``ValueError`` if the alert
        has no MAC or if an active watchful entry already exists
        for the MAC (application-layer enforcement of the
        "at most one active row per MAC" invariant documented in
        migration 018).
        """
        if not isinstance(alert_id, int) or isinstance(alert_id, bool):
            raise ValueError("alert_id must be an int")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be an int (epoch seconds)")
        if snooze_duration_seconds is not None:
            if (
                not isinstance(snooze_duration_seconds, int)
                or isinstance(snooze_duration_seconds, bool)
                or snooze_duration_seconds <= 0
            ):
                raise ValueError(
                    "snooze_duration_seconds must be a positive int or None"
                )
        alert_row = self._conn.execute(
            "SELECT mac, matched_watchlist_id FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()
        if alert_row is None:
            return None
        mac = alert_row["mac"]
        if not mac:
            raise ValueError(
                f"alert {alert_id} has no MAC; watchful tracking is MAC-keyed"
            )
        existing = self.get_active_watchful_recurrence_by_mac(mac)
        if existing is not None:
            raise ValueError(
                f"MAC {mac} already has active watchful entry {existing.id}"
            )
        snooze_expires_at = (
            now_ts + snooze_duration_seconds
            if snooze_duration_seconds is not None
            else None
        )
        # ⚠️ The check above is a courtesy, not the enforcement. It reads
        # OUTSIDE this transaction, so two callers can both see None. Moving it
        # inside `self._lock` would not help either: that is a threading.Lock,
        # and the poller, the BLE bridge and the web UI are separate PROCESSES
        # with separate connections. Migration 028's partial unique index is
        # what actually holds the invariant, across all three.
        #
        # Its IntegrityError is translated back into the same ValueError the
        # courtesy check raises, so the operator double-clicking "watch" gets
        # the readable message on both paths rather than a raw sqlite
        # traceback on the one that loses the race.
        try:
            with self._lock, self._conn:
                cur = self._conn.execute(
                    "INSERT INTO watchful_recurrence("
                    "mac, created_at, first_seen_at, last_seen_at, sighting_count, "
                    "snooze_expires_at, source_alert_id, matched_watchlist_id) "
                    "VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
                    (
                        mac,
                        now_ts,
                        now_ts,
                        now_ts,
                        snooze_expires_at,
                        alert_id,
                        alert_row["matched_watchlist_id"],
                    ),
                )
        except sqlite3.IntegrityError as exc:
            # SQLite names the column, never the index:
            # "UNIQUE constraint failed: watchful_recurrence.mac". Matching the
            # index name made this handler dead code and the race a 500.
            if "watchful_recurrence.mac" not in str(exc):
                raise
            winner = self.get_active_watchful_recurrence_by_mac(mac)
            raise ValueError(
                f"MAC {mac} already has active watchful entry "
                f"{winner.id if winner is not None else '?'}"
            ) from exc
        return cur.lastrowid

    def get_watchful_recurrence(
        self, entry_id: int
    ) -> WatchfulRecurrence | None:
        """Fetch a watchful entry by id, active or archived.

        Used by the Phase 2a route layer to render 404 before
        invoking action helpers, and by tests to assert post-action
        state. Distinct from ``get_active_watchful_recurrence_by_mac``
        which filters to active rows by MAC.
        """
        if not isinstance(entry_id, int) or isinstance(entry_id, bool):
            raise ValueError("entry_id must be an int")
        row = self._conn.execute(
            "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
            "sighting_count, snooze_expires_at, escalated_at, archived_at, "
            "source_alert_id, matched_watchlist_id, confirmed_safe, "
            "flagged_for_investigation, operator_note, reset_count "
            "FROM watchful_recurrence WHERE id = ?",
            (entry_id,),
        ).fetchone()
        return _row_to_watchful_recurrence(row) if row is not None else None

    # ------------------------------------------------------------------
    # /watchful page read helpers (Phase 2b)
    #
    # Listing + counting + escalation digest. Mirrors the
    # ``list_alerts_with_match`` + ``count_alerts`` shape used by /alerts
    # so the route's filter/pagination wiring matches the established
    # pattern. Filter semantics (silent fallback on unknown values) live
    # in the route; these helpers accept already-validated tokens.
    # ------------------------------------------------------------------

    _WATCHFUL_LIST_STATUS = frozenset({"active", "archived", "all"})
    _WATCHFUL_LIST_STATE = frozenset({"tracking", "escalated", "all"})

    def _build_watchful_filter_clauses(
        self,
        *,
        status: str,
        state: str,
        since_ts: int | None,
        q: str | None,
    ) -> tuple[str, list]:
        """Compose the WHERE clause + params for list + count.

        Sharing one builder keeps the COUNT and SELECT in lockstep so
        the operator never sees ``pagination.total = 12`` over an
        eight-row page (the bug class the /alerts shared builder
        documents and prevents). The two callers pass identical
        ``status / state / since_ts / q`` and get the same row set.
        """
        clauses: list[str] = []
        params: list = []
        if status == "active":
            clauses.append("archived_at IS NULL")
        elif status == "archived":
            clauses.append("archived_at IS NOT NULL")
        if state == "tracking":
            clauses.append("escalated_at IS NULL")
        elif state == "escalated":
            clauses.append("escalated_at IS NOT NULL")
        if since_ts is not None:
            clauses.append("last_seen_at >= ?")
            params.append(since_ts)
        if q:
            clauses.append("mac LIKE ? ESCAPE '\\'")
            params.append(_contains_pattern(q))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        return where, params

    def count_watchful_recurrence(
        self,
        *,
        status: str = "active",
        state: str = "all",
        since_ts: int | None = None,
        q: str | None = None,
    ) -> int:
        """Count watchful rows matching the /watchful filter set.

        ``status`` selects on ``archived_at``: ``active`` (NULL),
        ``archived`` (NOT NULL), or ``all``. ``state`` selects on
        ``escalated_at`` and is only meaningful when status=active.
        ``since_ts`` clamps ``last_seen_at >= since_ts`` for the
        recency window. ``q`` is a MAC substring (case-sensitive --
        MACs are stored normalized lowercase).
        """
        if status not in self._WATCHFUL_LIST_STATUS:
            raise ValueError(f"status must be one of {sorted(self._WATCHFUL_LIST_STATUS)}")
        if state not in self._WATCHFUL_LIST_STATE:
            raise ValueError(f"state must be one of {sorted(self._WATCHFUL_LIST_STATE)}")
        where, params = self._build_watchful_filter_clauses(
            status=status, state=state, since_ts=since_ts, q=q,
        )
        row = self._conn.execute(
            f"SELECT COUNT(*) AS c FROM watchful_recurrence{where}",
            params,
        ).fetchone()
        return int(row["c"])

    def list_watchful_recurrence(
        self,
        *,
        status: str = "active",
        state: str = "all",
        since_ts: int | None = None,
        q: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[WatchfulRecurrence]:
        """List watchful rows under the filter set, newest-first.

        Ordering: ``last_seen_at DESC, id DESC``. Most recently active
        rows surface to the top of /watchful, which is the operator's
        triage-first view; the secondary id-DESC tiebreak keeps the
        ordering stable across renders when many rows share a
        last_seen_at (e.g. seed/test data).
        """
        if status not in self._WATCHFUL_LIST_STATUS:
            raise ValueError(f"status must be one of {sorted(self._WATCHFUL_LIST_STATUS)}")
        if state not in self._WATCHFUL_LIST_STATE:
            raise ValueError(f"state must be one of {sorted(self._WATCHFUL_LIST_STATE)}")
        if not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive int")
        if not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative int")
        where, params = self._build_watchful_filter_clauses(
            status=status, state=state, since_ts=since_ts, q=q,
        )
        rows = self._conn.execute(
            "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
            "sighting_count, snooze_expires_at, escalated_at, archived_at, "
            "source_alert_id, matched_watchlist_id, confirmed_safe, "
            "flagged_for_investigation, operator_note, reset_count "
            f"FROM watchful_recurrence{where} "
            "ORDER BY last_seen_at DESC, id DESC "
            "LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()
        return [_row_to_watchful_recurrence(r) for r in rows]

    def list_recent_watchful_escalations(
        self, *, since_ts: int
    ) -> list[WatchfulRecurrence]:
        """Watchful rows whose ``escalated_at`` falls in [since_ts, now].

        Powers the /watchful weekly-digest section. Returns rows
        regardless of current archived state so the digest reflects
        escalations that happened in the window even if the operator
        subsequently archived the entry. Ordered by escalated_at DESC
        so the route can group-by-week in a single pass.
        """
        if not isinstance(since_ts, int) or isinstance(since_ts, bool):
            raise ValueError("since_ts must be an int (epoch seconds)")
        rows = self._conn.execute(
            "SELECT id, mac, created_at, first_seen_at, last_seen_at, "
            "sighting_count, snooze_expires_at, escalated_at, archived_at, "
            "source_alert_id, matched_watchlist_id, confirmed_safe, "
            "flagged_for_investigation, operator_note, reset_count "
            "FROM watchful_recurrence "
            "WHERE escalated_at IS NOT NULL AND escalated_at >= ? "
            "ORDER BY escalated_at DESC",
            (since_ts,),
        ).fetchall()
        return [_row_to_watchful_recurrence(r) for r in rows]

    def alerts_per_day(self, *, days: int = 30, now_ts: int) -> list[dict]:
        if not isinstance(days, int) or isinstance(days, bool):
            raise ValueError("days must be int")
        if days < 1 or days > 365:
            raise ValueError("days must be in [1, 365]")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be int")

        # ⛔ Anchor the SQL window on the UTC MIDNIGHT of today, not on
        # ``now_ts`` itself. The previous bound ``(now_ts - (days-1)*86400,
        # now_ts + 86400)`` lands the lower bound MID-DAY on the oldest
        # rendered day for any ``now_ts`` not exactly at 00:00 UTC, and the
        # SELECT then silently drops every event in the early hours of that
        # day -- the chart's oldest bar reads "0" while the table holds real
        # alerts. ``date(ts, 'unixepoch')`` buckets in UTC, so the bounds
        # must align to UTC midnight too. End-of-today is exclusive
        # (``midnight_today + 86400``) so today's events through 23:59:59
        # are included and nothing beyond is.
        import datetime as _dt

        midnight_today = now_ts - (now_ts % 86400)
        lower = midnight_today - (days - 1) * 86400
        upper = midnight_today + 86400

        rows = self._conn.execute(
            "SELECT date(ts, 'unixepoch') AS day, COUNT(*) AS c "
            "FROM alerts WHERE ts >= ? AND ts < ? GROUP BY day",
            (lower, upper),
        ).fetchall()
        counts: dict[str, int] = {row["day"]: int(row["c"]) for row in rows if row["day"]}

        end_day = _dt.datetime.fromtimestamp(now_ts, tz=_dt.UTC).date()
        result: list[dict] = []
        for i in range(days - 1, -1, -1):
            day = end_day - _dt.timedelta(days=i)
            key = day.isoformat()
            result.append({"date": key, "count": counts.get(key, 0)})
        return result

    def alerts_per_day_by_severity(self, *, days: int = 30, now_ts: int) -> list[dict]:
        """Per-day alert counts split by severity, for the home trend chart.

        Same contract as :meth:`alerts_per_day` — same validation, same
        inclusive window, and every day in the range is present even when it
        has no alerts, so the caller can render a fixed-width axis without
        worrying about gaps. ``count`` is the row total and is what
        :meth:`alerts_per_day` would report for that day.

        The three buckets are exhaustive *because the schema says so*:
        ``alerts.severity`` carries ``CHECK(severity IN ('low','med','high'))``
        (001_initial.sql:30), so ``low + med + high == count`` on every row and
        the stacked bars always reconcile with the total.

        The membership test below is therefore not defensive against today's
        data — it cannot fire. It is there so that relaxing that CHECK in some
        future migration degrades to "counted in the total, not coloured in the
        chart" rather than raising a KeyError on the home page. Folding an
        unknown severity into ``low`` would misreport it; dropping it from
        ``count`` would make the chart disagree with the list beneath it.
        """
        if not isinstance(days, int) or isinstance(days, bool):
            raise ValueError("days must be int")
        if days < 1 or days > 365:
            raise ValueError("days must be in [1, 365]")
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be int")

        # ⛔ Same window bug as ``alerts_per_day``: anchor on UTC midnight, not
        # ``now_ts``. See that method's note for the measured reproducer. The
        # stacked chart's oldest bar depends on the bound being right.
        import datetime as _dt

        midnight_today = now_ts - (now_ts % 86400)
        lower = midnight_today - (days - 1) * 86400
        upper = midnight_today + 86400

        rows = self._conn.execute(
            "SELECT date(ts, 'unixepoch') AS day, severity, COUNT(*) AS c "
            "FROM alerts WHERE ts >= ? AND ts < ? GROUP BY day, severity",
            (lower, upper),
        ).fetchall()

        by_day: dict[str, dict[str, int]] = {}
        for row in rows:
            day = row["day"]
            if not day:
                continue
            bucket = by_day.setdefault(day, {"low": 0, "med": 0, "high": 0, "count": 0})
            count = int(row["c"])
            bucket["count"] += count
            if row["severity"] in ("low", "med", "high"):
                bucket[row["severity"]] += count

        end_day = _dt.datetime.fromtimestamp(now_ts, tz=_dt.UTC).date()
        result: list[dict] = []
        for i in range(days - 1, -1, -1):
            key = (end_day - _dt.timedelta(days=i)).isoformat()
            bucket = by_day.get(key)
            result.append(
                {
                    "date": key,
                    "low": bucket["low"] if bucket else 0,
                    "med": bucket["med"] if bucket else 0,
                    "high": bucket["high"] if bucket else 0,
                    "count": bucket["count"] if bucket else 0,
                }
            )
        return result

    def device_seen_counts(self, *, now_ts: int) -> dict:
        """Return distinct-device counts in three rolling windows ending at now_ts.

        Returns ``{"day": int, "week": int, "month": int}``. A device counts
        when at least one sighting has ``ts >= now_ts - window_seconds``
        (inclusive lower bound; consistent across all three buckets).
        """
        if not isinstance(now_ts, int) or isinstance(now_ts, bool):
            raise ValueError("now_ts must be int")
        if now_ts <= 0:
            raise ValueError("now_ts must be > 0")
        windows = {
            "day": now_ts - 86400,
            "week": now_ts - 7 * 86400,
            "month": now_ts - 30 * 86400,
        }
        out: dict = {}
        for key, since in windows.items():
            row = self._conn.execute(
                "SELECT COUNT(DISTINCT mac) FROM sightings WHERE ts >= ?",
                (since,),
            ).fetchone()
            out[key] = int(row[0])
        return out

    def latest_poll_ts(self) -> int | None:
        """Return the int value of poller_state['last_poll_ts'] or None if unset.

        Raises ``ValueError`` if the stored value is present but not an int —
        silent fallback would mask DB corruption.
        """
        raw = self.get_state("last_poll_ts")
        if raw is None:
            return None
        try:
            return int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"poller_state.last_poll_ts is not an int: {raw!r}") from exc

    def list_co_observations(
        self,
        mac: str,
        *,
        now_ts: int,
        since_ts: int,
        proximity_seconds: int = 300,
        gap_seconds: int = 900,
        limit: int = 25,
        tz_offset_seconds: int = 0,
    ) -> dict:
        """Return nearby observations grouped by candidate and location.

        A pair is included only when both logged sightings are at the same
        location and their timestamps differ by at most
        ``proximity_seconds``. ``delta_median`` is the lower median when the
        number of pairs is even.
        """
        for name, value in (
            ("now_ts", now_ts),
            ("since_ts", since_ts),
            ("proximity_seconds", proximity_seconds),
            ("gap_seconds", gap_seconds),
            ("limit", limit),
            ("tz_offset_seconds", tz_offset_seconds),
        ):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{name} must be int")
        if since_ts > now_ts:
            raise ValueError("since_ts must be <= now_ts")
        if proximity_seconds < 0:
            raise ValueError("proximity_seconds must be >= 0")
        if gap_seconds < 1:
            raise ValueError("gap_seconds must be >= 1")
        if limit < 1 or limit > 200:
            raise ValueError("limit must be in [1, 200]")

        params = {
            "mac": mac,
            "now_ts": now_ts,
            "since_ts": since_ts,
            "proximity_seconds": proximity_seconds,
            "gap_seconds": gap_seconds,
            "limit": limit,
            "tz_offset_seconds": tz_offset_seconds,
        }
        anchor_cte = """
            WITH anchor_marked AS (
                SELECT ts, location_id,
                       CASE WHEN ts - LAG(ts) OVER (
                                PARTITION BY location_id ORDER BY ts
                            ) > :gap_seconds THEN 1 ELSE 0 END AS is_new
                FROM sightings
                WHERE mac = :mac AND ts >= :since_ts AND ts <= :now_ts
            ),
            anchor_numbered AS (
                SELECT ts, location_id,
                       SUM(is_new) OVER (
                           PARTITION BY location_id ORDER BY ts
                           ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                       ) AS run_no
                FROM anchor_marked
            )
        """
        anchor_rows = self._conn.execute(
            anchor_cte
            + """
            SELECT location_id, COUNT(*) AS run_count
            FROM (
                SELECT DISTINCT location_id, run_no FROM anchor_numbered
            )
            GROUP BY location_id
            """,
            params,
        ).fetchall()
        # location_id is an operator-chosen string, not a number -- the shipped
        # default in config/lynceus.example.yaml is literally "default". Casting
        # it to int raises ValueError on every stock install.
        anchor_runs_by_location = {
            str(row["location_id"]): int(row["run_count"]) for row in anchor_rows
        }

        rows = self._conn.execute(
            anchor_cte
            + """
            , anchor_runs AS (
                SELECT location_id, run_no, MIN(ts) AS start_ts, MAX(ts) AS end_ts
                FROM anchor_numbered
                GROUP BY location_id, run_no
            ),
            discovered_candidates AS (
                SELECT DISTINCT c.mac
                FROM anchor_runs ar
                JOIN sightings c
                  ON c.location_id = ar.location_id
                 AND c.ts BETWEEN ar.start_ts - :proximity_seconds
                              AND ar.end_ts + :proximity_seconds
                WHERE c.mac != :mac
                  AND c.ts >= :since_ts
                  AND c.ts <= :now_ts
            ),
            candidate_marked AS (
                SELECT s.mac, s.ts, s.location_id,
                       CASE WHEN s.ts - LAG(s.ts) OVER (
                                PARTITION BY s.mac, s.location_id ORDER BY s.ts
                            ) > :gap_seconds THEN 1 ELSE 0 END AS is_new
                FROM discovered_candidates dc
                JOIN sightings s ON s.mac = dc.mac
                WHERE s.ts >= :since_ts AND s.ts <= :now_ts
            ),
            candidate_numbered AS (
                SELECT mac, ts, location_id,
                       SUM(is_new) OVER (
                           PARTITION BY mac, location_id ORDER BY ts
                           ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                       ) AS run_no
                FROM candidate_marked
            ),
            candidate_run_totals AS (
                SELECT mac, location_id, COUNT(*) AS candidate_total_runs
                FROM (
                    SELECT DISTINCT mac, location_id, run_no
                    FROM candidate_numbered
                )
                GROUP BY mac, location_id
            ),
            paired AS (
                SELECT c.mac, c.location_id, a.run_no AS anchor_run_no,
                       c.run_no AS candidate_run_no, a.ts AS anchor_ts,
                       ABS(c.ts - a.ts) AS delta_seconds
                FROM anchor_numbered a
                JOIN candidate_numbered c
                  ON c.location_id = a.location_id
                 AND c.ts BETWEEN a.ts - :proximity_seconds
                              AND a.ts + :proximity_seconds
            ),
            numbered_pairs AS (
                SELECT mac, location_id, anchor_run_no, candidate_run_no,
                       anchor_ts, delta_seconds,
                       ROW_NUMBER() OVER (
                           PARTITION BY mac, location_id ORDER BY delta_seconds
                       ) AS delta_position,
                       COUNT(*) OVER (
                           PARTITION BY mac, location_id
                       ) AS delta_count
                FROM paired
            ),
            pair_totals AS (
                SELECT mac, location_id,
                       COUNT(DISTINCT anchor_run_no) AS shared_anchor_runs,
                       COUNT(DISTINCT candidate_run_no) AS shared_candidate_runs,
                       COUNT(DISTINCT date(anchor_ts + :tz_offset_seconds, 'unixepoch'))
                           AS shared_days,
                       MIN(delta_seconds) AS delta_min,
                       MAX(CASE WHEN delta_position = (delta_count + 1) / 2
                                THEN delta_seconds END) AS delta_median,
                       MAX(delta_seconds) AS delta_max,
                       MIN(anchor_ts) AS first_shared_ts,
                       MAX(anchor_ts) AS last_shared_ts
                FROM numbered_pairs
                GROUP BY mac, location_id
            ),
            candidate_rows AS (
                SELECT p.mac, p.location_id, p.shared_anchor_runs,
                       p.shared_candidate_runs, t.candidate_total_runs,
                       p.shared_days, p.delta_min, p.delta_median, p.delta_max,
                       p.first_shared_ts, p.last_shared_ts
                FROM pair_totals p
                JOIN candidate_run_totals t
                  ON t.mac = p.mac AND t.location_id = p.location_id
            )
            SELECT *, COUNT(*) OVER () AS total_candidates
            FROM candidate_rows
            ORDER BY shared_anchor_runs DESC, last_shared_ts DESC, mac ASC, location_id ASC
            LIMIT :limit
            """,
            params,
        ).fetchall()

        total_candidates = int(rows[0]["total_candidates"]) if rows else 0
        candidates = []
        for row in rows:
            location_id = str(row["location_id"])
            candidate = {
                "mac": str(row["mac"]),
                "location_id": location_id,
                "shared_anchor_runs": int(row["shared_anchor_runs"]),
                "shared_candidate_runs": int(row["shared_candidate_runs"]),
                "candidate_total_runs": int(row["candidate_total_runs"]),
                "shared_days": int(row["shared_days"]),
                "delta_min": int(row["delta_min"]),
                "delta_median": int(row["delta_median"]),
                "delta_max": int(row["delta_max"]),
                "first_shared_ts": int(row["first_shared_ts"]),
                "last_shared_ts": int(row["last_shared_ts"]),
            }
            anchor_total = anchor_runs_by_location.get(location_id)
            if (
                anchor_total is None
                or candidate["shared_anchor_runs"] < 0
                or candidate["shared_anchor_runs"] > anchor_total
                or candidate["shared_candidate_runs"] < 0
                or candidate["shared_candidate_runs"]
                > candidate["candidate_total_runs"]
            ):
                raise ValueError("co-observation run counts violate an invariant")
            candidates.append(candidate)

        return {
            "range": {"since_ts": since_ts, "now_ts": now_ts},
            "proximity_seconds": proximity_seconds,
            "gap_seconds": gap_seconds,
            "anchor_runs_by_location": anchor_runs_by_location,
            "total_candidates": total_candidates,
            "candidates": candidates,
        }

    def shared_probe_ssids(self, mac_a: str, mac_b: str, *, limit: int = 10) -> list[dict]:
        """Probe SSIDs both devices asked for, rarest in the corpus first.

        Corroborating metadata for the co-observation panel, and nothing more.
        It **promotes nothing** -- v3 has no band, score or ranking left to
        promote -- so this returns evidence the operator reads, in an order
        that is navigation rather than suspicion.

        ``corpus_devices`` is how many distinct devices in the whole capture
        have ever probed that SSID, and it is the entire point: two devices
        sharing ``attwifi`` (tens of thousands of devices) means nothing, two
        sharing an odd name is close to conclusive. v1 treated those two cases
        identically. It must always be displayed next to the SSID.

        Probe capture is off by default, so ``[]`` is the ordinary result and
        not an error. Malformed rows skip rather than throw -- see
        ``_probe_ssids_array_guard`` -- and non-string array elements are
        dropped, because a number is not a network name.
        """
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise ValueError("limit must be int")
        if limit < 1 or limit > 200:
            raise ValueError("limit must be in [1, 200]")

        return self.shared_probe_ssids_many(mac_a, [mac_b], limit=limit).get(mac_b, [])

    def shared_probe_ssids_many(
        self, mac_a: str, mac_bs: Sequence[str], *, limit: int = 10
    ) -> dict[str, list[dict]]:
        """``shared_probe_ssids`` for many candidates, at one corpus scan.

        ⭐ Why this exists, measured. The per-candidate form ran a CORRELATED
        subquery that counted ``COUNT(DISTINCT d2.mac)`` across the whole
        ``devices`` table, expanding ``probe_ssids`` with ``json_each``, and no
        index can find a JSON array element by value -- so each call visited the
        entire corpus. Progress-handler ticks for ONE call, growing only the
        count of unrelated devices: 100 -> 208, 300 -> 616, 900 -> 1840,
        2700 -> 5512. A dead-straight 2.04 ticks per added device, i.e. 27x
        corpus for 26.5x cost.

        That is the same shape as the ``candidate_coverage`` column the v3.1
        amendment REJECTED for measuring 8.95x at 9x corpus; this one measured
        8.85x and shipped, because the guard its sibling got
        (``test_co_observation_db.py``, the corpus-cost assertion on
        ``list_co_observations``) was never extended here. The page then called
        it once per candidate, up to ``max_candidates`` (25), so one render
        re-scanned the whole capture 25 times over.

        The corpus scan itself is irreducible while SSIDs live in a JSON array:
        exact rarity is a question about the whole capture. Removing it for good
        needs a normalised, indexed ``(ssid, mac)`` table. What this removes is
        the CANDIDATE MULTIPLIER -- one corpus expansion per page instead of 25
        -- and it changes no number the page displays.

        Returns ``{candidate_mac: [{"ssid", "corpus_devices"}, ...]}``,each candidate
        capped at ``limit`` and ordered rarest-first exactly as before. Every
        requested MAC is present, mapping to ``[]`` when nothing is shared.
        """
        if not isinstance(limit, int) or isinstance(limit, bool):
            raise ValueError("limit must be int")
        if limit < 1 or limit > 200:
            raise ValueError("limit must be in [1, 200]")

        # dict.fromkeys de-duplicates while preserving order. A repeated MAC is
        # safe to collapse: the same device necessarily has the same evidence.
        wanted = list(dict.fromkeys(mac_bs))
        result: dict[str, list[dict]] = {mac: [] for mac in wanted}
        if not wanted:
            return result

        # ``j.type`` -- json_each's own element-type column -- drops non-string
        # elements: a valid array can still hold numbers or nulls, and those are
        # not network names. It has to be j.type and NOT json_type(j.value):
        # j.value is the already-decoded SQL value, so json_type() would try to
        # re-parse the SSID text as JSON and throw "malformed JSON" on every
        # ordinary name. Measured.
        rows = self._conn.execute(
            f"""
            WITH candidate_macs AS (
                SELECT DISTINCT value AS mac
                FROM json_each(:candidates)
                WHERE type = 'text'
            ),
            anchor_ssids AS (
                SELECT DISTINCT j.value AS ssid
                FROM devices d, json_each(d.probe_ssids) j
                WHERE d.mac = :anchor
                  AND {_probe_ssids_array_guard("d")}
                  AND j.type = 'text'
            ),
            shared AS (
                SELECT DISTINCT d.mac AS mac, j.value AS ssid
                FROM candidate_macs c
                JOIN devices d ON d.mac = c.mac,
                     json_each(d.probe_ssids) j
                WHERE {_probe_ssids_array_guard("d")}
                  AND j.type = 'text'
                  AND j.value IN (SELECT ssid FROM anchor_ssids)
            ),
            -- The corpus is expanded ONCE here, for the shared SSIDs only,
            -- instead of once per candidate inside a correlated subquery.
            corpus_counts AS (
                SELECT j.value AS ssid, COUNT(DISTINCT d.mac) AS corpus_devices
                FROM devices d, json_each(d.probe_ssids) j
                WHERE {_probe_ssids_array_guard("d")}
                  AND j.type = 'text'
                  AND j.value IN (SELECT DISTINCT ssid FROM shared)
                GROUP BY j.value
            ),
            ranked AS (
                SELECT sh.mac AS mac,
                       sh.ssid AS ssid,
                       cc.corpus_devices AS corpus_devices,
                       ROW_NUMBER() OVER (
                           PARTITION BY sh.mac
                           ORDER BY cc.corpus_devices ASC, sh.ssid ASC
                       ) AS rn
                FROM shared sh
                JOIN corpus_counts cc ON cc.ssid = sh.ssid
            )
            -- PARTITION BY + rn, never a global LIMIT: a single LIMIT over the
            -- whole result would silently decide which CANDIDATES get evidence
            -- rather than capping each candidate's list.
            SELECT mac, ssid, corpus_devices
            FROM ranked
            WHERE rn <= :limit
            ORDER BY mac ASC, rn ASC
            """,
            {"anchor": mac_a, "candidates": json.dumps(wanted), "limit": limit},
        ).fetchall()

        for r in rows:
            result[str(r["mac"])].append(
                {"ssid": str(r["ssid"]), "corpus_devices": int(r["corpus_devices"])}
            )
        return result

    def list_co_observation_pairs(
        self,
        mac: str,
        candidate_mac: str,
        *,
        location_id: str,
        now_ts: int,
        since_ts: int,
        proximity_seconds: int = 300,
        limit: int = 100,
    ) -> list[dict]:
        """The actual sighting rows behind a co-observation count.

        Every row returned is **two real logged sightings** and the true delta
        between them. Nothing is interpolated, floored or bucketed, which is
        what makes the proximity criterion auditable: the operator can check a
        count against the rows it came from rather than taking it on trust.
        This is the drill-down the design asks for, and it is only possible
        because v3 compares real timestamps instead of bucketing time.

        Per location and never pooled, matching
        ``list_co_observations``. A candidate at another site is not near the
        anchor whatever the clock says.
        """
        for name, value in (
            ("now_ts", now_ts),
            ("since_ts", since_ts),
            ("proximity_seconds", proximity_seconds),
            ("limit", limit),
        ):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError(f"{name} must be int")
        if since_ts > now_ts:
            raise ValueError("since_ts must be <= now_ts")
        if proximity_seconds < 0:
            raise ValueError("proximity_seconds must be >= 0")
        if limit < 1 or limit > 500:
            raise ValueError("limit must be in [1, 500]")

        rows = self._conn.execute(
            """
            SELECT a.ts AS anchor_ts,
                   c.ts AS candidate_ts,
                   ABS(c.ts - a.ts) AS delta_seconds
            FROM sightings a
            JOIN sightings c
              ON c.location_id = a.location_id
             AND c.ts BETWEEN a.ts - :proximity_seconds
                          AND a.ts + :proximity_seconds
            WHERE a.mac = :mac
              AND c.mac = :candidate_mac
              AND a.location_id = :location_id
              AND a.ts >= :since_ts AND a.ts <= :now_ts
              AND c.ts >= :since_ts AND c.ts <= :now_ts
            ORDER BY a.ts ASC, c.ts ASC
            LIMIT :limit
            """,
            {
                "mac": mac,
                "candidate_mac": candidate_mac,
                "location_id": location_id,
                "now_ts": now_ts,
                "since_ts": since_ts,
                "proximity_seconds": proximity_seconds,
                "limit": limit,
            },
        ).fetchall()
        return [
            {
                "anchor_ts": int(r["anchor_ts"]),
                "candidate_ts": int(r["candidate_ts"]),
                "delta_seconds": int(r["delta_seconds"]),
            }
            for r in rows
        ]

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Database:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
