"""A retention prune must not hold SQLite's write lock for the whole backlog.

⛔ **The defect this exists to stop is not a slow prune. It is a LOST WRITE in
another process.** The poller, the web UI and the ble-bridge hold separate
connections, so no Python lock serialises them — only SQLite does, by making the
second writer wait ``busy_timeout`` (5000 ms) and then giving up. Measured, with
the product's own prune running while a second OS process did ordinary
``add_alert`` writes:

===================  =========  ==================  =============
prune                deleted    write lock held     writes LOST
===================  =========  ==================  =============
CONTROL (deletes 0)  0          0.00 s              0
evidence 160k rows   80,000     3.50 s              0
evidence 240k rows   120,000    **5.67 s**          **1**
evidence 400k rows   200,000    **16.38 s**         **3**
sightings 4M rows    2,000,000  **7.23 s**          **1**
===================  =========  ==================  =============

⚠️ That is on NVMe SSD; the Pi's SD storage crosses sooner by an unmeasured
factor. ⚠️ And ``evidence_retention_days`` **defaults to 90 and is on**, so this
needs no operator opt-in — though the trigger is a step change (the first prune
after lowering the retention, or on a long-accumulated install) rather than
steady state, where a daily prune deletes a day.

⭐ **What the victim does with the loss is why it matters.** ``poll_once``
catches, logs, and HOLDS the Kismet watermark so the tick is retried.
``bridges/ble.py``'s ``_flush`` clears its buffer up front and then does
``except Exception: warning; continue`` — no watermark, no retry, no counter, no
health surface. So the default daily maintenance job could silently drop Find My
tracker observations for the length of the prune.

These tests pin the mechanism that prevents it: **many bounded transactions, not
one unbounded one.** The durations above are a measurement and cannot live in a
suite; the transaction structure that produces them can, and does.
"""

from __future__ import annotations

import logging
import re
import sqlite3
import time
from pathlib import Path

import pytest

from lynceus.db import Database
from lynceus.evidence import maybe_prune_evidence, prune_old_evidence
from lynceus.retention import maybe_prune_sightings, prune_old_sightings

NOW = 1_800_000_000
DAY = 86_400


@pytest.fixture
def db(tmp_path):
    database = Database(str(tmp_path / "p.db"))
    database.ensure_location("loc", "loc")
    yield database
    database.close()


def _fill_sightings(db, n_old, n_new):
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO devices (mac, device_type, first_seen, last_seen, "
            "sighting_count, is_randomized) VALUES ('aa:bb:cc:dd:ee:ff','wifi',?,?,1,0)",
            (NOW - 500 * DAY, NOW),
        )
        conn.executemany(
            "INSERT INTO sightings (mac, ts, location_id) VALUES ('aa:bb:cc:dd:ee:ff',?,'loc')",
            [(NOW - 200 * DAY,)] * n_old + [(NOW - 1 * DAY,)] * n_new,
        )


class _CountingTransactions:
    """Records how many separate transactions a call opens.

    ⭐ This is the assertion that discriminates, and it cannot flake. Timing the
    prune would: on a small fixture the batched and unbounded forms both finish
    in milliseconds, so a duration bound would pass for BOTH and the guard would
    be decorative. The transaction COUNT is exactly 1 for the defect and exactly
    ceil(rows/batch)+/-1 for the fix, on any hardware, at any load.
    """

    def __init__(self, db):
        self.db, self.count, self._real = db, 0, type(db).transaction

    def __enter__(self):
        outer = self

        def counting(self_db):
            outer.count += 1
            return outer._real(self_db)

        type(self.db).transaction = counting
        return self

    def __exit__(self, *exc):
        type(self.db).transaction = self._real
        return False


def test_a_sightings_prune_uses_many_bounded_transactions_not_one(db):
    _fill_sightings(db, n_old=2500, n_new=40)
    with _CountingTransactions(db) as spy:
        deleted, oldest, _ = prune_old_sightings(db, 100, now_ts=NOW)

    assert deleted == 2500
    assert spy.count >= 3, (
        f"the prune ran in {spy.count} transaction(s); a single unbounded DELETE "
        f"holds the write lock for the whole backlog and loses another process's "
        f"concurrent write. Expected roughly 2500/{Database.DELETE_BATCH_ROWS} + 1."
    )
    # ⭐ The other direction: batching must not become an excuse to leave rows
    # behind, nor to delete rows the cutoff protects.
    assert db._conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 40
    assert oldest == NOW - 1 * DAY


def test_an_evidence_prune_uses_many_bounded_transactions_not_one(db):
    alert_id = db.add_alert(
        ts=NOW, rule_name="r", mac=None, message="m", severity="low"
    )
    with db.transaction() as conn:
        conn.executemany(
            "INSERT INTO evidence_snapshots (alert_id, mac, captured_at, "
            "kismet_record_json, do_not_publish) VALUES (?, 'aa:bb:cc:dd:ee:ff', ?, '{}', 0)",
            [(alert_id, NOW - 200 * DAY)] * 2500 + [(alert_id, NOW - 1 * DAY)] * 40,
        )
    with _CountingTransactions(db) as spy:
        deleted, _, _ = prune_old_evidence(db, 100, now_ts=NOW)

    assert deleted == 2500
    assert spy.count >= 3, f"the prune ran in {spy.count} transaction(s), not batches"
    assert (
        db._conn.execute("SELECT COUNT(*) FROM evidence_snapshots").fetchone()[0] == 40
    )


def test_no_batch_ever_deletes_more_than_the_bound(db):
    """The bound is the whole point: one batch is the longest the lock is held."""
    # ⛔ Must exceed DELETE_BATCH_ROWS or this passes trivially: one batch of
    # 350 is "under the bound" while proving nothing about batching at all.
    n_old = Database.DELETE_BATCH_ROWS * 2 + 137
    _fill_sightings(db, n_old=n_old, n_new=5)
    sizes = []
    real = Database.transaction

    class _Recording:
        def __init__(self, cm):
            self.cm = cm

        def __enter__(self):
            self.conn = self.cm.__enter__()
            self.before = self.conn.execute(
                "SELECT COUNT(*) FROM sightings"
            ).fetchone()[0]
            return self.conn

        def __exit__(self, *exc):
            sizes.append(
                self.before
                - self.conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0]
            )
            return self.cm.__exit__(*exc)

    Database.transaction = lambda self_db: _Recording(real(self_db))
    try:
        deleted, _, _ = prune_old_sightings(db, 100, now_ts=NOW)
    finally:
        Database.transaction = real

    assert deleted == n_old
    assert sizes, "no transaction was observed at all; the recorder is broken"
    assert len(sizes) >= 3, f"only {len(sizes)} transaction(s); batching did not happen"
    # ⚠️ Derived from the constant, never transcribed — a bump to
    # DELETE_BATCH_ROWS must not silently leave this guard testing the old value.
    assert max(sizes) <= Database.DELETE_BATCH_ROWS, (
        f"a batch deleted {max(sizes)} rows, over the {Database.DELETE_BATCH_ROWS} bound"
    )


def test_the_batch_bound_is_honoured_for_an_explicit_size(db):
    _fill_sightings(db, n_old=250, n_new=3)
    result = db.delete_in_batches(
        "sightings", "ts < ?", (NOW - 100 * DAY,), batch_size=10
    )
    assert result.deleted == 250
    assert result.batches == 26, f"expected 25 full + 1 short, got {result.batches}"
    assert result.complete is True


def test_hitting_the_batch_bound_is_LOGGED_not_swallowed(db, monkeypatch, caplog):
    """⛔ The fail-closed direction. A maintenance job that quietly stops early
    and reports success turns the retention promise into a lie that nothing
    surfaces. If the loop bails, it must say so and say how much is left."""
    _fill_sightings(db, n_old=50, n_new=2)
    monkeypatch.setattr(Database, "_DELETE_MAX_BATCHES", 2)
    with caplog.at_level(logging.WARNING):
        result = db.delete_in_batches(
            "sightings", "ts < ?", (NOW - 100 * DAY,), batch_size=5
        )

    assert (result.deleted, result.batches) == (10, 2)
    # ⛔ The field that stops a caller reporting success it did not achieve.
    assert result.complete is False
    assert db._conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 42
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("hit its 2-batch bound" in m for m in warnings), warnings
    assert any("40 still match" in m for m in warnings), (
        f"the warning must name what is LEFT, not just that it stopped: {warnings}"
    )


def test_a_table_name_that_is_not_an_identifier_is_refused(db):
    """`table` and `where` are interpolated. The docstring says callers must pass
    literals; this makes the obvious injection shape impossible rather than
    merely discouraged."""
    with pytest.raises(ValueError, match="bare identifier"):
        db.delete_in_batches("sightings; DROP TABLE alerts", "1=1", ())
    with pytest.raises(ValueError, match="batch_size"):
        db.delete_in_batches("sightings", "1=1", (), batch_size=0)


def test_the_pruner_stands_aside_between_batches(db):
    """⛔ Batching alone is NOT the property, and this is the test that says so.

    Measured on a 400,000-row prune BEFORE this yield existed: 401 batches, max
    batch 56.77ms — and **100% of the prune's wall-clock was inside a held
    lock**, because the loop reacquired instantly. SQLite offers a waiting
    writer no fairness, so a second process still waited 1.57s. ⚠️ Shrinking the
    batch makes that worse (more reacquisitions), which is exactly the fix a
    reasonable person reaches for first.

    So this measures the GAPS, not the durations: the wall-clock a prune spends
    with the write lock released and available to another process.
    """
    _fill_sightings(db, n_old=Database.DELETE_BATCH_ROWS * 4, n_new=3)
    spans = []
    real = Database.transaction

    class _Timed:
        def __init__(self, cm):
            self.cm = cm

        def __enter__(self):
            self.t0 = time.monotonic()
            return self.cm.__enter__()

        def __exit__(self, *exc):
            r = self.cm.__exit__(*exc)
            spans.append((self.t0, time.monotonic()))
            return r

    Database.transaction = lambda self_db: _Timed(real(self_db))
    try:
        prune_old_sightings(db, 100, now_ts=NOW)
    finally:
        Database.transaction = real

    assert len(spans) >= 4, f"only {len(spans)} transactions; batching did not happen"
    held = sum(end - start for start, end in spans)
    gaps = sum(
        max(0.0, spans[i + 1][0] - spans[i][1]) for i in range(len(spans) - 1)
    )
    assert gaps >= held * 0.3, (
        f"the pruner held the lock {held * 1000:.0f}ms and left only "
        f"{gaps * 1000:.0f}ms of gap. It is reacquiring immediately, so a waiting "
        f"process in another OS process can be starved out past busy_timeout even "
        f"though every individual batch is short."
    )


def test_an_incomplete_prune_WARNS_and_does_not_only_say_Pruned(db, monkeypatch, caplog):
    """⭐ The caller's half of the honesty. `delete_in_batches` warns, but the
    line an operator actually reads is the prune's own INFO "Pruned N ...",
    which reads as "the retention policy was applied". Both prunes must say
    plainly when that is false."""
    _fill_sightings(db, n_old=50, n_new=2)
    monkeypatch.setattr(Database, "_DELETE_MAX_BATCHES", 1)
    monkeypatch.setattr(Database, "DELETE_BATCH_ROWS", 5)
    with caplog.at_level(logging.INFO):
        deleted, _, _ = prune_old_sightings(db, 100, now_ts=NOW)

    assert deleted == 5
    msgs = [r.getMessage() for r in caplog.records]
    assert any("Pruned 5 sightings" in m for m in msgs), msgs
    warns = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert any("did NOT finish" in m and "REMAIN" in m for m in warns), (
        f"an operator reading only the INFO line would believe the policy was "
        f"applied: {msgs}"
    )


def _batch_deleted_tables() -> set[str]:
    """Every table named as the first argument of a `delete_in_batches` call."""
    import ast

    src = Path(__file__).resolve().parents[1] / "src" / "lynceus"
    tables: set[str] = set()
    for path in src.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "delete_in_batches"
                and node.args
                and isinstance(node.args[0], ast.Constant)
            ):
                tables.add(node.args[0].value)
    return tables


# The trigger EVENT clause: `DELETE ON t` or `UPDATE [OF cols] ON t`, with an
# optional schema prefix and optional identifier quoting. Matched against the
# trigger's HEADER only (text before BEGIN), so a statement in a trigger body
# cannot be mistaken for the event.
_TRIGGER_EVENT = re.compile(
    r"""\b(DELETE|UPDATE)\b(?:\s+OF\s+.+?)?\s+ON\s+"""
    r"""(?:[\"`\[]?\w+[\"`\]]?\s*\.\s*)?[\"`\[]?(\w+)""",
    re.IGNORECASE | re.DOTALL,
)


def _delete_or_update_triggers_on(
    conn: sqlite3.Connection, tables: set[str]
) -> list[tuple[str, str, str]]:
    """(trigger, event, table) for each trigger firing on DELETE/UPDATE of `tables`.

    ⚠️ Why this is narrower than "no triggers at all": the batch bound breaks
    only if deleting (or updating) a row of a PRUNED table runs more work --
    a trigger there can delete or touch an unbounded number of rows inside one
    batch's transaction. An AFTER INSERT trigger on a table that is never
    batch-deleted cannot do that. Migration 029's `mesh_outbox_on_alert` is
    exactly that: AFTER INSERT ON alerts, and alerts are not pruned by
    `delete_in_batches`. It is allowed; a DELETE/UPDATE trigger on a pruned
    table still fails this check (proved by the test below).
    """
    wanted = {t.lower() for t in tables}
    hits = []
    for row in conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'"
    ):
        name, sql = row[0], row[1] or ""
        header = re.split(r"\bBEGIN\b", sql, maxsplit=1, flags=re.IGNORECASE)[0]
        for m in _TRIGGER_EVENT.finditer(header):
            if m.group(2).lower() in wanted:
                hits.append((name, m.group(1).upper(), m.group(2)))
    return hits


@pytest.mark.parametrize(
    "event_clause",
    [
        "AFTER DELETE ON {t}",
        "BEFORE DELETE ON {t}",
        "AFTER UPDATE ON {t}",
        "after update of ts on {t}",
        'AFTER DELETE ON "main"."{t}"',
        "BEFORE\n  DELETE\n  ON [{t}]",
    ],
)
def test_the_trigger_check_still_bites_on_a_pruned_table(tmp_path, event_clause):
    """⛔ Plant the defect: a DELETE/UPDATE trigger on each batch-pruned table.

    The narrowed check would be inert if its parse missed the clause; this
    proves each spelling is caught on every table the real check covers.
    """
    tables = _batch_deleted_tables()
    assert tables, "no delete_in_batches call sites found; the guard is vacuous"
    for table in sorted(tables):
        database = Database(str(tmp_path / f"{table}.db"))
        try:
            conn = database._conn
            clause = event_clause.format(t=table)
            conn.execute(
                f"CREATE TRIGGER planted_{table} {clause} "
                f"BEGIN SELECT 1; END"
            )
            hits = _delete_or_update_triggers_on(conn, tables)
            assert [h[0] for h in hits] == [f"planted_{table}"], (clause, hits)
        finally:
            database.close()


def test_the_trigger_check_ignores_insert_triggers_and_body_statements(tmp_path):
    """The real schema's 029 trigger, plus an INSERT trigger whose BODY deletes
    from a pruned table, must not be flagged: neither fires on a prune."""
    tables = _batch_deleted_tables()
    database = Database(str(tmp_path / "schema.db"))
    try:
        conn = database._conn
        names = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'"
        )}
        assert "mesh_outbox_on_alert" in names
        table = sorted(tables)[0]
        conn.execute(
            "CREATE TRIGGER body_only AFTER INSERT ON alerts "
            f"BEGIN DELETE FROM {table} WHERE 0; END"
        )
        assert _delete_or_update_triggers_on(conn, tables) == []
    finally:
        database.close()


def test_every_table_delete_in_batches_is_used_on_is_a_plain_rowid_table():
    """⛔ The helper's contract, enforced against the schema rather than trusted.

    `delete_in_batches` picks its batch with `WHERE rowid IN (SELECT rowid ...
    LIMIT n)`. That bound is only real for an ordinary rowid table with no
    delete-time side effects. Verified for the two tables it is used on today:
    neither is WITHOUT ROWID, neither declares a column named `rowid` (which
    would shadow the hidden one and, if non-unique, let one batch delete more
    rows than the bound), no trigger fires on DELETE or UPDATE of either, and
    nothing cascades from either on delete.

    ⚠️ The tables are DERIVED from the call sites, so adding a third caller puts
    it under this check automatically instead of quietly outside it.
    """
    tables = _batch_deleted_tables()
    assert tables == {"sightings", "evidence_snapshots"}, (
        f"the call sites changed: {tables}. Re-check the schema facts below for "
        f"any new table before adding it here."
    )

    import tempfile

    database = Database(str(Path(tempfile.mkdtemp()) / "schema.db"))
    try:
        conn = database._conn
        offending = _delete_or_update_triggers_on(conn, tables)
        assert not offending, (
            f"trigger(s) now fire on DELETE/UPDATE of a batch-pruned table: "
            f"{offending}; re-check the batch bound"
        )
        for table in sorted(tables):
            create = conn.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)
            ).fetchone()[0]
            assert "WITHOUT ROWID" not in create.upper(), table
            cols = [r["name"].lower() for r in conn.execute(f"PRAGMA table_info({table})")]
            assert "rowid" not in cols, f"{table} shadows the hidden rowid"
            for other in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ):
                for fk in conn.execute(f"PRAGMA foreign_key_list({other[0]})"):
                    assert fk["table"] != table, (
                        f"{other[0]} now references {table}; a cascade makes one "
                        f"batch delete an unbounded number of rows"
                    )
    finally:
        database.close()


# --- the elapsed-time deadline -------------------------------------------
#
# `_DELETE_MAX_BATCHES` bounds ITERATIONS, not time. Per batch there is up to
# 5s waiting on SQLite, unbounded time executing the DELETE, and up to 50ms
# yielding; concurrent insertion can keep every batch full to the bound. The
# prune runs inside `poll_once`, so nothing polls throughout, and the measured
# sightings case already spent 50.48s against a 120s stale threshold.
#
# `max_seconds=0` is what makes these deterministic: the check is `elapsed >=
# max_seconds`, so it fires after the first batch without any sleeping.


def test_the_deadline_stops_the_loop_and_reports_incomplete(db, caplog):
    _fill_sightings(db, n_old=50, n_new=2)
    with caplog.at_level(logging.WARNING):
        result = db.delete_in_batches(
            "sightings", "ts < ?", (NOW - 100 * DAY,), batch_size=5, max_seconds=0
        )

    assert result.complete is False
    assert result.batches == 1
    assert result.deleted == 5
    assert db._conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0] == 47
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    # ⛔ The deadline and the batch bound are DIFFERENT causes and must not
    # share a sentence: an operator who reads "batch bound" for a deadline stop
    # goes looking for a backlog size problem that is not there.
    assert any("deadline" in m for m in warnings), warnings
    assert not any("batch bound" in m for m in warnings), warnings
    assert any("45 still match" in m for m in warnings), (
        f"the warning must name what is LEFT: {warnings}"
    )


def test_at_least_one_batch_runs_however_short_the_deadline(db):
    """⛔ The livelock. If the deadline were checked BEFORE the first batch, a
    value shorter than one batch would delete nothing, forever, while every
    tick reported that a prune had run. Progress must be guaranteed."""
    _fill_sightings(db, n_old=50, n_new=2)
    result = db.delete_in_batches(
        "sightings", "ts < ?", (NOW - 100 * DAY,), batch_size=5, max_seconds=0
    )
    assert result.deleted > 0, "a zero deadline made no progress at all"


def test_a_prune_that_finishes_reports_complete_even_past_its_deadline(db):
    """The deadline is checked AFTER the short-batch return, so a slow prune
    that actually exhausted the predicate still reports complete=True. Reaching
    the deadline is only a failure when rows still match."""
    _fill_sightings(db, n_old=3, n_new=2)
    result = db.delete_in_batches(
        "sightings", "ts < ?", (NOW - 100 * DAY,), batch_size=50, max_seconds=0
    )
    assert result.complete is True
    assert result.deleted == 3


def test_no_deadline_means_no_deadline(db):
    """The control. Without `max_seconds` the loop must behave exactly as
    before, or every existing caller has silently changed."""
    _fill_sightings(db, n_old=50, n_new=2)
    result = db.delete_in_batches(
        "sightings", "ts < ?", (NOW - 100 * DAY,), batch_size=5
    )
    assert result.complete is True
    assert result.deleted == 50


# --- an incomplete prune must not be recorded as a completed one ----------
#
# This is the half that actually costs data retention. `maybe_prune_*` used to
# stamp its state key unconditionally, so a prune that bailed was recorded as
# done and the next attempt waited out a whole `interval_seconds` (24h by
# default) with rows still over retention -- while the INFO line read "Pruned N
# sightings older than D days", which is a claim that the policy now holds.


def _sightings_left(db):
    return db._conn.execute("SELECT COUNT(*) FROM sightings").fetchone()[0]


def test_an_incomplete_prune_is_not_stamped_so_the_next_tick_continues(db, monkeypatch):
    # DELETE_BATCH_ROWS is 1000, so 50 rows would clear in ONE batch and the
    # deadline would never be reached. `maybe_prune_*` deliberately does not
    # expose batch_size, so the shipped constant is what has to move.
    monkeypatch.setattr(Database, "DELETE_BATCH_ROWS", 5)
    _fill_sightings(db, n_old=50, n_new=2)

    ran = maybe_prune_sightings(db, 100, now_ts=NOW, max_seconds=0)
    assert ran is True
    first_left = _sightings_left(db)
    assert first_left > 2, "the deadline should have left work behind"

    # ⭐ The whole point. Same `now_ts`, so the interval guard has NOT elapsed.
    # Had the incomplete run been stamped, this would be skipped and those rows
    # would sit over retention for another 24 hours.
    ran_again = maybe_prune_sightings(db, 100, now_ts=NOW, max_seconds=0)
    assert ran_again is True, "an incomplete prune was stamped and the retry was skipped"
    assert _sightings_left(db) < first_left, "the second run made no progress"


def test_a_complete_prune_IS_stamped_so_it_does_not_run_every_tick(db):
    """The other direction, so the fix cannot be "never stamp anything".
    A finished prune must still hold off for its interval."""
    _fill_sightings(db, n_old=3, n_new=2)

    assert maybe_prune_sightings(db, 100, now_ts=NOW) is True
    assert _sightings_left(db) == 2
    # Same now_ts, interval not elapsed, and this one DID finish.
    assert maybe_prune_sightings(db, 100, now_ts=NOW) is False, (
        "a completed prune was not stamped, so it will re-run every single tick"
    )


def test_evidence_mirrors_it(db, monkeypatch):
    """The two prunes mirror each other deliberately; a fix applied to one and
    not the other is the shape this repo has shipped before."""
    monkeypatch.setattr(Database, "DELETE_BATCH_ROWS", 5)
    alert_id = db.add_alert(ts=NOW, rule_name="r", mac=None, message="m", severity="low")
    with db.transaction() as conn:
        conn.executemany(
            "INSERT INTO evidence_snapshots (alert_id, mac, captured_at, "
            "kismet_record_json, do_not_publish) "
            "VALUES (?, 'aa:bb:cc:dd:ee:ff', ?, '{}', 0)",
            [(alert_id, NOW - 200 * DAY)] * 40,
        )
    ran = maybe_prune_evidence(db, 100, now_ts=NOW, max_seconds=0)
    assert ran is True
    left = db._conn.execute("SELECT COUNT(*) FROM evidence_snapshots").fetchone()[0]
    assert left > 0
    assert maybe_prune_evidence(db, 100, now_ts=NOW, max_seconds=0) is True, (
        "an incomplete evidence prune was stamped and the retry was skipped"
    )
    assert db._conn.execute(
        "SELECT COUNT(*) FROM evidence_snapshots"
    ).fetchone()[0] < left


def test_the_INFO_line_does_not_claim_the_policy_holds_when_it_does_not(db, monkeypatch, caplog):
    """An operator reads the INFO line, not the WARNING above it. "Pruned N
    sightings older than D days" reads as "the retention policy was applied"."""
    monkeypatch.setattr(Database, "DELETE_BATCH_ROWS", 5)
    _fill_sightings(db, n_old=50, n_new=2)
    with caplog.at_level(logging.INFO):
        result = prune_old_sightings(db, 100, now_ts=NOW, max_seconds=0)
    assert result.complete is False
    infos = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    pruned = [m for m in infos if "Pruned" in m]
    assert pruned, infos
    assert all("INCOMPLETE" in m for m in pruned), (
        f"the INFO line still reads as a completed policy application: {pruned}"
    )
