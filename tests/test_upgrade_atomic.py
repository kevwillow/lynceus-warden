"""A database upgrade or rollback survives being killed.

A forked child is killed with SIGKILL just before its N-th SQL statement, for
every N. Reads are not counted here: a kill before one leaves the same file as
a kill before the next write. ``scripts/upgrade_kill_sweep.py`` counts them too,
and runs the sweep on databases made by released versions.
"""

from __future__ import annotations

import itertools
import logging
import os
import shutil
import signal
import sqlite3
from collections.abc import Callable
from pathlib import Path

import pytest

from lynceus import db as db_module
from lynceus.db import Database
from tests.test_two_upgraders import finish_upgrade, snapshot

fcntl = pytest.importorskip("fcntl")
resource = pytest.importorskip("resource")

HEAD = max(int(p.name[:3]) for p in db_module._find_migrations_dir().glob("*.sql"))


def new_database(path: Path, version: int) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations("
        "version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"
    )
    finish_upgrade(conn, up_to=version)
    return conn


def add_rows(conn: sqlite3.Connection, rows: int = 3) -> None:
    """Rows that fit the version 1 schema and every later one."""
    conn.execute("INSERT INTO locations VALUES ('lab', 'Lab')")
    for n in range(rows):
        mac = f"02:00:00:{n >> 16 & 255:02x}:{n >> 8 & 255:02x}:{n & 255:02x}"
        conn.execute(
            "INSERT INTO devices(mac, device_type, first_seen, last_seen, sighting_count, "
            "oui_vendor, is_randomized, notes) VALUES (?, 'ble', 1, ?, 1, 'Acme', 0, 'note')",
            (mac, n + 2),
        )
        conn.execute(
            "INSERT INTO sightings(mac, ts, rssi, ssid, location_id) "
            "VALUES (?, ?, -50, 'x', 'lab')",
            (mac, n),
        )
        conn.execute(
            "INSERT INTO alerts(ts, rule_name, mac, message, severity) "
            "VALUES (?, 'r', ?, 'm', 'low')",
            (n, mac),
        )
    conn.execute(
        "INSERT INTO watchlist(pattern, pattern_type, severity) VALUES "
        "('AA-BB-CC-DD-EE-FF', 'mac', 'low'), ('Cafe', 'ssid', 'high'), ('ABCD', 'ble_uuid', 'med')"
    )
    conn.commit()


def filled(path: Path, version: int, rows: int = 3) -> Path:
    """Data written at version 1, then upgraded to ``version``."""
    conn = new_database(path, 1)
    add_rows(conn, rows)
    finish_upgrade(conn, up_to=version)
    conn.close()
    return path


READS = ("SELECT", "PRAGMA table_info")


def killed(
    path: Path, at: int, action: Callable[[Path], None], skip: tuple[str, ...] = READS
) -> bool:
    """Run ``action`` in a child that dies before its ``at``-th statement."""
    pid = os.fork()
    if not pid:
        real = sqlite3.connect
        seen = itertools.count(1)

        def trace(statement):
            if not statement.lstrip().startswith(skip) and next(seen) == at:
                os.kill(os.getpid(), signal.SIGKILL)

        def connect(*args, **kwargs):
            conn = real(*args, **kwargs)
            conn.set_trace_callback(trace)
            return conn

        sqlite3.connect = connect
        try:
            action(path)
        except BaseException:
            os._exit(1)
        os._exit(0)
    status = os.waitpid(pid, 0)[1]
    if os.WIFSIGNALED(status):
        return True
    assert os.WEXITSTATUS(status) == 0, "the child failed by itself"
    return False


def stamps(path: Path) -> list[int]:
    conn = sqlite3.connect(path)
    try:
        return [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY 1")]
    except sqlite3.OperationalError:
        assert not conn.execute("SELECT * FROM sqlite_master").fetchall()
        return []
    finally:
        conn.close()


def copy(start: Path | None, folder: Path) -> Path:
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir()
    if start:
        shutil.copy(start, folder / "l.db")
    return folder / "l.db"


def upgrade(path: Path) -> None:
    Database(str(path)).close()


def roll_back(path: Path, target: int = 0) -> None:
    with Database(str(path)) as db:
        db.rollback_to(target)


def upgrade_states(start: Path | None, tmp_path: Path) -> dict[int, dict]:
    """What the database holds after each migration, from ``start``."""
    conn = new_database(copy(start, tmp_path / "states"), 0)
    states = {}
    for version in range(HEAD + 1):
        finish_upgrade(conn, up_to=version)
        states[version] = snapshot(tmp_path / "states" / "l.db")
    conn.close()
    return states


def sweep_upgrade(start: Path | None, tmp_path: Path, skip: tuple[str, ...] = READS) -> int:
    states = upgrade_states(start, tmp_path)
    for at in itertools.count(1):
        path = copy(start, tmp_path / "killed")
        if not killed(path, at, upgrade, skip):
            assert snapshot(path) == states[HEAD]
            return at - 1
        if path.exists():
            done = stamps(path)
            if done:
                assert done == list(range(1, done[-1] + 1))
                assert snapshot(path) == states[done[-1]], f"half a migration, kill {at}"
        upgrade(path)
        assert snapshot(path) == states[HEAD], f"wrong result after kill {at}"


@pytest.mark.parametrize("version", [0, 1, 28], ids=["empty", "v1", "v1.x-releases"])
def test_a_kill_at_any_statement_of_an_upgrade(tmp_path, version):
    start = filled(tmp_path / "start.db", version) if version else None
    assert sweep_upgrade(start, tmp_path) > (5 if version == 28 else 100)


def sweep_rollback(start: Path, tmp_path: Path, skip: tuple[str, ...] = READS) -> int:
    states = {}
    for target in range(HEAD + 1):
        path = copy(start, tmp_path / "states")
        roll_back(path, target)
        states[target] = snapshot(path)
    for at in itertools.count(1):
        path = copy(start, tmp_path / "killed")
        if not killed(path, at, roll_back, skip):
            assert snapshot(path) == states[0]
            return at - 1
        done = stamps(path)
        assert snapshot(path) == states[len(done)], f"half a step, kill {at}"
        if at % 10 == 0:  # the next start upgrades again, then roll back again
            roll_back(path)
            assert stamps(path) == []
            upgrade(path)
            assert stamps(path)[-1] == HEAD


def test_a_kill_at_any_statement_of_a_rollback(tmp_path):
    assert sweep_rollback(filled(tmp_path / "start.db", HEAD), tmp_path) > 80


def test_a_full_disk_leaves_a_database_that_opens_later(tmp_path):
    start = filled(tmp_path / "start.db", 1, rows=3000)
    states = upgrade_states(start, tmp_path)
    failed_after = set()
    for tenths in range(10, 40, 3):
        path = copy(start, tmp_path / "full")
        limit = start.stat().st_size * tenths // 10
        pid = os.fork()
        if not pid:
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)  # fail the write instead
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
            try:
                upgrade(path)
            except sqlite3.OperationalError:
                os._exit(3)
            except BaseException:
                os._exit(1)
            os._exit(0)
        code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        assert code in (0, 3)
        if code == 3:
            done = stamps(path)
            failed_after.add(done[-1])
            assert snapshot(path) == states[done[-1]]
        upgrade(path)
        assert snapshot(path) == states[HEAD]
    assert len(failed_after) > 1, "the limits never stopped an upgrade midway"


def test_a_failed_rollback_step_is_undone_and_keys_are_back_on(tmp_path):
    with Database(str(tmp_path / "l.db")) as db:
        db._conn.execute(
            "INSERT INTO watchlist(pattern, pattern_type, severity) VALUES ('a', 'imei_tac', 'low')"
        )
        db._conn.commit()
        with pytest.raises(sqlite3.IntegrityError):
            db.rollback_to(0)
        assert db.applied_versions() == list(range(1, 22))
        assert not db._conn.in_transaction
        assert db._conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert db._conn.isolation_level == ""
        tables = {r[0] for r in db._conn.execute("SELECT name FROM sqlite_master")}
        assert "watchlist_pre021" not in tables


def test_rollback_waits_for_the_upgrade_lock(tmp_path, monkeypatch):
    class Waited(Exception):
        pass

    def sleep(seconds):
        raise Waited

    with Database(str(tmp_path / "l.db")) as db:
        fd = os.open(tmp_path, os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            monkeypatch.setattr(db_module.time, "sleep", sleep)
            with pytest.raises(Waited):
                db.rollback_to(0)
        finally:
            os.close(fd)
        assert db.applied_versions()[-1] == HEAD


def test_the_waiting_line_repeats_once_a_minute(tmp_path, monkeypatch, caplog):
    now = [0.0]
    tries = []

    def flock(fd, how):
        if how & fcntl.LOCK_NB and len(tries) < 150:
            tries.append(now[0])
            raise BlockingIOError

    monkeypatch.setattr(db_module.fcntl, "flock", flock)
    monkeypatch.setattr(db_module.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(db_module.time, "sleep", lambda s: now.__setitem__(0, now[0] + 1))
    with caplog.at_level(logging.WARNING), db_module._upgrade_lock(str(tmp_path / "l.db")):
        pass
    lines = [r for r in caplog.records if "waiting for the upgrade lock" in r.getMessage()]
    assert now[0] == 150
    assert len(lines) == 3  # at 0, 60 and 120 s


def old_release_stopped(path: Path, version: int, statements: int | None) -> None:
    """Up to ``version - 1``, then some of ``version`` with no row for it."""
    filled(path, max(version - 1, 1)) if version > 1 else new_database(path, 0).close()
    sql = next(
        p
        for p in db_module._find_migrations_dir().glob(f"{version:03d}_*.sql")
        if not p.name.endswith("_down.sql")
    )
    conn = sqlite3.connect(path, isolation_level=None)
    for statement in db_module._migration_statements(sql.read_text("utf-8"))[0][:statements]:
        conn.execute(statement)
    conn.close()


# Those an older release could leave so that no later start worked.
STUCK = [1, 2, 3, 4, 5, 6, 9, 12, 15, 16, 17, 18, 23, 24, 25, 26, 27, 29]


@pytest.mark.parametrize("version", [v for v in STUCK if v > 1])
def test_a_stuck_database_with_the_whole_migration_is_repaired(tmp_path, version, caplog):
    path = tmp_path / "l.db"
    old_release_stopped(path, version, None)
    good = tmp_path / "good.db"
    filled(good, max(version - 1, 1))
    upgrade(good)
    with caplog.at_level(logging.WARNING):
        upgrade(path)
    assert snapshot(path) == snapshot(good)
    lines = [r for r in caplog.records if "recorded it now" in r.getMessage()]
    assert len(lines) == 1


def test_a_stuck_first_migration_is_repaired(tmp_path):
    old_release_stopped(tmp_path / "l.db", 1, None)
    upgrade(tmp_path / "l.db")
    assert stamps(tmp_path / "l.db")[-1] == HEAD


@pytest.mark.parametrize(
    ("version", "statements"),
    [(1, 3), (3, 1), (6, 1), (16, 1), (24, 1), (24, 3), (25, 2), (29, 2)],
)
def test_a_stuck_database_with_part_of_a_migration_is_refused(tmp_path, version, statements):
    path = tmp_path / "l.db"
    old_release_stopped(path, version, statements)
    before = snapshot(path)
    with pytest.raises(sqlite3.OperationalError) as exc:
        upgrade(path)
    assert f"migration {version} (" in str(exc.value)
    assert "Restore a backup" in str(exc.value)
    assert snapshot(path) == before


def test_a_migration_ending_in_data_is_never_taken_as_complete(tmp_path, monkeypatch):
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "001_t.sql").write_text(
        "CREATE TABLE t(a);\nINSERT INTO t VALUES (1);", encoding="utf-8"
    )
    monkeypatch.setattr(db_module, "_find_migrations_dir", lambda: migrations)
    conn = new_database(tmp_path / "l.db", 0)
    conn.execute("CREATE TABLE t(a)")
    conn.close()
    with pytest.raises(sqlite3.OperationalError, match="Restore a backup"):
        upgrade(tmp_path / "l.db")


def test_the_splitter_keeps_a_trigger_and_a_quoted_semicolon_whole():
    statements, foreign_keys = db_module._migration_statements(
        "PRAGMA foreign_keys = OFF;\nBEGIN TRANSACTION;\n-- a; comment\n"
        "CREATE TABLE t(a DEFAULT ';');\n"
        "CREATE TRIGGER g AFTER INSERT ON t BEGIN DELETE FROM t; SELECT 1; END;\n"
        "COMMIT;\nPRAGMA foreign_keys = ON;\n-- the end"
    )
    assert foreign_keys is False
    assert len(statements) == 2
    conn = sqlite3.connect(":memory:")
    for statement in statements:
        conn.execute(statement)
    assert len(conn.execute("SELECT * FROM sqlite_master").fetchall()) == 2


def test_a_stuck_database_with_a_later_row_is_refused(tmp_path):
    """Row 29 is there and its columns are not: adding row 27 would hide that."""
    path = tmp_path / "l.db"
    old_release_stopped(path, 27, None)
    conn = sqlite3.connect(path)
    conn.execute("INSERT INTO schema_migrations VALUES (29, 1)")
    conn.commit()
    conn.close()
    before = snapshot(path)
    with pytest.raises(sqlite3.OperationalError, match="Restore a backup"):
        upgrade(path)
    assert snapshot(path) == before


def test_a_migration_another_program_just_ran_is_skipped(tmp_path, monkeypatch):
    """With no upgrade lock, the list of pending migrations can be out of date."""
    path = tmp_path / "l.db"
    upgrade(path)
    before = snapshot(path)
    stale = [
        (int(p.name[:3]), p)
        for p in sorted(db_module._find_migrations_dir().glob("*.sql"))
        if not p.name.endswith("_down.sql")
    ]
    monkeypatch.setattr(Database, "_pending_migrations", lambda self: stale)
    upgrade(path)
    assert snapshot(path) == before
