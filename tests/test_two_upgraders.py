"""Two programs opening one database at the same time.

The poller, the web UI and the bridge can all start together after an update.
These tests use real processes, because the upgrade lock and SQLite's own locks
are between processes.
"""

from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path

import pytest

from lynceus import db as db_module
from lynceus.db import Database

fcntl = pytest.importorskip("fcntl")

SRC = str(Path(__file__).resolve().parents[1] / "src")
MAC = "02:00:00:00:00:01"
WAITING = "another Lynceus process is upgrading the database"


def build_old(path: Path, version: int) -> None:
    """A database as the release at ``version`` left it. 0 means no file."""
    if not version:
        return
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute(
        "CREATE TABLE schema_migrations("
        "version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)"
    )
    finish_upgrade(conn, up_to=version)
    conn.execute(
        "INSERT INTO devices(mac, device_type, first_seen, last_seen, is_randomized) "
        "VALUES (?, 'ble', 1, 2, 0)",
        (MAC,),
    )
    conn.execute(
        "INSERT INTO watchlist(pattern, pattern_type, severity) VALUES (?, 'mac', 'low')",
        (MAC,),
    )
    conn.commit()
    conn.close()


def finish_upgrade(conn: sqlite3.Connection, up_to: int = 999) -> None:
    """Run the missing migrations by hand, without ``Database``."""
    applied = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
    for sql in sorted(db_module._find_migrations_dir().glob("*.sql")):
        version = int(sql.name.split("_", 1)[0])
        if sql.name.endswith("_down.sql") or version in applied or version > up_to:
            continue
        conn.executescript(sql.read_text(encoding="utf-8"))
        conn.execute("INSERT INTO schema_migrations VALUES (?, 1)", (version,))
        conn.commit()


def snapshot(path: Path) -> dict:
    """The whole schema and all the data, without the upgrade times."""
    conn = sqlite3.connect(path)
    out = {
        "objects": sorted(
            conn.execute("SELECT type, name, COALESCE(sql, '') FROM sqlite_master").fetchall()
        )
    }
    for (table,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
        columns = "version" if table == "schema_migrations" else "*"
        out["columns " + table] = conn.execute(f"PRAGMA table_xinfo({table})").fetchall()
        out["data " + table] = sorted(
            conn.execute(f"SELECT {columns} FROM {table}").fetchall(), key=repr
        )
    conn.close()
    return out


def start(code: str, path: object, cwd: Path | None = None) -> subprocess.Popen:
    """A child that runs ``code`` with ``Database``, ``db_module`` and ``PATH``."""
    prelude = (
        "import logging, os, sys, threading, time\n"
        f"sys.path.insert(0, {SRC!r})\n"
        "logging.basicConfig(level=logging.INFO, format='%(message)s')\n"
        "from lynceus import db as db_module\n"
        "from lynceus.db import Database\n"
        f"PATH = {str(path)!r}\n"
    )
    return subprocess.Popen(
        [sys.executable, "-c", prelude + textwrap.dedent(code)],
        cwd=cwd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def finish(proc: subprocess.Popen, timeout: float = 30) -> str:
    """Wait for a child that must succeed, and return what it logged."""
    try:
        _, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        pytest.fail(f"child never finished: {proc.communicate()[1]}")
    assert proc.returncode == 0, err
    return err


def wait_for_line(proc: subprocess.Popen, stream, text: str) -> None:
    # Killing a silent child ends its stream, so this cannot hang the suite.
    watchdog = threading.Timer(30, proc.kill)
    watchdog.start()
    try:
        for line in stream:
            if text in line:
                return
    finally:
        watchdog.cancel()
    pytest.fail(f"child never said {text!r}")


class FolderLock:
    """The upgrade lock, held by the test itself."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder

    def __enter__(self):
        self.fd = os.open(self.folder, os.O_RDONLY)
        # Not waiting: a lock left behind should fail the test, not hang it.
        fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return self

    def __exit__(self, *exc):
        os.close(self.fd)


def lock_is_free(folder: Path) -> bool:
    """Tries for a second: the kernel can close a dead process's copy late."""
    fd = os.open(folder, os.O_RDONLY)
    deadline = time.monotonic() + 1
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.01)
    finally:
        os.close(fd)


# Every migration waits between its SQL and its stamp, so the others really do
# arrive while it is half done.
SLOW_UPGRADE = """
    check = Database._assert_no_columns_lost
    def slow(self, *args):
        check(self, *args)
        time.sleep(0.05)
    Database._assert_no_columns_lost = slow
    print("ready", flush=True)
    sys.stdin.readline()
    Database(PATH).close()
"""

# Stops while holding the lock, before the first migration has changed anything.
STALLED_UPGRADE = """
    import signal
    signal.signal(signal.SIGINT, signal.default_int_handler)  # it may be ignored
    def stall(self):
        print("holding", file=sys.stderr, flush=True)
        for _ in range(600):  # short, so Ctrl+C is never left waiting
            time.sleep(0.1)
    Database._table_column_sets = stall
    Database(PATH)
"""


@pytest.mark.parametrize("version", [0, 10, 19], ids=["new", "v10", "v19"])
def test_processes_upgrading_together_leave_the_database_whole(tmp_path, version):
    alone = tmp_path / "alone" / "l.db"
    shared = tmp_path / "shared" / "l.db"
    for path in (alone, shared):
        path.parent.mkdir()
        build_old(path, version)
    Database(str(alone)).close()

    children = [start(SLOW_UPGRADE, shared) for _ in range(4)]
    for child in children:
        wait_for_line(child, child.stdout, "ready")
    for child in children:
        child.stdin.write("go\n")
        child.stdin.flush()
    for child in children:
        finish(child)

    assert snapshot(shared) == snapshot(alone)


def test_the_applied_list_is_read_again_after_the_wait(tmp_path):
    path = tmp_path / "l.db"
    build_old(path, 19)
    with FolderLock(tmp_path):
        # Only warnings show, as in a CLI that set up no logging.
        child = start(
            "logging.getLogger().setLevel(logging.WARNING)\nDatabase(PATH).close()", path
        )
        wait_for_line(child, child.stderr, WAITING)
        # The child has seen old migrations pending. Someone else runs them.
        conn = sqlite3.connect(path)
        finish_upgrade(conn)
        conn.close()
    finish(child)


def test_an_up_to_date_database_opens_while_the_folder_is_locked(tmp_path):
    path = tmp_path / "l.db"
    Database(str(path)).close()
    with FolderLock(tmp_path):
        err = finish(start("Database(PATH).close()", path), timeout=15)
    assert WAITING not in err


@pytest.mark.parametrize("how", ["symlink", "relative"])
def test_every_path_to_a_database_locks_the_same_folder(tmp_path, how):
    real = tmp_path / "real"
    other = tmp_path / "other"
    real.mkdir()
    other.mkdir()
    build_old(real / "l.db", 19)
    (other / "link.db").symlink_to(real / "l.db")
    path, cwd = (other / "link.db", None) if how == "symlink" else ("l.db", real)
    with FolderLock(real):
        child = start("Database(PATH).close()", path, cwd=cwd)
        wait_for_line(child, child.stderr, WAITING)
        assert child.poll() is None
    finish(child)


@pytest.mark.parametrize("sig", [signal.SIGKILL, signal.SIGINT], ids=["kill", "ctrl-c"])
def test_a_dead_upgrader_does_not_block_the_next(tmp_path, sig):
    path = tmp_path / "l.db"
    build_old(path, 19)
    holder = start(STALLED_UPGRADE, path)
    wait_for_line(holder, holder.stderr, "holding")
    assert not lock_is_free(tmp_path)
    holder.send_signal(sig)
    holder.communicate(timeout=30)
    finish(start("Database(PATH).close()", path), timeout=15)


def test_a_program_the_upgrader_started_does_not_keep_the_lock(tmp_path):
    path = tmp_path / "l.db"
    build_old(path, 19)
    holder = start(
        """
        import subprocess
        def stall(self):
            sleeper = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(60)"],
                close_fds=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            print("holding", sleeper.pid, file=sys.stderr, flush=True)
            time.sleep(60)
        Database._table_column_sets = stall
        Database(PATH)
        """,
        path,
    )
    line = holder.stderr.readline()
    assert line.startswith("holding "), line
    sleeper = int(line.split()[1])
    try:
        holder.kill()
        holder.communicate(timeout=30)
        assert lock_is_free(tmp_path)
    finally:
        os.kill(sleeper, signal.SIGKILL)


def test_a_failed_migration_releases_the_lock(tmp_path, monkeypatch):
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    (migrations / "001_bad.sql").write_text("THIS IS NOT SQL;", encoding="utf-8")
    monkeypatch.setattr(db_module, "_find_migrations_dir", lambda: migrations)
    folder = tmp_path / "data"
    # Keeping the error keeps its frames, and so the half-built Database, alive.
    with pytest.raises(sqlite3.OperationalError) as caught:
        Database(str(folder / "l.db"))
    assert lock_is_free(folder)
    assert "syntax error" in str(caught.value)


def test_a_forked_child_does_not_keep_the_lock(tmp_path):
    path = tmp_path / "l.db"
    build_old(path, 19)
    finish(
        start(
            """
            import fcntl
            sleepers = []
            def fork(self):
                if not sleepers:
                    pid = os.fork()
                    if not pid:
                        time.sleep(20)
                        os._exit(0)
                    sleepers.append(pid)
                return {}
            Database._table_column_sets = fork
            Database(PATH).close()
            fd = os.open(os.path.dirname(PATH), os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.kill(sleepers[0], 9)
            """,
            path,
        )
    )


def test_two_threads_can_open_the_same_old_database(tmp_path):
    path = tmp_path / "l.db"
    build_old(path, 19)
    finish(
        start(
            """
            check = Database._assert_no_columns_lost
            def slow(self, *args):
                check(self, *args)
                time.sleep(0.05)
            Database._assert_no_columns_lost = slow
            errors = []
            def open_it():
                try:
                    Database(PATH).close()
                except Exception as exc:
                    errors.append(exc)
            threads = [threading.Thread(target=open_it, daemon=True) for _ in range(2)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(20)
            assert not errors and not any(t.is_alive() for t in threads), errors
            """,
            path,
        )
    )


def test_a_thread_never_waits_for_its_own_lock(tmp_path):
    path = tmp_path / "l.db"
    build_old(path, 19)
    build_old(tmp_path / "second.db", 19)
    finish(
        start(
            """
            columns = Database._table_column_sets
            opened = []
            def open_second(self):
                if not opened:
                    opened.append(True)
                    Database(os.path.join(os.path.dirname(PATH), "second.db")).close()
                return columns(self)
            Database._table_column_sets = open_second
            Database(PATH).close()
            """,
            path,
        ),
        timeout=15,
    )


@pytest.mark.parametrize("broken", ["no fcntl", "folder cannot be opened", "flock refused"])
def test_a_lock_that_cannot_be_taken_warns_once_and_upgrades(
    tmp_path, monkeypatch, caplog, broken
):
    def refuse(*args, **kwargs):
        raise OSError(95, "Operation not supported")

    path = tmp_path / "l.db"
    build_old(path, 19)
    if broken == "no fcntl":
        monkeypatch.setattr(db_module, "fcntl", None)
    elif broken == "flock refused":
        monkeypatch.setattr(db_module.fcntl, "flock", refuse)
    else:
        real_open = os.open

        def open_(target, *args, **kwargs):
            if target == os.path.realpath(tmp_path):
                raise PermissionError(13, "Permission denied")
            return real_open(target, *args, **kwargs)

        monkeypatch.setattr(db_module.os, "open", open_)

    with Database(str(path)) as db:
        assert db.applied_versions()[-1] >= 29
    warnings = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert sum("upgrade lock" in message for message in warnings) == 1, warnings


def test_two_processes_adding_one_pattern_store_one_row(tmp_path):
    path = tmp_path / "l.db"
    Database(str(path)).close()
    other = start(
        f"""
        db = Database(PATH)
        print("ready", flush=True)
        sys.stdin.readline()
        db.add_watchlist(pattern={MAC!r}, pattern_type="mac", severity="low")
        """,
        path,
    )
    wait_for_line(other, other.stdout, "ready")

    fired = threading.Event()

    def let_the_other_add(statement: str) -> None:
        if not statement.startswith("INSERT INTO watchlist") or fired.is_set():
            return
        fired.set()
        other.stdin.write("go\n")
        other.stdin.flush()
        try:
            other.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            pass  # expected: it cannot finish while we hold the write lock

    with Database(str(path)) as db:
        db._conn.set_trace_callback(let_the_other_add)
        db.add_watchlist(pattern=MAC, pattern_type="mac", severity="high")
        db._conn.set_trace_callback(None)
        finish(other)
        assert fired.is_set()
        count = db._conn.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0]
    assert count == 1


def test_the_switch_to_wal_waits_for_another_writer(tmp_path):
    # SQLite does not use busy_timeout for this switch: it fails at once.
    path = tmp_path / "l.db"
    other = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    other.execute("CREATE TABLE t(x)")
    other.execute("BEGIN IMMEDIATE")
    release = threading.Timer(0.3, other.execute, ["COMMIT"])
    release.start()
    try:
        with Database(str(path)) as db:
            assert db._conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    finally:
        release.join()
        other.close()


@pytest.mark.parametrize(
    ("message", "attempts"), [("disk I/O error", 1), ("database is locked", 5)]
)
def test_the_switch_to_wal_still_gives_up(monkeypatch, message, attempts):
    calls = []

    class Failing:
        def execute(self, sql):
            calls.append(sql)
            assert len(calls) < 50, "it never gave up"
            raise sqlite3.OperationalError(message)

    clock = iter(range(100))
    monkeypatch.setattr(db_module.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(db_module.time, "sleep", lambda seconds: None)
    db = Database.__new__(Database)
    db._conn = Failing()
    with pytest.raises(sqlite3.OperationalError, match=message):
        db._set_wal_mode()
    assert len(calls) == attempts


def test_adding_an_existing_pattern_does_not_need_the_write_lock(tmp_path):
    path = tmp_path / "l.db"
    with Database(str(path)) as db:
        row_id, _ = db.add_watchlist(pattern=MAC, pattern_type="mac", severity="low")
        db._conn.execute("PRAGMA busy_timeout = 100")
        other = sqlite3.connect(path, isolation_level=None)
        other.execute("BEGIN IMMEDIATE")
        try:
            again = db.add_watchlist(pattern=MAC, pattern_type="mac", severity="high")
        finally:
            other.close()
    assert again == (row_id, False)


def test_another_threads_unfinished_insert_is_not_taken_as_present(tmp_path):
    added = []
    with Database(str(tmp_path / "l.db")) as db:

        def add() -> None:
            added.append(db.add_watchlist(pattern=MAC, pattern_type="mac", severity="low"))

        thread = threading.Thread(target=add)
        with pytest.raises(RuntimeError, match="undo"):
            with db.unit() as conn:
                conn.execute(
                    "INSERT INTO watchlist(pattern, pattern_type, severity) "
                    "VALUES (?, 'mac', 'low')",
                    (MAC,),
                )
                thread.start()
                thread.join(0.5)  # it must still be waiting for us
                raise RuntimeError("undo")
        thread.join(10)
        assert added and added[0][1], added


def test_waiting_programs_take_turns_when_the_upgrader_dies(tmp_path):
    alone = tmp_path / "alone" / "l.db"
    shared = tmp_path / "shared" / "l.db"
    for path in (alone, shared):
        path.parent.mkdir()
        build_old(path, 19)
    Database(str(alone)).close()

    holder = start(STALLED_UPGRADE, shared)
    wait_for_line(holder, holder.stderr, "holding")
    waiters = [start(SLOW_UPGRADE, shared) for _ in range(2)]
    for waiter in waiters:
        wait_for_line(waiter, waiter.stdout, "ready")
        waiter.stdin.write("go\n")
        waiter.stdin.flush()
    for waiter in waiters:
        wait_for_line(waiter, waiter.stderr, WAITING)
    holder.kill()
    holder.communicate(timeout=30)
    for waiter in waiters:
        finish(waiter)

    assert snapshot(shared) == snapshot(alone)


def test_a_thread_forgets_a_lock_it_has_given_back(tmp_path):
    first = tmp_path / "l.db"
    second = tmp_path / "second.db"
    build_old(first, 19)
    build_old(second, 19)
    child = start(
        """
        Database(PATH).close()
        print("ready", flush=True)
        sys.stdin.readline()
        Database(os.path.join(os.path.dirname(PATH), "second.db")).close()
        """,
        first,
    )
    wait_for_line(child, child.stdout, "ready")
    with FolderLock(tmp_path):
        child.stdin.write("go\n")
        child.stdin.flush()
        wait_for_line(child, child.stderr, WAITING)
    finish(child)


def test_ctrl_c_stops_a_program_that_is_waiting_for_the_lock(tmp_path):
    path = tmp_path / "l.db"
    build_old(path, 19)
    before = snapshot(path)
    with FolderLock(tmp_path):
        child = start(
            "import signal\n"
            "signal.signal(signal.SIGINT, signal.default_int_handler)\n"
            "Database(PATH)",
            path,
        )
        wait_for_line(child, child.stderr, WAITING)
        time.sleep(0.2)  # let it get from the line into the wait
        child.send_signal(signal.SIGINT)
        try:
            child.communicate(timeout=10)
        finally:
            child.kill()
        assert child.returncode != 0
        assert snapshot(path) == before


def test_the_wait_for_the_lock_has_no_time_limit(tmp_path):
    path = tmp_path / "l.db"
    build_old(path, 19)
    before = snapshot(path)
    with FolderLock(tmp_path):
        child = start("Database(PATH).close()", path)
        wait_for_line(child, child.stderr, WAITING)
        time.sleep(12)
        assert child.poll() is None
        assert snapshot(path) == before
    finish(child)
    assert snapshot(path) != before


def test_a_column_added_by_one_migration_cannot_be_dropped_by_the_next(tmp_path, monkeypatch):
    migrations = tmp_path / "migrations"
    migrations.mkdir()
    for name, sql in (
        ("001_table.sql", "CREATE TABLE t(a);"),
        ("002_add.sql", "ALTER TABLE t ADD COLUMN b;"),
        ("003_drop.sql", "ALTER TABLE t DROP COLUMN b;"),
    ):
        (migrations / name).write_text(sql, encoding="utf-8")
    monkeypatch.setattr(db_module, "_find_migrations_dir", lambda: migrations)
    with pytest.raises(RuntimeError, match="removed columns"):
        Database(str(tmp_path / "l.db"))
