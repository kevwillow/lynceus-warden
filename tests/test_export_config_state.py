"""``lynceus-export-config --include-state`` copies the database in one consistent piece."""

from __future__ import annotations

import os
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
from pathlib import Path

import pytest

from lynceus import paths
from lynceus.cli import export_config as ec

needs_posix_user = pytest.mark.skipif(
    sys.platform == "win32" or os.geteuid() == 0,
    reason="needs POSIX permissions that bind",
)


@pytest.fixture
def layout(tmp_path, monkeypatch):
    """A config folder, a data folder for the database and a private temp folder."""
    config = tmp_path / "config"
    data = tmp_path / "data"
    scratch = tmp_path / "scratch"
    for folder in (config, data, scratch):
        folder.mkdir()
    monkeypatch.setattr(paths, "default_config_dir", lambda scope: config)
    monkeypatch.setattr(paths, "default_config_path", lambda scope: config / "lynceus.yaml")
    monkeypatch.setattr(paths, "default_overrides_path", lambda scope: config / "over.yaml")
    monkeypatch.setattr(paths, "default_data_dir", lambda scope: data)
    monkeypatch.setattr(paths, "default_db_path", lambda scope: data / "lynceus.db")
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    yield tmp_path
    os.chmod(data, 0o700)


def _database(path: Path, rows: int = 200) -> sqlite3.Connection:
    """A WAL database whose rows are still only in the -wal file. Left open."""
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA wal_autocheckpoint=0")
    conn.execute("CREATE TABLE t (x INTEGER)")
    conn.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(rows)])
    conn.commit()
    return conn


def _export(tmp_path: Path, name: str = "out.tar.gz"):
    """Run the export; return (exit code, restored database or None, manifest)."""
    out = tmp_path / name
    rc = ec.main(["--scope", "user", "--include-state", "--output", str(out)])
    restore = tmp_path / f"{name}.restored"
    with tarfile.open(out) as tar:
        tar.extractall(restore, filter="data")
    [root] = restore.iterdir()
    state = sorted(p.name for p in (root / "state").iterdir())
    assert len(state) <= 1, state
    manifest = __import__("json").loads((root / "manifest.json").read_text())
    return rc, (root / "state" / state[0]) if state else None, manifest


def _rows(db: Path) -> int:
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        return conn.execute("SELECT COUNT(*) FROM t").fetchone()[0]
    finally:
        conn.close()


def _state_error(manifest: dict) -> str:
    [row] = [r for r in manifest["errored"] if r["path"].startswith("state/")]
    return row["error"]


def test_bundle_holds_one_file_with_the_rows_from_the_wal(layout):
    writer = _database(layout / "data" / "lynceus.db")
    rc, db, _ = _export(layout)
    writer.close()
    assert rc == 0
    assert _rows(db) == 200


def test_rows_left_in_the_wal_by_a_crash_are_in_the_copy(layout):
    db_path = layout / "data" / "lynceus.db"
    crash = textwrap.dedent(
        f"""
        import os, sqlite3
        c = sqlite3.connect({str(db_path)!r})
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA wal_autocheckpoint=0")
        c.execute("CREATE TABLE t (x)")
        c.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(50)])
        c.commit()
        os._exit(0)
        """
    )
    subprocess.run([sys.executable, "-c", crash], check=True)
    assert (layout / "data" / "lynceus.db-wal").stat().st_size > 0
    rc, db, _ = _export(layout)
    assert rc == 0
    assert _rows(db) == 50


@needs_posix_user
@pytest.mark.parametrize("running", [True, False], ids=["daemon-running", "daemon-stopped"])
def test_folder_that_cannot_be_written(layout, running):
    data = layout / "data"
    writer = _database(data / "lynceus.db")
    if not running:
        writer.close()
    before = sorted(p.name for p in data.iterdir())
    os.chmod(data, 0o500)
    rc, db, _ = _export(layout)
    assert sorted(p.name for p in data.iterdir()) == before
    os.chmod(data, 0o700)
    writer.close()
    assert rc == 0
    assert _rows(db) == 200


@needs_posix_user
def test_unreadable_wal_in_a_closed_folder_is_an_error_not_an_old_copy(layout):
    data = layout / "data"
    writer = _database(data / "lynceus.db")
    saved = {p.name: p.read_bytes() for p in data.iterdir()}
    writer.close()
    # A crash that lost the -shm: the committed rows are only in the -wal.
    for name in ("lynceus.db", "lynceus.db-wal"):
        (data / name).write_bytes(saved[name])
    os.chmod(data, 0o500)
    rc, db, manifest = _export(layout)
    assert rc == 2
    assert db is None
    assert "OperationalError" in _state_error(manifest)


@needs_posix_user
def test_a_folder_that_may_not_be_opened_is_an_error_not_a_missing_database(layout):
    data = layout / "data"
    _database(data / "lynceus.db").close()
    os.chmod(data, 0)
    entry = ec._read_state_entry(data / "lynceus.db")
    assert not entry.missing
    assert "PermissionError" in entry.error


@needs_posix_user
def test_a_write_during_the_lockless_copy_is_an_error(layout, monkeypatch):
    data = layout / "data"
    _database(data / "lynceus.db").close()
    real = ec._backup

    def backup(uri, destination):
        real(uri, destination)
        os.utime(data / "lynceus.db", ns=(1, 1))

    monkeypatch.setattr(ec, "_backup", backup)
    os.chmod(data, 0o500)
    rc, db, manifest = _export(layout)
    assert rc == 2
    assert db is None
    assert "changed while it was copied" in _state_error(manifest)


def test_locked_database_is_an_error_after_a_bounded_wait(layout, monkeypatch):
    monkeypatch.setattr(ec, "_DB_LOCK_TIMEOUT_SECONDS", 0.3)
    db_path = layout / "data" / "lynceus.db"
    _database(db_path).close()
    holder = sqlite3.connect(db_path)
    holder.execute("PRAGMA locking_mode=EXCLUSIVE")
    holder.execute("INSERT INTO t VALUES (1)")
    holder.commit()
    started = time.monotonic()
    rc, db, manifest = _export(layout)
    holder.close()
    assert time.monotonic() - started < 10
    assert rc == 2
    assert db is None
    assert "locked" in _state_error(manifest)


def test_file_that_is_no_database_is_an_error(layout):
    (layout / "data" / "lynceus.db").write_bytes(b"not a database at all " * 100)
    rc, db, manifest = _export(layout)
    assert rc == 2
    assert db is None
    assert "not a database" in _state_error(manifest)


def test_missing_database_is_listed_as_missing(layout):
    rc, db, manifest = _export(layout)
    assert rc == 0
    assert db is None
    assert "state/lynceus.db" in manifest["missing"]
    assert not (layout / "data" / "lynceus.db").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="'?' is no file name on Windows")
def test_path_with_uri_characters(layout):
    folder = layout / "a? b#c%20d"
    folder.mkdir()
    (layout / "config" / "lynceus.yaml").write_text(
        f"db_path: '{folder / 'x?y#z.db'}'\n", encoding="utf-8"
    )
    writer = _database(folder / "x?y#z.db")
    rc, db, _ = _export(layout)
    writer.close()
    assert rc == 0
    assert db.name == "x?y#z.db"
    assert _rows(db) == 200


@pytest.mark.parametrize("damaged", [False, True])
def test_temporary_copy_is_private_and_removed(layout, monkeypatch, damaged):
    db_path = layout / "data" / "lynceus.db"
    if damaged:
        db_path.write_bytes(b"not a database at all " * 100)
    else:
        _database(db_path).close()
    seen: list[tuple[Path, int]] = []
    real_connect = sqlite3.connect

    def connect(target, *args, **kwargs):
        path = Path(str(target))
        if (layout / "scratch") in path.parents:
            seen.append((path, stat.S_IMODE(path.stat().st_mode)))
        return real_connect(target, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    _export(layout)
    assert len(seen) == 1
    assert sys.platform == "win32" or seen[0][1] == 0o600
    assert list((layout / "scratch").iterdir()) == []


@pytest.mark.skipif(sys.platform == "win32", reason="needs RLIMIT_FSIZE")
def test_no_room_for_the_temporary_copy(layout):
    _database(layout / "data" / "lynceus.db", rows=200_000).close()
    script = textwrap.dedent(
        f"""
        import resource, signal, sys, tempfile
        from pathlib import Path
        from lynceus import paths
        from lynceus.cli import export_config as ec

        root = Path({str(layout)!r})
        paths.default_config_dir = lambda scope: root / "config"
        paths.default_config_path = lambda scope: root / "config" / "lynceus.yaml"
        paths.default_overrides_path = lambda scope: root / "config" / "over.yaml"
        paths.default_data_dir = lambda scope: root / "data"
        paths.default_db_path = lambda scope: root / "data" / "lynceus.db"
        tempfile.tempdir = str(root / "scratch")
        signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
        resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024, 256 * 1024))
        sys.exit(ec.main(["--scope", "user", "--include-state",
                          "--output", str(root / "full.tar.gz")]))
        """
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 2, done.stderr
    assert "TMPDIR" in done.stderr
    assert list((layout / "scratch").iterdir()) == []
