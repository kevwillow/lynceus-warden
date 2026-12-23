#!/usr/bin/env python3
"""Kill a database upgrade and rollback everywhere, and check what is left.

Linux only. Needs a clone with its tags, the dev requirements, and root for the
full-disk part (it mounts a small tmpfs). Takes some minutes:

    python scripts/upgrade_kill_sweep.py
"""

from __future__ import annotations

import collections
import itertools
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]

from tests import test_upgrade_atomic as t  # noqa: E402
from tests.test_two_upgraders import snapshot  # noqa: E402

#: The last commit whose runner was not atomic.
BASE = "8ffb8bd"
RELEASES = ("v1.0.0", "v1.5.1", "v1.6.0")

# Runs one release's own code. argv: source, database, action, target, kill-at.
CHILD = """
import itertools, os, signal, sqlite3, sys
source, path, action, target, at = sys.argv[1:]
sys.path.insert(0, source)
real, seen = sqlite3.connect, itertools.count(1)
def trace(statement):
    if not statement.lstrip().startswith(("SELECT", "PRAGMA table_info")):
        if next(seen) == int(at):
            os.kill(os.getpid(), signal.SIGKILL)
def connect(*args, **kwargs):
    conn = real(*args, **kwargs)
    conn.set_trace_callback(trace)
    return conn
sqlite3.connect = connect
from lynceus import db
assert db.__file__.startswith(source), db.__file__
with db.Database(path) as database:
    if action == "rollback":
        database.rollback_to(int(target))
"""


def source_of(ref: str, folder: Path) -> str:
    """The ``src`` folder as it was at ``ref``."""
    out = folder / ref
    out.mkdir()
    tar = subprocess.run(["git", "archive", ref, "src"], cwd=ROOT, check=True, capture_output=True)
    subprocess.run(["tar", "-x", "-C", str(out)], input=tar.stdout, check=True)
    return str(out / "src")


def run(source: str, path: Path, action: str = "upgrade", target: int = 0, at: int = 0) -> int:
    args = [sys.executable, "-c", CHILD, source, str(path), action, str(target), str(at)]
    done = subprocess.run(args, capture_output=True, text=True)
    assert done.returncode in (0, -9), done.stderr
    return done.returncode


def same_as_base(base: str, tmp: Path) -> None:
    head = str(ROOT / "src")
    for version in range(t.HEAD + 1):
        start = t.filled(tmp / f"v{version}.db", version) if version else None
        results = []
        for source in (base, head):
            path = t.copy(start, tmp / "compare")
            run(source, path)
            results.append(snapshot(path))
        assert results[0] == results[1], f"upgrade from {version} differs from {BASE}"
    print(f"upgrade from 0..{t.HEAD}: schema, columns and rows the same as {BASE}")
    start = t.filled(tmp / "head.db", t.HEAD)
    for target in range(t.HEAD + 1):
        results = []
        for source in (base, head):
            path = t.copy(start, tmp / "compare")
            run(source, path, "rollback", target)
            results.append(snapshot(path))
        assert results[0] == results[1], f"rollback to {target} differs from {BASE}"
    print(f"rollback to 0..{t.HEAD}: the same as {BASE}")


def release_database(tag: str, tmp: Path) -> Path:
    path = tmp / f"{tag}.db"
    run(source_of(tag, tmp), path)
    conn = sqlite3.connect(path)
    t.add_rows(conn)
    conn.close()
    return path


def stuck_by_the_old_runner(base: str, name: str, start: Path | None, tmp: Path) -> None:
    """Kill the base code everywhere, then open what it left with this code."""
    path = t.copy(start, tmp / "old")
    run(base, path)
    want = snapshot(path)
    outcomes: collections.Counter = collections.Counter()
    refused = set()
    for at in itertools.count(1):
        path = t.copy(start, tmp / "old")
        if run(base, path, at=at) == 0:
            break
        try:
            t.upgrade(path)
        except sqlite3.OperationalError as exc:
            assert "Restore a backup" in str(exc), f"kill {at}: {exc}"
            refused.add(int(str(exc).split("migration ")[1].split()[0]))
            outcomes["refused"] += 1
        else:
            assert snapshot(path) == want, f"kill {at}: opened with a different result"
            outcomes["same result"] += 1
    print(f"old runner killed, from {name}: {dict(outcomes)}; refused at {sorted(refused)}")


def full_disk(start: Path, tmp: Path) -> None:
    mount = tmp / "tiny"
    mount.mkdir()
    good = t.copy(start, tmp / "good")
    t.upgrade(good)
    failed = 0
    for spare in range(64, 4096, 128):  # KiB beyond the database itself
        size = start.stat().st_size // 1024 + spare
        subprocess.run(["mount", "-t", "tmpfs", "-o", f"size={size}k", "tmpfs", mount], check=True)
        try:
            path = mount / "l.db"
            shutil.copy(start, path)
            code = "import sys; from lynceus.db import Database; Database(sys.argv[1])"
            done = subprocess.run(
                [sys.executable, "-c", code, str(path)],
                env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
                capture_output=True,
                text=True,
            )
            if done.returncode:
                assert "full" in done.stderr or "disk" in done.stderr, done.stderr
                failed += 1
            subprocess.run(["mount", "-o", "remount,size=64m", mount], check=True)
            t.upgrade(path)
            assert snapshot(path) == snapshot(good), f"wrong after {spare} KiB spare"
        finally:
            subprocess.run(["umount", mount], check=True)
    assert failed > 2, "the disk never filled"
    print(f"real full disk: {failed} upgrades failed midway, all opened after space was made")


def main() -> None:
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        base = source_of(BASE, tmp)
        same_as_base(base, tmp)
        starts = {"empty": None, "v1 filled": t.filled(tmp / "one.db", 1)}
        starts.update({tag: release_database(tag, tmp) for tag in RELEASES})
        for name, start in starts.items():
            kills = t.sweep_upgrade(start, tmp, ())
            print(f"killed at every statement, from {name}: {kills} kills")
        head = t.filled(tmp / "roll.db", t.HEAD)
        print(f"rollback to 0 killed at every statement: {t.sweep_rollback(head, tmp, ())} kills")
        for name in ("empty", "v1 filled", "v1.6.0"):
            stuck_by_the_old_runner(base, name, starts[name], tmp)
        if os.geteuid() == 0:
            full_disk(t.filled(tmp / "big.db", 1, rows=3000), tmp)
        else:
            print("full disk: skipped, needs root")


if __name__ == "__main__":
    main()
