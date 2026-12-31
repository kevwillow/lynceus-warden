"""Two writers adding the first metadata to one watchlist row.

``upsert_metadata`` reads and then writes. The stand-in below pauses each
writer right after the read, until the other has read too or a short wait runs
out. If the read is outside the write lock both find nothing, every time.
"""

from __future__ import annotations

import multiprocessing
import threading

import pytest

from lynceus.db import Database

_READ = "SELECT id FROM watchlist_metadata WHERE watchlist_id"
_MAC = "02:00:5e:00:00:09"
_ROUNDS = 50


class _Rows:
    def __init__(self, rows):
        self._rows = rows

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _PauseAfterRead:
    def __init__(self, conn, pause):
        self._conn, self._pause = conn, pause

    def execute(self, sql, *args):
        cur = self._conn.execute(sql, *args)
        if not sql.startswith(_READ):
            return cur
        rows = cur.fetchall()
        self._pause()
        return _Rows(rows)


def _fields(n):
    return {"argus_record_id": f"rec-{n}", "device_category": "tracker"}


def _add_first_metadata(db, watchlist_id, how):
    if how == "upsert_metadata":
        db.upsert_metadata(watchlist_id, _fields(watchlist_id))
    else:
        db.add_watchlist(
            pattern=_MAC, pattern_type="mac", severity="low", metadata=_fields(watchlist_id)
        )


@pytest.mark.parametrize("how", ["upsert_metadata", "add_watchlist"])
@pytest.mark.parametrize("shared", [False, True], ids=["two-databases", "one-database"])
def test_two_threads_add_first_metadata(tmp_path, monkeypatch, shared, how):
    path = str(tmp_path / "t.db")
    first = Database(path)
    second = first if shared else Database(path)
    watchlist_id, _ = first.add_watchlist(pattern=_MAC, pattern_type="mac", severity="low")

    both_read = threading.Barrier(2, timeout=1)

    def pause():
        try:
            both_read.wait()
        except threading.BrokenBarrierError:
            pass  # the lock holds the other thread back, so the wait times out

    real = Database._write_metadata
    monkeypatch.setattr(
        Database,
        "_write_metadata",
        staticmethod(lambda conn, *a: real(_PauseAfterRead(conn, pause), *a)),
    )
    failures = []

    def write(db):
        try:
            _add_first_metadata(db, watchlist_id, how)
        except Exception as exc:
            failures.append(repr(exc))

    threads = [threading.Thread(target=write, args=(db,)) for db in (first, second)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    assert failures == []
    assert first._conn.execute("SELECT COUNT(*) FROM watchlist_metadata").fetchone()[0] == 1
    first.close()
    if not shared:
        second.close()


def _writer(path, ids, start, mine, theirs, results):
    def pause():
        mine.release()
        theirs.acquire(timeout=0.2)

    real = Database._write_metadata
    Database._write_metadata = staticmethod(
        lambda conn, *a: real(_PauseAfterRead(conn, pause), *a)
    )
    db = Database(path)
    failures = []
    for watchlist_id in ids:
        start.wait(timeout=60)
        try:
            db.upsert_metadata(watchlist_id, _fields(watchlist_id))
        except Exception as exc:
            failures.append(f"row {watchlist_id}: {exc!r}")
    db.close()
    results.put(failures)


def test_two_processes_add_first_metadata_fifty_times(tmp_path):
    path = str(tmp_path / "t.db")
    db = Database(path)
    ids = [
        db.add_watchlist(pattern=f"02:00:5e:00:01:{n:02x}", pattern_type="mac", severity="low")[0]
        for n in range(_ROUNDS)
    ]
    ctx = multiprocessing.get_context("spawn")
    start = ctx.Barrier(2)
    a, b = ctx.Semaphore(0), ctx.Semaphore(0)
    results = ctx.Queue()
    workers = [
        ctx.Process(target=_writer, args=(path, ids, start, mine, theirs, results))
        for mine, theirs in ((a, b), (b, a))
    ]
    for w in workers:
        w.start()
    try:
        failures = results.get(timeout=120) + results.get(timeout=120)
    finally:
        for w in workers:
            w.join(timeout=30)
            if w.is_alive():
                w.terminate()

    assert failures == []
    stored = db._conn.execute("SELECT watchlist_id FROM watchlist_metadata").fetchall()
    assert sorted(r[0] for r in stored) == sorted(ids)
    db.close()


@pytest.mark.parametrize("missing", ["argus_record_id", "device_category"])
def test_fields_that_match_but_lack_a_required_one_are_still_refused(tmp_path, missing):
    db = Database(str(tmp_path / "t.db"))
    watchlist_id, _ = db.add_watchlist(
        pattern=_MAC, pattern_type="mac", severity="low", metadata=_fields(1)
    )
    fields = _fields(1)
    del fields[missing]
    with pytest.raises(ValueError, match=missing):
        db.upsert_metadata(watchlist_id, fields)
    db.close()


def test_unchanged_call_returns_the_metadata_id(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    db.add_watchlist(pattern=_MAC, pattern_type="mac", severity="low")
    watchlist_id, _ = db.add_watchlist(
        pattern="02:00:5e:00:00:0b", pattern_type="mac", severity="low"
    )
    metadata_id = db.upsert_metadata(watchlist_id, _fields(1))
    assert metadata_id != watchlist_id
    assert db.upsert_metadata(watchlist_id, _fields(1)) == metadata_id
    db.close()


def test_another_threads_unfinished_write_is_not_taken_as_stored(tmp_path):
    db = Database(str(tmp_path / "t.db"))
    watchlist_id, _ = db.add_watchlist(pattern=_MAC, pattern_type="mac", severity="low")
    writer = threading.Thread(target=db.upsert_metadata, args=(watchlist_id, _fields(1)))
    with pytest.raises(RuntimeError, match="made-up failure"):
        with db.unit() as conn:
            conn.execute(
                "INSERT INTO watchlist_metadata(watchlist_id, argus_record_id, device_category) "
                "VALUES (?, ?, ?)",
                (watchlist_id, "rec-1", "tracker"),
            )
            writer.start()
            writer.join(timeout=0.5)
            raise RuntimeError("made-up failure")
    writer.join(timeout=30)
    # The unit rolled back, so only the other thread's own write can be here.
    assert db.get_metadata_by_watchlist_id(watchlist_id)["argus_record_id"] == "rec-1"
    db.close()
