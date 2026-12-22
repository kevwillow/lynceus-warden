"""A half-finished CSV download must not hold the web UI's database connection.

The export used to keep a SELECT open on the one connection every page shares.
Once another process wrote, each UI write failed with "database is locked" and
pages kept showing the old data until the download ended.
"""

from __future__ import annotations

import gc
import socket
import sqlite3
import threading
import time

import pytest
import uvicorn

from lynceus.config import Config
from lynceus.db import Database
from lynceus.webui.app import create_app

NOW = 1_700_000_000


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "s.db"))
    for i in range(50):
        d.add_alert(ts=NOW + i, rule_name="r", mac=None, message=f"m{i}", severity="low")
    for i in range(3):
        d.add_watchlist(pattern=f"02:00:00:00:00:0{i}", pattern_type="mac", severity="low")
    yield d
    d.close()


@pytest.mark.parametrize("export", ["iter_alerts_with_match", "iter_watchlist_filtered"])
def test_ui_keeps_working_while_an_export_is_open(db, tmp_path, export):
    rows = getattr(db, export)()
    next(rows)

    poller = sqlite3.connect(tmp_path / "s.db")
    poller.execute(
        "INSERT INTO alerts(ts, rule_name, message, severity) VALUES (?, 'r', 'new', 'low')",
        (NOW + 100,),
    )
    poller.commit()
    poller.close()

    assert db.count_alerts() == 51
    assert db.acknowledge_alert(1, actor="test", ts=NOW + 101)
    # The download itself still finishes, on the rows it started with.
    assert len(list(rows)) == {"iter_alerts_with_match": 49, "iter_watchlist_filtered": 2}[export]


@pytest.mark.parametrize("export", ["iter_alerts_with_match", "iter_watchlist_filtered"])
def test_an_abandoned_export_closes_its_connection(db, monkeypatch, export):
    opened = []
    real = sqlite3.connect

    def connect(*args, **kwargs):
        opened.append(real(*args, **kwargs))
        return opened[-1]

    monkeypatch.setattr("lynceus.db.sqlite3.connect", connect)
    rows = getattr(db, export)()
    next(rows)
    rows.close()
    assert len(opened) == 1
    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        opened[0].execute("SELECT 1")


def test_export_connection_cannot_write(db):
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        list(db._stream("DELETE FROM alerts", []))


def test_mac_range_filter_still_works_in_an_export(db):
    db.upsert_device("02:00:00:00:00:01", "wifi", None, 1, NOW)
    db.add_alert(ts=NOW, rule_name="r", mac="02:00:00:00:00:01", message="x", severity="low")
    rows = list(
        db.iter_alerts_with_match(
            {"has_action": "with_action", "actioned_mac_ranges": ["02:00:00:0/28"]}
        )
    )
    assert [r["mac"] for r in rows] == ["02:00:00:00:00:01"]


@pytest.mark.parametrize("path", ["/alerts.csv", "/watchlist.csv"])
def test_a_cancelled_download_frees_the_database(db, tmp_path, path):
    """Over a real socket, because only a real disconnect cancels the response."""
    with db.transaction() as conn:  # more than the socket buffers can hold
        conn.executemany(
            "INSERT INTO alerts(ts, rule_name, message, severity) VALUES (?, 'r', ?, 'low')",
            [(NOW, "x" * 2000)] * 8000,
        )
        conn.executemany(
            "INSERT INTO watchlist(pattern, pattern_type, severity, description)"
            " VALUES (?, 'ssid', 'low', ?)",
            [(f"net{i}", "x" * 2000) for i in range(8000)],
        )
    app = create_app(Config(db_path=str(tmp_path / "s.db")), db)
    server = uvicorn.Server(uvicorn.Config(app, port=0, log_level="critical"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    other = sqlite3.connect(tmp_path / "s.db")

    def wal_is_pinned() -> bool:
        """Can a write made during the download be moved out of the log?"""
        return other.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 1

    def wait_for(done) -> bool:
        deadline = time.monotonic() + 15
        while not done() and time.monotonic() < deadline:
            time.sleep(0.05)
        return done()

    gc.disable()  # the garbage collector must not be what frees it
    try:
        assert wait_for(lambda: server.started)
        client = socket.create_connection(server.servers[0].sockets[0].getsockname())
        client.sendall(f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
        assert client.recv(200).startswith(b"HTTP/1.1 200")
        time.sleep(0.5)
        other.execute("UPDATE alerts SET message = 'y' WHERE id = 1")
        other.commit()
        other.execute("PRAGMA busy_timeout = 100")
        assert wal_is_pinned(), "the download ended too early to prove anything"
        client.close()
        assert wait_for(lambda: not wal_is_pinned())
    finally:
        gc.enable()
        other.close()
        server.should_exit = True
        thread.join(15)
