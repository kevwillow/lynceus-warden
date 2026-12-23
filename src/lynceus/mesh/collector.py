"""``lynceus-mesh-collector``: receive alerts from outposts over LoRa and store them once.

Everything off the radio is untrusted: a packet has to come from an allowed
radio, encrypted to this one, and carry the sending box's signature. An alert is
confirmed only after it is stored, so an outpost keeps trying until it is.

A node nobody has heard from is reported as unreachable, never as "nothing
detected": silence on the link says nothing about what the outpost has seen.
"""

from __future__ import annotations

import argparse
import logging
import os
import queue
import sqlite3
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from ..config import MeshConfig
from ..notify import Notifier, NullNotifier, build_notifier
from .bridge import (
    INSTALL_HINT,
    load_mesh_config,
    mesh_libraries_missing,
    set_up_logging,
    stop_on_signals,
)
from .payload import NODE_ID_RE, BadSignature, PayloadError, decode, encode_ack
from .radio import MeshtasticRadio, Packet, RadioLink, RadioStuck, exit_stuck

logger = logging.getLogger(__name__)

PROG = "lynceus-mesh-collector"
#: Half an interval more than three, so that the third missed heartbeat is really
#: missed: each one arrives a few seconds after it is due.
QUIET_AFTER_INTERVALS = 3.5
#: A repeat inside this many seconds is not confirmed again, so replayed
#: packets cannot keep this radio transmitting. Outposts wait longer than this.
REACK_SECONDS = 20
_STALE_GRACE_S = 3600
#: A push that failed is tried again this often, and an alert's push is given up
#: after a day. The alert itself stays stored.
PUSH_RETRY_SECONDS = 60
PUSH_GIVE_UP_SECONDS = 86400
#: A push later than this says when the alert arrived.
_PUSH_LATE_S = 300
#: How long a service that is about to end waits for the pushes it still owes.
_FINISH_PUSHES_S = 30
_QUIET_TEXT = (
    "unknown / unreachable, its heartbeats stopped. "
    "This does not mean nothing was detected there."
)
_NEVER_HEARD_TEXT = (
    "unknown / unreachable, no heartbeat has arrived yet. "
    "This does not mean nothing was detected there."
)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS mesh_events (
    id INTEGER PRIMARY KEY,
    node TEXT NOT NULL,
    b BLOB NOT NULL,
    e INTEGER NOT NULL,
    t INTEGER NOT NULL,
    tq TEXT NOT NULL,
    rt TEXT NOT NULL,
    s TEXT NOT NULL,
    a TEXT,
    ir INTEGER,
    received_ts INTEGER NOT NULL,
    snr REAL,
    rssi INTEGER,
    from_num INTEGER NOT NULL,
    ooo INTEGER NOT NULL,
    stale INTEGER NOT NULL,
    -- 0 until its push was sent, given up on, or never needed.
    notified INTEGER NOT NULL,
    -- Not (node, b, e) alone: an outpost whose database was restored from a
    -- backup uses its alert numbers again, for different alerts.
    UNIQUE (node, b, e, t, rt, s)
);
CREATE INDEX IF NOT EXISTS idx_mesh_events_unpushed ON mesh_events(id) WHERE notified = 0;
CREATE INDEX IF NOT EXISTS idx_mesh_events_received ON mesh_events(received_ts);
-- One row per install of a node, kept for good: forgetting an old install id
-- would let its recorded heartbeats be replayed as if they were new.
CREATE TABLE IF NOT EXISTS mesh_installs (
    node TEXT NOT NULL,
    b BLOB NOT NULL,
    last_q INTEGER NOT NULL,
    PRIMARY KEY (node, b)
);
CREATE TABLE IF NOT EXISTS mesh_nodes (
    node TEXT PRIMARY KEY,
    last_hb_ts INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('ok', 'quiet')),
    queued INTEGER NOT NULL,
    expired INTEGER NOT NULL,
    -- The last state that was pushed. Differs from state while a push is owed.
    told TEXT NOT NULL DEFAULT 'ok'
);
"""


@dataclass(frozen=True)
class Push:
    """A notification that is owed: for one stored alert, or for a node's new state."""

    severity: str
    text: str
    event_id: int | None = None
    received_ts: int = 0
    node: str = ""
    state: str = ""


class Store:
    """The collector's own SQLite file.

    Not the daemon's database, and used from one thread only, so it needs none
    of the locking that ``lynceus.db.Database`` does for its shared connection.
    """

    def __init__(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))
        self._events_db = sqlite3.connect(path)
        self._events_db.row_factory = sqlite3.Row
        self._events_db.execute("PRAGMA journal_mode = WAL")
        self._events_db.executescript(_SCHEMA)

    def add_event(self, msg: dict, packet: Packet, *, now: int, stale_after_s: int) -> bool:
        """Store an alert. False when it was already here.

        ``a``, ``tq`` and ``ir`` can differ between two tries of one alert, so
        they do not make it a new one.
        """
        key = (msg["n"], msg["b"])
        with self._events_db:
            newest = self._events_db.execute(
                "SELECT MAX(e) FROM mesh_events WHERE node = ? AND b = ?", key
            ).fetchone()[0]
            cur = self._events_db.execute(
                "INSERT OR IGNORE INTO mesh_events (node, b, e, t, tq, rt, s, a, ir,"
                " received_ts, snr, rssi, from_num, ooo, stale, notified)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    *key, msg["e"], msg["t"], msg["tq"], msg["rt"], msg["s"],
                    msg.get("a"), msg.get("ir"), now, packet.snr, packet.rssi, packet.from_num,
                    int(newest is not None and msg["e"] < newest),
                    int(now - msg["t"] > stale_after_s),
                    int(msg["rt"] == "test"),
                ),
            )
            same_number = self._events_db.execute(
                "SELECT COUNT(*) FROM mesh_events WHERE node = ? AND b = ? AND e = ?",
                (*key, msg["e"]),
            ).fetchone()[0]
        if cur.rowcount == 1 and same_number > 1:
            logger.warning(
                "mesh: %s used alert number %d again for a different alert; both are kept."
                " Its database may have been restored from a backup",
                msg["n"], msg["e"],
            )
        return cur.rowcount == 1

    def add_heartbeat(self, msg: dict, *, now: int) -> str | None:
        """Record a heartbeat. The node's previous state ("new", "ok" or "quiet"),
        or None when this one is a repeat or older than the last."""
        with self._events_db:
            cur = self._events_db.execute(
                "INSERT INTO mesh_installs (node, b, last_q) VALUES (?, ?, ?)"
                " ON CONFLICT (node, b) DO UPDATE SET last_q = excluded.last_q"
                " WHERE excluded.last_q > last_q",
                (msg["n"], msg["b"], msg["q"]),
            )
            if cur.rowcount != 1:
                return None
            row = self._events_db.execute(
                "SELECT state, last_hb_ts FROM mesh_nodes WHERE node = ?", (msg["n"],)
            ).fetchone()
            self._events_db.execute(
                "INSERT INTO mesh_nodes (node, last_hb_ts, state, queued, expired)"
                " VALUES (?, ?, 'ok', ?, ?) ON CONFLICT (node) DO UPDATE SET"
                " last_hb_ts = excluded.last_hb_ts, state = 'ok',"
                " queued = excluded.queued, expired = excluded.expired",
                (msg["n"], now, msg["oq"], msg["ox"]),
            )
        return "new" if row is None or not row["last_hb_ts"] else row["state"]

    def add_never_heard(self, node: str) -> bool:
        """List a node no heartbeat has come from, as quiet. False when it is listed."""
        with self._events_db:
            cur = self._events_db.execute(
                "INSERT OR IGNORE INTO mesh_nodes (node, last_hb_ts, state, queued, expired)"
                " VALUES (?, 0, 'quiet', 0, 0)",
                (node,),
            )
        return cur.rowcount == 1

    def mark_quiet(self, node: str) -> None:
        with self._events_db:
            self._events_db.execute("UPDATE mesh_nodes SET state = 'quiet' WHERE node = ?", (node,))

    def next_push(self) -> Push | None:
        """The oldest alert whose push is owed, else a node whose state changed."""
        row = self._events_db.execute(
            "SELECT id, node, rt, s, received_ts FROM mesh_events WHERE notified = 0"
            " ORDER BY id LIMIT 1"
        ).fetchone()
        if row is not None:
            text = f"{row['node']}: {row['rt']} {row['s']}"
            return Push(row["s"], text, event_id=row["id"], received_ts=row["received_ts"])
        row = self._events_db.execute(
            "SELECT node, state, last_hb_ts FROM mesh_nodes WHERE state != told"
            " ORDER BY node LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        if row["state"] == "ok":
            return Push("low", f"{row['node']}: reachable again", node=row["node"], state="ok")
        text = _QUIET_TEXT if row["last_hb_ts"] else _NEVER_HEARD_TEXT
        return Push("med", f"{row['node']}: {text}", node=row["node"], state="quiet")

    def mark_pushed(self, push: Push) -> None:
        with self._events_db:
            if push.event_id is not None:
                self._events_db.execute(
                    "UPDATE mesh_events SET notified = 1 WHERE id = ?", (push.event_id,)
                )
            else:
                self._events_db.execute(
                    "UPDATE mesh_nodes SET told = ? WHERE node = ?", (push.state, push.node)
                )

    def nodes(self) -> list[sqlite3.Row]:
        return self._events_db.execute("SELECT * FROM mesh_nodes ORDER BY node").fetchall()

    def events(self, *, since: int = 0, limit: int = 50) -> list[sqlite3.Row]:
        return self._events_db.execute(
            "SELECT * FROM mesh_events WHERE received_ts >= ? ORDER BY received_ts DESC, id DESC"
            " LIMIT ?",
            (since, limit),
        ).fetchall()

    def close(self) -> None:
        self._events_db.close()


class Collector:
    def __init__(
        self,
        store: Store,
        cfg: MeshConfig,
        keys: dict[str, bytes],
        link: RadioLink,
        *,
        notifier: Notifier | None = None,
        stop: threading.Event | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.store, self.cfg, self.keys, self.link = store, cfg, keys, link
        self.notifier = notifier or NullNotifier()
        self.stop = stop or threading.Event()
        self._clock, self._monotonic = clock, monotonic
        self._allowed = frozenset(cfg.collector.allowed_nodes)
        self._acked_at: dict[tuple, float] = {}
        self.dropped: Counter[str] = Counter()
        self._listening_since: float | None = None
        # On the monotonic clock: a change of the wall clock must not move a report.
        self._heard_at: dict[str, float] = {}
        #: Silence proven before the radio was last lost, in seconds.
        self._missed: dict[str, float] = {}
        self._push: Push | None = None  # being sent, or sent and not yet recorded
        self._push_ok = False
        self._push_thread: threading.Thread | None = None
        self._next_push = monotonic()

    def _drop(self, why: str) -> None:
        self.dropped[why] += 1
        # First of each kind, then every hundredth: a flood must not fill the log.
        if self.dropped[why] % 100 == 1:
            logger.warning("mesh: dropped a packet: %s (%d so far)", why, self.dropped[why])

    def handle(self, packet: Packet) -> bytes | None:
        """Process one packet. Returns the confirmation to send back, if any."""
        if packet.from_num not in self._allowed:
            return self._drop("sender not in allowed_nodes")
        if not packet.pki:
            return self._drop("not encrypted to this radio")
        try:
            msg = decode(
                packet.data, key_for_node=self.keys.get, kinds=frozenset({"al", "hb"})
            )
        except BadSignature:
            return self._drop("wrong signature")
        except PayloadError:
            return self._drop("malformed, or a node with no key here")
        now = int(self._clock())
        if msg["k"] == "hb":
            self._heartbeat(msg, now)
            return None
        return self._alert(msg, packet, now)

    def _heartbeat(self, msg: dict, now: int) -> None:
        before = self.store.add_heartbeat(msg, now=now)
        if before is None:
            self._drop("repeated or old heartbeat")
            return
        self._heard_at[msg["n"]] = self._monotonic()
        self._missed.pop(msg["n"], None)
        if before == "quiet":
            logger.info("mesh: %s: reachable again", msg["n"])
        elif before == "new":
            logger.info("mesh: first heartbeat from %s", msg["n"])

    def _alert(self, msg: dict, packet: Packet, now: int) -> bytes | None:
        new = self.store.add_event(
            msg, packet, now=now, stale_after_s=self.cfg.ttl_s + _STALE_GRACE_S
        )
        # Stored and committed from here on; only now may it be confirmed.
        if new:
            logger.info(
                "mesh: stored alert %d from %s: %s %s", msg["e"], msg["n"], msg["rt"], msg["s"]
            )
        key = tuple(msg[k] for k in ("n", "b", "e", "t", "rt", "s"))
        at = self._monotonic()
        self._acked_at = {k: v for k, v in self._acked_at.items() if at - v < REACK_SECONDS}
        if key in self._acked_at:
            self._drop("repeat, confirmed moments ago")
            return None
        self._acked_at[key] = at
        return encode_ack(
            node=msg["n"], install_id=msg["b"], e=msg["e"], key=self.keys[msg["n"]]
        )

    def push_pending(self) -> None:
        """Record the last push if it has finished, then start the next one owed.

        One at a time, each on its own thread: a slow push must not delay a
        confirmation. A crash between sending and recording repeats that push,
        because a second notice is better than none.
        """
        if self._push_thread is not None and self._push_thread.is_alive():
            return
        if self._monotonic() < self._next_push:
            return
        push = self._push
        if push is not None:
            if self._push_ok:
                self.store.mark_pushed(push)
                self._push = None
            else:
                self._push_failed(push)
                return
        push = self.store.next_push()
        if push is None:
            return
        self._push, self._push_ok = push, False
        self._push_thread = threading.Thread(
            target=self._send_push, args=(push,), name="mesh-notify", daemon=True
        )
        self._push_thread.start()

    def finish_pushes(self, seconds: float) -> None:
        """Send and record what is owed, before the process ends over a stuck radio.

        A radio that stays stuck ends the service again soon after each start.
        Without this, each start would push the first alert again, end before
        recording it, and never reach the second.
        """
        end = time.monotonic() + seconds
        try:
            while time.monotonic() < end:
                self.push_pending()
                if self._push is None:  # nothing owed, or the last one failed
                    return
                self._push_thread.join(max(0.0, end - time.monotonic()))
        except sqlite3.Error as exc:
            logger.error("mesh: could not record a notification: %s", exc)

    def _push_failed(self, push: Push) -> None:
        self._next_push = self._monotonic() + PUSH_RETRY_SECONDS
        # A node's notice is never given up: its next state replaces it.
        too_old = self._clock() - push.received_ts > PUSH_GIVE_UP_SECONDS
        if push.event_id is not None and too_old:
            logger.error("mesh: gave up on a notification: %s", push.text)
            self.store.mark_pushed(push)
        else:
            logger.warning("mesh: notification not sent, will try again: %s", push.text)
        self._push = None

    def _send_push(self, push: Push) -> None:
        text = push.text
        if push.event_id is not None and self._clock() - push.received_ts > _PUSH_LATE_S:
            text += f" (received {_utc(push.received_ts)})"
        try:
            self._push_ok = self.notifier.send(push.severity, "Lynceus mesh", text)
        except Exception:  # noqa: BLE001 - counted as not sent, and tried again
            logger.exception("mesh: notification failed")

    def _silent_for(self, node: str) -> float:
        """Seconds of listening without a heartbeat from ``node``. Only while listening."""
        since = max(self._heard_at.get(node, self._listening_since), self._listening_since)
        return self._missed.get(node, 0) + self._monotonic() - since

    def _stop_listening(self) -> None:
        """The radio is gone. Keep what the time so far proves about each node.

        A third of the silence time is a little more than one interval, so a
        stretch that long held a heartbeat, as long as ``hb_interval_s`` is at
        least 6 times ``ack_timeout_s``: a heartbeat waits while the outpost
        waits for a confirmation. Only whole thirds are kept: a
        shorter rest proves nothing, and counting it could blame a node for
        heartbeats sent while the radio was out.
        """
        if self._listening_since is None:
            return
        third = QUIET_AFTER_INTERVALS * self.cfg.hb_interval_s / 3
        for node in self.keys:
            self._missed[node] = self._silent_for(node) // third * third
        self._listening_since = None

    def check_quiet(self) -> None:
        # A collector that was off, or whose own radio was out, heard nobody.
        # That is not the nodes' silence: only time spent listening counts.
        if self._listening_since is None:
            return
        silence = QUIET_AFTER_INTERVALS * self.cfg.hb_interval_s
        listed = {row["node"]: row["state"] for row in self.store.nodes()}
        for node in sorted(listed.keys() | self.keys.keys()):
            if self._silent_for(node) <= silence:
                continue
            if listed.get(node) == "ok":
                self.store.mark_quiet(node)
                logger.warning("mesh: %s: no heartbeat for %d minutes", node, silence // 60)
            elif node not in listed and self.store.add_never_heard(node):
                logger.warning(
                    "mesh: %s: no heartbeat has arrived yet, after listening for %d minutes",
                    node, silence // 60,
                )

    def step(self) -> None:
        try:
            self.push_pending()
        except sqlite3.Error as exc:
            logger.error("mesh: could not record a notification: %s", exc)
            self._next_push = self._monotonic() + PUSH_RETRY_SECONDS
        radio = self.link.get()
        if radio is None:
            self._stop_listening()
            self.stop.wait(1.0)
            return
        if self._listening_since is None:
            self._listening_since = self._monotonic()
        self.check_quiet()
        try:
            packet = radio.inbox.get(timeout=1.0)
        except queue.Empty:
            return
        try:
            ack = self.handle(packet)
        except sqlite3.Error as exc:
            # Not confirmed, so the outpost sends it again.
            logger.error("mesh: could not store an alert: %s", exc)
            return
        if ack is None:
            return
        try:
            radio.send(ack, packet.from_num)
        except RadioStuck:
            raise
        except Exception as exc:  # noqa: BLE001 - serial and library errors alike
            self.link.drop(f"sending failed: {exc}")

    def run(self) -> None:
        while not self.stop.is_set():
            self.step()


def load_keys(keys_dir: str | Path) -> dict[str, bytes]:
    """``<node_id>.key`` files in ``keys_dir``. Raises if there are none or one is unsafe."""
    from ..cli.mesh_keygen import load_key

    keys = {}
    for path in sorted(Path(keys_dir).glob("*.key")):
        if not NODE_ID_RE.fullmatch(path.stem):
            raise ValueError(f"{path} is not named <node_id>.key")
        keys[path.stem] = load_key(path)
    if not keys:
        raise ValueError(f"no <node_id>.key files in {keys_dir}")
    return keys


def _utc(ts: int) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%SZ")
    except (ValueError, OverflowError, OSError):  # an alert's own time is any number
        return f"{ts} (not a valid time)"


def print_list(store: Store, *, since: int) -> None:
    nodes = store.nodes()
    print("Nodes" if nodes else "Nodes: none heard yet")
    for n in nodes:
        if not n["last_hb_ts"]:
            print(f"  {n['node']}: never heard, no heartbeat has arrived")
            continue
        state = "ok" if n["state"] == "ok" else "unknown / unreachable"
        print(
            f"  {n['node']}: {state}, last heartbeat {_utc(n['last_hb_ts'])}, "
            f"{n['queued']} waiting to send, {n['expired']} given up on"
        )
    events = store.events(since=since)
    print("Alerts, newest first (up to 50)" if events else "Alerts: none")
    for e in events:
        notes = [
            text
            for show, text in (
                (e["tq"] != "ntp", "time unverified"),
                (e["ooo"], "out of order"),
                (e["stale"], "arrived late"),
            )
            if show
        ]
        print(
            f"  {_utc(e['t'])}  {e['node']}  {e['rt']}  {e['s']}"
            + (f"  ({', '.join(notes)})" if notes else "")
        )


def _date(text: str) -> int:
    try:
        return int(datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=UTC).timestamp())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{text!r} is not a date like 2026-12-21") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description=(
            "Receive alerts from Lynceus outposts over a Meshtastic LoRa radio. "
            "Transmits confirmations."
        ),
    )
    parser.add_argument("--config", required=True, help="path to lynceus.yaml")
    parser.add_argument("--list", action="store_true", help="print nodes and alerts, then exit")
    parser.add_argument(
        "--since", type=_date, default=0, metavar="YYYY-MM-DD",
        help="with --list: only alerts received from this day on, UTC",
    )
    args = parser.parse_args(argv)
    config = load_mesh_config(PROG, args.config)
    if config is None:
        return 2
    mesh = config.mesh
    if args.list:
        if not Path(mesh.collector.db_path).exists():
            print(f"{PROG}: nothing received yet ({mesh.collector.db_path} does not exist)")
            return 0
        store = Store(mesh.collector.db_path)
        try:
            print_list(store, since=args.since)
        finally:
            store.close()
        return 0
    set_up_logging(config)
    if not mesh.port or not mesh.collector.allowed_nodes:
        print(
            f"{PROG}: set mesh.port and mesh.collector.allowed_nodes in {args.config}",
            file=sys.stderr,
        )
        return 2
    if mesh_libraries_missing():
        print(f"{PROG}: {INSTALL_HINT}", file=sys.stderr)
        return 2
    try:
        keys = load_keys(mesh.collector.keys_dir)
    except (OSError, ValueError) as exc:
        print(f"{PROG}: cannot use the node keys: {exc}", file=sys.stderr)
        return 2
    stop = stop_on_signals()
    link = RadioLink(lambda: MeshtasticRadio(mesh.port))
    store = Store(mesh.collector.db_path)
    collector = Collector(store, mesh, keys, link, notifier=build_notifier(config), stop=stop)
    try:
        collector.run()
    except RadioStuck as exc:
        collector.finish_pushes(_FINISH_PUSHES_S)
        store.close()
        exit_stuck(exc)
    finally:
        link.close()
        store.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
