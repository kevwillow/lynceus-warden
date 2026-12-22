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
from datetime import UTC, datetime
from pathlib import Path

from ..config import MeshConfig
from ..notify import Notifier, NullNotifier, build_notifier
from .bridge import INSTALL_HINT, load_mesh_config, mesh_libraries_missing, stop_on_signals
from .payload import NODE_ID_RE, BadSignature, PayloadError, decode, encode_ack
from .radio import MeshtasticRadio, Packet, RadioLink

logger = logging.getLogger(__name__)

PROG = "lynceus-mesh-collector"
QUIET_AFTER_INTERVALS = 3
#: A repeat inside this many seconds is not confirmed again, so replayed
#: packets cannot keep this radio transmitting. Outposts wait longer than this.
REACK_SECONDS = 20
_STALE_GRACE_S = 3600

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
    UNIQUE (node, b, e)
);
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
    expired INTEGER NOT NULL
);
"""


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
        """Store an alert. False when it was already here."""
        key = (msg["n"], msg["b"])
        with self._events_db:
            newest = self._events_db.execute(
                "SELECT MAX(e) FROM mesh_events WHERE node = ? AND b = ?", key
            ).fetchone()[0]
            cur = self._events_db.execute(
                "INSERT OR IGNORE INTO mesh_events (node, b, e, t, tq, rt, s, a, ir,"
                " received_ts, snr, rssi, from_num, ooo, stale)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    *key, msg["e"], msg["t"], msg["tq"], msg["rt"], msg["s"],
                    msg.get("a"), msg.get("ir"), now, packet.snr, packet.rssi, packet.from_num,
                    int(newest is not None and msg["e"] < newest),
                    int(now - msg["t"] > stale_after_s),
                ),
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
                "SELECT state FROM mesh_nodes WHERE node = ?", (msg["n"],)
            ).fetchone()
            self._events_db.execute(
                "INSERT INTO mesh_nodes (node, last_hb_ts, state, queued, expired)"
                " VALUES (?, ?, 'ok', ?, ?) ON CONFLICT (node) DO UPDATE SET"
                " last_hb_ts = excluded.last_hb_ts, state = 'ok',"
                " queued = excluded.queued, expired = excluded.expired",
                (msg["n"], now, msg["oq"], msg["ox"]),
            )
        return "new" if row is None else row["state"]

    def mark_quiet(self, *, before_ts: int) -> list[str]:
        """Flip nodes last heard before ``before_ts`` to quiet; return those that changed."""
        with self._events_db:
            rows = self._events_db.execute(
                "UPDATE mesh_nodes SET state = 'quiet' WHERE state = 'ok' AND last_hb_ts < ?"
                " RETURNING node",
                (before_ts,),
            ).fetchall()
        return sorted(r["node"] for r in rows)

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
        elif before == "quiet":
            self._tell("low", f"{msg['n']}: reachable again")
        elif before == "new":
            logger.info("mesh: first heartbeat from %s", msg["n"])

    def _alert(self, msg: dict, packet: Packet, now: int) -> bytes | None:
        new = self.store.add_event(
            msg, packet, now=now, stale_after_s=self.cfg.ttl_s + _STALE_GRACE_S
        )
        # Stored and committed from here on; only now may it be confirmed.
        if new:
            logger.info("mesh: stored alert %d from %s", msg["e"], msg["n"])
            if msg["rt"] != "test":
                self._tell(msg["s"], f"{msg['n']}: {msg['rt']} {msg['s']}")
        key, at = (msg["n"], msg["b"], msg["e"]), self._monotonic()
        self._acked_at = {k: v for k, v in self._acked_at.items() if at - v < REACK_SECONDS}
        if key in self._acked_at:
            self._drop("repeat, confirmed moments ago")
            return None
        self._acked_at[key] = at
        return encode_ack(
            node=msg["n"], install_id=msg["b"], e=msg["e"], key=self.keys[msg["n"]]
        )

    def _tell(self, severity: str, text: str) -> None:
        """Log and push. On its own thread: a slow push must not delay a confirmation."""
        logger.info("mesh: %s", text)
        if isinstance(self.notifier, NullNotifier):
            return

        def push() -> None:
            try:
                self.notifier.send(severity, "Lynceus mesh", text)
            except Exception:  # noqa: BLE001 - the event is stored; a push is extra
                logger.exception("mesh: notification failed")

        threading.Thread(target=push, name="mesh-notify", daemon=True).start()

    def check_quiet(self) -> None:
        silence = QUIET_AFTER_INTERVALS * self.cfg.hb_interval_s
        # A collector that was off, or whose own radio was out, heard nobody.
        # That is not the nodes' silence: it has to have listened this long.
        if self._listening_since is None or self._monotonic() - self._listening_since < silence:
            return
        for node in self.store.mark_quiet(before_ts=int(self._clock()) - silence):
            self._tell(
                "med",
                f"{node}: unknown / unreachable, no heartbeat for {silence // 60} minutes. "
                "This does not mean nothing was detected there.",
            )

    def step(self) -> None:
        radio = self.link.get()
        if radio is None:
            self._listening_since = None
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
    return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%d %H:%M:%SZ")


def print_list(store: Store, *, since: int) -> None:
    nodes = store.nodes()
    print("Nodes" if nodes else "Nodes: none heard yet")
    for n in nodes:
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
    logging.basicConfig(
        level=getattr(logging, config.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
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
    try:
        Collector(store, mesh, keys, link, notifier=build_notifier(config), stop=stop).run()
    finally:
        link.close()
        store.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
