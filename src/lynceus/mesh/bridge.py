"""``lynceus-mesh-bridge``: send queued alerts over LoRa until the collector confirms.

The daemon queues alerts (migration 030's trigger) and never waits for this
process. One alert is on air at a time, and only the collector's signed
confirmation, sent after it has stored the alert, marks it delivered. The
radio's own acknowledgement proves less and is ignored.
"""

from __future__ import annotations

import argparse
import logging
import queue
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable

from ..config import Config, MeshConfig, load_config
from ..db import Database
from .payload import (
    ARGUS_ID_RE,
    SYNTHETIC_ARGUS_ID_RE,
    PayloadError,
    decode,
    encode_alert,
    encode_heartbeat,
)
from .radio import MeshtasticRadio, Radio, RadioLink, RadioStuck, exit_stuck

logger = logging.getLogger(__name__)

PROG = "lynceus-mesh-bridge"
INSTALL_HINT = "the mesh extra is not installed. Run: pip install 'lynceus-warden[mesh]'"
_STATE_HB_COUNTER = "mesh_hb_q"
_IDLE_SECONDS = 2.0
_CLOCK_RECHECK_SECONDS = 3600


def clock_quality() -> str:
    """``"ntp"`` when systemd says the clock is synchronised, else ``"unk"``."""
    try:
        out = subprocess.run(
            ["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
            capture_output=True, text=True, timeout=10, check=False,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return "unk"
    return "ntp" if out.strip() == "yes" else "unk"


class Bridge:
    def __init__(
        self,
        db: Database,
        cfg: MeshConfig,
        key: bytes,
        link: RadioLink,
        *,
        stop: threading.Event | None = None,
        clock: Callable[[], float] = time.time,
        monotonic: Callable[[], float] = time.monotonic,
        quality: Callable[[], str] = clock_quality,
    ) -> None:
        self.db, self.cfg, self.key, self.link = db, cfg, key, link
        self.stop = stop or threading.Event()
        self._clock, self._monotonic, self._quality = clock, monotonic, quality
        self._install_id = db.get_mesh_install_id()
        self._next_hb = monotonic()
        self._tq = "unk"
        self._next_quality_check = monotonic()
        #: Outbox row id to when this process first saw it waiting, on the monotonic clock.
        self._trying_since: dict[int, float] = {}

    def step(self) -> bool:
        """One turn: a heartbeat if due, then at most one alert. False when idle."""
        # Every waiting alert, not only the next one: in a backlog each would
        # otherwise start its time limit only after those before it had ended.
        for outbox_id in self.db.pending_mesh_outbox_ids():
            self._trying_since.setdefault(outbox_id, self._monotonic())
        radio = self.link.get()
        if radio is None:
            return False
        if self._monotonic() >= self._next_hb and not self._heartbeat(radio):
            return False
        row = self.db.next_mesh_outbox_row(
            now_ts=int(self._clock()), ack_timeout_s=self.cfg.ack_timeout_s
        )
        if row is None:
            return False
        self._deliver(radio, row)
        return True

    def run(self) -> None:
        while not self.stop.is_set():
            if not self.step():
                self.stop.wait(_IDLE_SECONDS)

    def _import_run_id(self) -> int | None:
        run = self.db.get_latest_import_run()
        return None if run is None else run["id"]

    def _send(self, radio: Radio, data: bytes) -> bool:
        try:
            radio.send(data, self.cfg.dest_node)
        except RadioStuck:
            raise
        except Exception as exc:  # noqa: BLE001 - serial and library errors alike
            self.link.drop(f"sending failed: {exc}")
            return False
        return True

    def _heartbeat(self, radio: Radio) -> bool:
        now = int(self._clock())
        # The collector takes only a counter higher than the last, so it must
        # keep rising across restarts and when the clock steps back.
        try:
            last = int(self.db.get_state(_STATE_HB_COUNTER) or 0)
        except ValueError:
            last = 0
        q = max(last + 1, now)
        counts = self.db.mesh_outbox_counts()
        data = encode_heartbeat(
            node=self.cfg.node_id,
            install_id=self._install_id,
            q=q,
            t=now,
            oq=counts["queued"] + counts["sent"],
            ox=counts["expired"],
            ir=self._import_run_id(),
            key=self.key,
        )
        self.db.set_state(_STATE_HB_COUNTER, str(q))
        if not self._send(radio, data):
            return False
        self._next_hb = self._monotonic() + self.cfg.hb_interval_s
        return True

    def _encode(self, row: dict) -> bytes | None:
        """The signed alert, or None when it can never be sent."""
        fields = self.db.get_mesh_alert_fields(row["alert_id"])
        if fields is None:
            logger.error("mesh: alert %d is gone; not sent", row["alert_id"])
            return None
        a = fields["a"]
        if a is not None and not (
            isinstance(a, str) and (ARGUS_ID_RE.fullmatch(a) or SYNTHETIC_ARGUS_ID_RE.fullmatch(a))
        ):
            logger.warning("mesh: alert %d sent without its Argus id: bad form", row["alert_id"])
            fields["a"] = None
        if self._monotonic() >= self._next_quality_check:
            self._tq = self._quality()
            self._next_quality_check = self._monotonic() + _CLOCK_RECHECK_SECONDS
        try:
            return encode_alert(
                node=self.cfg.node_id,
                install_id=self._install_id,
                fields=fields,
                tq=self._tq,
                ir=self._import_run_id(),
                key=self.key,
            )
        except (ValueError, PayloadError) as exc:
            logger.error("mesh: alert %d cannot be sent: %s", row["alert_id"], exc)
            return None

    def _deliver(self, radio: Radio, row: dict) -> None:
        now = int(self._clock())
        # Every alert gets one try whatever its age: a Pi that boots with the
        # wrong date stamps alerts that look days old once the clock is set.
        # Both clocks: the wall clock can jump, and then the alert's age says
        # nothing about how long it has been tried. A restart starts this count
        # again; max_attempts still ends it.
        tried_for = self._monotonic() - self._trying_since.setdefault(row["id"], self._monotonic())
        too_old = (
            row["attempts"] > 0
            and now - row["created_ts"] > self.cfg.ttl_s
            and tried_for > self.cfg.ttl_s
        )
        if too_old or row["attempts"] >= self.cfg.max_attempts:
            self._expire(row, f"not confirmed after {row['attempts']} tries")
            return
        data = self._encode(row)
        if data is None:
            self._expire(row, "it cannot be sent")
            return
        if not self._send(radio, data):
            return  # still queued: an unplugged radio does not use up a try
        self.db.mark_mesh_outbox_sent(row["id"], now_ts=now)
        if self._wait_for_ack(radio, row["alert_id"]):
            self.db.mark_mesh_outbox_acked(row["alert_id"], now_ts=int(self._clock()))
            del self._trying_since[row["id"]]
            logger.info("mesh: alert %d delivered", row["alert_id"])

    def _expire(self, row: dict, why: str) -> None:
        self._trying_since.pop(row["id"], None)
        self.db.mark_mesh_outbox_expired(row["id"], now_ts=int(self._clock()))
        logger.warning("mesh: gave up on alert %d: %s", row["alert_id"], why)

    def _wait_for_ack(self, radio: Radio, alert_id: int) -> bool:
        deadline = self._monotonic() + self.cfg.ack_timeout_s
        while not self.stop.is_set() and not radio.lost:
            left = deadline - self._monotonic()
            if left <= 0:
                return False
            try:
                packet = radio.inbox.get(timeout=min(left, 1.0))
            except queue.Empty:
                continue
            if self._is_ack(packet, alert_id):
                return True
        return False

    def _is_ack(self, packet, alert_id: int) -> bool:
        if packet.from_num != self.cfg.dest_node or not packet.pki:
            return False
        try:
            ack = decode(
                packet.data,
                key_for_node=lambda n: self.key if n == self.cfg.node_id else None,
                kinds=frozenset({"ack"}),
            )
        except PayloadError as exc:
            logger.warning("mesh: ignored a bad confirmation: %s", type(exc).__name__)
            return False
        return ack["b"] == self._install_id and ack["e"] == alert_id


def load_mesh_config(prog: str, path: str) -> Config | None:
    """The config, or None after printing one line about what is wrong with it."""
    try:
        return load_config(path)
    except Exception as exc:  # noqa: BLE001 - yaml, OS and validation errors alike
        print(f"{prog}: cannot load {path}: {exc}", file=sys.stderr)
        return None


def set_up_logging(config: Config) -> None:
    logging.basicConfig(
        level=getattr(logging, config.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


def mesh_libraries_missing() -> bool:
    try:
        import cbor2  # noqa: F401
        import meshtastic  # noqa: F401
    except ImportError:
        return True
    return False


def stop_on_signals() -> threading.Event:
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    return stop


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Send queued alerts over a Meshtastic LoRa radio. This transmits.",
    )
    parser.add_argument("--config", required=True, help="path to lynceus.yaml")
    args = parser.parse_args(argv)
    config = load_mesh_config(PROG, args.config)
    if config is None:
        return 2
    set_up_logging(config)
    if not config.mesh.enabled:
        print(f"{PROG}: mesh.enabled is false in {args.config}; nothing to do", file=sys.stderr)
        return 2
    if mesh_libraries_missing():
        print(f"{PROG}: {INSTALL_HINT}", file=sys.stderr)
        return 2
    from ..cli.mesh_keygen import load_key

    try:
        key = load_key(config.mesh.key_path)
    except (OSError, ValueError) as exc:
        print(
            f"{PROG}: cannot use the key: {exc}. Create one with: "
            f"sudo lynceus-mesh-keygen {config.mesh.node_id} --out {config.mesh.key_path}",
            file=sys.stderr,
        )
        return 2
    stop = stop_on_signals()
    link = RadioLink(lambda: MeshtasticRadio(config.mesh.port))
    db = Database(config.db_path)
    try:
        Bridge(db, config.mesh, key, link, stop=stop).run()
    except RadioStuck as exc:
        db.close()
        exit_stuck(exc)
    finally:
        link.close()
        db.close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
