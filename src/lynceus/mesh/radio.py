"""The Meshtastic radio, behind the few calls the bridge and collector need.

The only module that imports ``meshtastic``, and only when a radio is opened,
so the daemon and the web UI never load it.
"""

from __future__ import annotations

import logging
import queue
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Protocol

logger = logging.getLogger(__name__)

REOPEN_SECONDS = 30
_OPEN_TIMEOUT_S = 60
#: Packets waiting to be handled. Beyond this new ones are dropped: an outpost
#: retries, and a flood must not fill the memory.
_INBOX_MAX = 200
#: The firmware's public default key, less its last byte, which the numbered
#: public keys change.
_PUBLIC_KEY_START = bytes.fromhex("d4f1bb3a20290759f0bcffabcf4e69")


@dataclass(frozen=True)
class Packet:
    """One received private-app packet, before anything in it is trusted."""

    data: bytes
    from_num: int
    pki: bool
    snr: float | None = None
    rssi: int | None = None


class Radio(Protocol):
    inbox: queue.Queue[Packet]

    @property
    def lost(self) -> bool: ...
    def send(self, data: bytes, dest: int) -> None: ...
    def close(self) -> None: ...


class MeshtasticRadio:
    """A radio on a serial port. Direct, PKC-encrypted messages on channel 0 only."""

    def __init__(self, port: str) -> None:
        from meshtastic.serial_interface import SerialInterface
        from pubsub import pub

        self.inbox: queue.Queue[Packet] = queue.Queue(maxsize=_INBOX_MAX)
        self._lost = False
        self._iface = None
        # pubsub holds weak references; bound methods live as long as self does.
        pub.subscribe(self._on_receive, "meshtastic.receive")
        pub.subscribe(self._on_lost, "meshtastic.connection.lost")
        try:
            self._iface = SerialInterface(devPath=port, timeout=_OPEN_TIMEOUT_S)
        except SystemExit as exc:  # the library exits the process on some errors
            self.close()
            raise OSError(f"the radio library gave up on {port}") from exc
        except BaseException:
            self.close()
            raise

    @property
    def lost(self) -> bool:
        return self._lost

    def _on_lost(self, interface=None) -> None:
        if self._iface is None or interface is self._iface:
            self._lost = True

    def _on_receive(self, packet, interface=None) -> None:
        if self._iface is not None and interface is not self._iface:
            return
        decoded = packet.get("decoded") or {}
        data = decoded.get("payload")
        if decoded.get("portnum") != "PRIVATE_APP" or not isinstance(data, bytes):
            return
        try:
            self.inbox.put_nowait(
                Packet(
                    data=data,
                    from_num=int(packet.get("from") or 0),
                    pki=packet.get("pkiEncrypted") is True,
                    snr=packet.get("rxSnr"),
                    rssi=packet.get("rxRssi"),
                )
            )
        except queue.Full:
            logger.warning("mesh: too many packets waiting; one dropped")

    def send(self, data: bytes, dest: int) -> None:
        self._iface.sendData(
            data, destinationId=dest, wantAck=True, channelIndex=0, pkiEncrypted=True
        )

    def close(self) -> None:
        from pubsub import pub

        for listener, topic in (
            (self._on_receive, "meshtastic.receive"),
            (self._on_lost, "meshtastic.connection.lost"),
        ):
            try:
                pub.unsubscribe(listener, topic)
            except Exception:  # noqa: BLE001 - never subscribed, or already gone
                pass
        iface, self._iface, self._lost = self._iface, None, True
        if iface is not None:
            try:
                iface.close()
            except Exception as exc:  # noqa: BLE001 - an unplugged port fails to close
                logger.debug("mesh: closing the radio failed: %s", exc)


@dataclass(frozen=True)
class RadioFacts:
    """What a connected radio says about itself. Holds no key."""

    node_num: int
    firmware: str
    region_set: bool
    private_channel: bool
    known_keys: frozenset[int]


@contextmanager
def open_radio(port: str) -> Iterator:
    """The library's own interface to the radio on ``port``, closed afterwards."""
    from meshtastic.serial_interface import SerialInterface

    try:
        iface = SerialInterface(devPath=port, timeout=_OPEN_TIMEOUT_S)
    except SystemExit as exc:  # the library exits the process on some errors
        raise OSError(f"the radio library gave up on {port}") from exc
    try:
        yield iface
    finally:
        iface.close()


def inspect_radio(port: str) -> RadioFacts:
    """Read the settings of the radio on ``port``. Changes nothing."""
    with open_radio(port) as iface:
        return radio_facts(iface)


def is_private_key(psk: bytes) -> bool:
    """False for no key, and for the firmware's public ones in short or full form."""
    return len(psk) >= 16 and not psk.startswith(_PUBLIC_KEY_START)


def radio_facts(iface) -> RadioFacts:
    node = iface.localNode
    channels = node.channels or []
    psk = channels[0].settings.psk if channels else b""
    return RadioFacts(
        node_num=int(iface.myInfo.my_node_num),
        firmware=getattr(iface.metadata, "firmware_version", "") or "",
        region_set=bool(node.localConfig.lora.region),
        private_channel=is_private_key(psk),
        known_keys=frozenset(
            num
            for num, info in (iface.nodesByNum or {}).items()
            if (info.get("user") or {}).get("publicKey")
        ),
    )


class RadioLink:
    """Keeps one radio open. Retries every 30 seconds and logs once per outage."""

    def __init__(
        self, open_radio: Callable[[], Radio], *, monotonic: Callable[[], float] = time.monotonic
    ) -> None:
        self._open_radio = open_radio
        self._monotonic = monotonic
        self._radio: Radio | None = None
        self._next_try = 0.0
        self._down = False

    def get(self) -> Radio | None:
        if self._radio is not None:
            if not self._radio.lost:
                return self._radio
            self.drop("the connection was lost")
        if self._down and self._monotonic() < self._next_try:
            return None
        try:
            self._radio = self._open_radio()
        except ImportError:
            raise  # no library: retrying cannot help
        except Exception as exc:  # noqa: BLE001 - serial, library and OS errors alike
            self._mark_down(str(exc) or type(exc).__name__)
            return None
        logger.info("mesh: radio %s", "is back" if self._down else "connected")
        self._down = False
        return self._radio

    def _mark_down(self, reason: str) -> None:
        if not self._down:
            logger.warning(
                "mesh: radio unavailable (%s); trying again every %ds", reason, REOPEN_SECONDS
            )
        self._down = True
        self._next_try = self._monotonic() + REOPEN_SECONDS

    def drop(self, reason: str) -> None:
        radio, self._radio = self._radio, None
        if radio is not None:
            radio.close()
        self._mark_down(reason)

    def close(self) -> None:
        radio, self._radio = self._radio, None
        if radio is not None:
            radio.close()
