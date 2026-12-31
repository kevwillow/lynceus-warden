"""Passive BLE capture bridge — tick-model core + standalone smoke runner.

Promotes the rig-validated passive-scan recipe and DeviceObservation
construction from ``scripts/spike_ble_bridge.py`` into a dependency-injected
core that reuses ``poller.process_observation`` instead of the spike's direct
``evaluate`` -> ``add_alert`` path. A per-MAC dedup buffer is flushed on its own
tick interval; each buffered MAC becomes ONE BLE observation run through the
shared pipeline.

This increment is deliberately NOT wired into the Poller and enables no rule or
curation of its own — it passes whatever ruleset/allowlist it is handed straight
through. The bridge owns its OWN ``Database`` on ``config.db_path`` (the WAL
second-writer pattern); it never shares the Poller's connection or mutates
Poller-owned state.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import shutil
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from .. import paths
from ..allowlist import Allowlist
from ..ble_bridge_checks import bridge_source_name
from ..ble_continuity import classify_manufacturer_data, stronger_class
from ..ble_odid import decode_service_data
from ..config import load_config
from ..db import Database
from ..kismet import DeviceObservation, normalize_mac, normalize_uuid
from ..notify import Notifier, NullNotifier, build_notifier
from ..poller import STATE_KEY_BLE_BRIDGE_SCAN_TS, ClockAnchor, process_observation
from ..rules import Ruleset, load_ruleset, load_runtime_severity_overrides

logger = logging.getLogger(__name__)

# bleak is rig-only; absent on the dev box. Guarded so the module stays
# importable (unit tests mock the pipeline; the scan path is never exercised
# off-rig). Mirrors scripts/spike_ble_bridge.py:74-84.
try:
    from bleak import BleakScanner

    try:
        from bleak.args.bluez import BlueZScannerArgs, OrPattern
    except ImportError:  # older bleak module layout fallback
        from bleak.backends.bluezdbus.advertisement_monitor import OrPattern
        from bleak.backends.bluezdbus.scanner import BlueZScannerArgs
    _BLEAK_IMPORT_ERROR: str | None = None
except Exception as _exc:  # pragma: no cover - rig-only path
    _BLEAK_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"

# Passive AdvertisementMonitor recipe promoted from the spike
# (scripts/spike_ble_bridge.py:97-103): BlueZ needs a non-empty or_patterns set
# and drops the monitor above ~7 patterns; the Flags working set is the Flags AD
# type (0x01) with each of these single content bytes.
_FLAGS_AD_TYPE = 0x01
# 0x00 was dropped from this tuple to make room for the ODID pattern below.
# The measurement that justified it is in _or_pattern_specs.
_FLAGS_CONTENT_BYTES = (0x06, 0x1A, 0x02, 0x04, 0x05)

# Service Data - 16-bit UUID. ASTM F3411 Remote ID rides here and nowhere else:
# 0xFFFA little-endian (ASTM International) followed by AD application code
# 0x0D (Open Drone ID). See ble_odid for the full wire layout and provenance.
_SERVICE_DATA_AD_TYPE = 0x16
_ODID_PATTERN_CONTENT = b"\xfa\xff\x0d"

# Apple manufacturer-specific data (AD type 0xFF), company id 0x004C in wire
# order. Apple Continuity adverts are non-connectable and carry NO Flags AD
# element, so the Flags set alone matches none of them.
_MFR_DATA_AD_TYPE = 0xFF
_APPLE_COMPANY_BYTES = b"\x4c\x00"


def _or_pattern_specs() -> tuple[tuple[int, int, bytes], ...]:
    """``(start_position, ad_type, content)`` triples for the BlueZ monitor.

    The Apple manufacturer pattern is REQUIRED, not an optimization: on-rig A/B
    on 2026-08-01 over matched 20s windows gave Flags-only 0 devices / 0 frames
    both rounds, versus 7 devices / 61 frames and 5 devices / 5 frames with it.
    Without it the monitor never fires for Continuity and ble_continuity decodes
    nothing — the bridge runs clean and logs no error while capturing zero.

    The ODID pattern is REQUIRED for the same class of reason: an ASTM F3411
    legacy advert is ONE service-data element filling all 31 bytes of the legacy
    payload, so it carries no Flags element and no manufacturer data and matches
    nothing else here. Without it the whole ble_odid decoder is dead code.

    ⛔ SEVEN IS A HARD CEILING, and it is the COUNT that matters, not which
    patterns. Measured on-rig 2026-08-03 on hci1 over matched 20s windows
    (internal/tools/measure_ble_patterns.py), four arms:

        A shipped                7 patterns, no ODID   14 devices / 81 frames
        B shipped + ODID         8 patterns, ODID       0 devices /  0 frames
        C ODID swapped for 0x00  7 patterns, ODID      15 devices / 80 frames
        D extra Flags 0x07       8 patterns, no ODID    0 devices /  0 frames

    D is the decisive arm: eight patterns collapse to zero with no ODID
    involved, so BlueZ has no objection to a service-data pattern — it objects
    to the eighth entry. C is this configuration and cost nothing measurable.
    Flags 0x00 was the byte traded away; over those windows its removal was not
    detectable, though 40s of one room is not proof it never matters.

    Apple still leads the tuple, and ODID trails it, because that is the exact
    ordering arm C measured. Adding an eighth pattern gives you a bridge that
    captures NOTHING and logs no error.
    """
    return (
        ((0, _MFR_DATA_AD_TYPE, _APPLE_COMPANY_BYTES),)
        + tuple((0, _FLAGS_AD_TYPE, bytes([b])) for b in _FLAGS_CONTENT_BYTES)
        + ((0, _SERVICE_DATA_AD_TYPE, _ODID_PATTERN_CONTENT),)
    )


def _canonical_db_paths() -> tuple[str, ...]:
    """Canonical DB locations a smoke run must never write to.

    The bridge WRITES devices/sightings, so the standalone runner refuses to
    open a real database. This used to be one hardcoded developer home path,
    which shipped in the wheel and protected exactly one machine while naming
    its owner in every install. Resolving the canonical paths instead
    guards every install of either scope, on whatever host is running it.

    ``default_db_path`` raises NotImplementedError for the system scope off
    Linux, so scopes are probed independently and an unavailable one simply
    contributes nothing to the guard.
    """
    found: list[str] = []
    for scope in ("user", "system"):
        try:
            found.append(str(paths.default_db_path(scope)))
        except NotImplementedError:
            continue
    return tuple(found)


# Backoff before restarting the scan after a bleak/BlueZ failure.
_RESTART_BACKOFF_SECONDS = 5.0

# BlueZ has already discarded the AdvertisementMonitor by the time bleak asks it
# to unregister. Measured on bleak 3.0.2 / BlueZ 5.72, 2026-08-03: this fires on
# the NORMAL teardown path, on every scan stop.
_MONITOR_GONE_DBUS_ERROR = "org.bluez.Error.DoesNotExist"


def _is_monitor_already_gone(exc: BaseException) -> bool:
    """Is this the benign stop() race, as opposed to a real teardown failure?

    Matches bleak's ``BleakDBusError.dbus_error`` — the D-Bus error NAME —
    rather than searching the message text. A substring match on the rendered
    message would also swallow an exception that merely quoted the name,
    including one raised by our own code.
    """
    return getattr(exc, "dbus_error", None) == _MONITOR_GONE_DBUS_ERROR


def _derive_is_randomized(mac: str, address_type: str | None = None) -> bool:
    """Whether a BLE address is random rather than public.

    ⛔ BlueZ's ``AddressType`` ("public" or "random") decides when present.
    is_randomized feeds ``new_non_randomized_device``, which runs on bridge
    observations, and the bit guess below is wrong for about half of public
    addresses: their top two bits are just part of the OUI. Cold review
    2026-12-12.

    Without it (another backend, or BlueZ omitting the property), fall back to
    the top two bits of the most-significant octet: 0b11 (static random) and
    0b01 (resolvable private) are treated as randomized.
    """
    if address_type == "public":
        return False
    if address_type == "random":
        return True
    first_octet = int(mac[:2], 16)
    return (first_octet >> 6) in (0b11, 0b01)


def _address_type(device) -> str | None:
    """BlueZ's ``Device1.AddressType`` from a bleak device, or None."""
    details = getattr(device, "details", None)
    props = details.get("props") if isinstance(details, dict) else None
    value = props.get("AddressType") if isinstance(props, dict) else None
    return value if isinstance(value, str) else None


#: Most distinct addresses one flush window buffers. A transmitter spamming
#: random addresses grew the buffer without bound inside a window (audit
#: 2026-12-12); at a few hundred bytes an entry this is a few MB. Addresses
#: already buffered keep updating; new ones past the cap are counted and
#: reported at the flush.
MAX_BUFFERED_ADDRESSES = 10_000

#: Failed flushes, lock errors apart, before a buffered device is given up.
MAX_FLUSH_TRIES = 3

#: How long after stop() the bridge may still start a push.
STOP_SEND_GRACE_SECONDS = 3.0


@dataclass
class _BufferEntry:
    """Every advert seen for a MAC within the current flush window, merged.

    A device sends several advert types and a scan response per window, and
    each carries only part of the picture, so fields accumulate rather than
    the latest packet winning: the highest-priority Continuity class, the
    union of UUIDs and company ids, and the strongest RSSI (how close the
    device came, not where its last packet was).
    """

    first_seen: int
    last_seen: int
    rssi: int | None
    manufacturer_ids: tuple[int, ...]
    service_uuids: tuple[str, ...]
    # Derived Continuity label only — never raw payload bytes.
    device_class: str | None = None
    # Derived Remote-ID serial only, on the same terms: the ODID service-data
    # payload is decoded in ble_odid and dropped there. Never the raw bytes.
    drone_id_prefix: str | None = None
    # GAP Complete/Shortened Local Name. STICKY, like drone_id_prefix and for
    # the same reason: a device typically carries its name in the SCAN RESPONSE
    # rather than in every advertisement, so most adverts in a window decode to
    # None and clearing on those would blank the name before the flush.
    local_name: str | None = None
    # BlueZ's AddressType for this MAC ("public"/"random"), when bleak gave it.
    address_type: str | None = None
    # Flushes that failed to store this entry, lock errors apart.
    tries: int = 0


class _StopAwareNotifier(Notifier):
    """Start no send later than STOP_SEND_GRACE_SECONDS after stop().

    A slow or hanging ntfy would otherwise keep the last flush from storing the
    rest of its devices before the process exits. A send refused here reports
    failure, so the alert stays undelivered in the database, with one attempt
    used.
    """

    def __init__(self, notifier, stopped_at: Callable[[], float | None]) -> None:
        self._notifier = notifier
        self._stopped_at = stopped_at

    def send(self, severity, title, message, priority_override=None) -> bool:
        stopped_at = self._stopped_at()
        if stopped_at is not None and time.monotonic() - stopped_at >= STOP_SEND_GRACE_SECONDS:
            return False
        return self._notifier.send(severity, title, message, priority_override=priority_override)


class BleBridge:
    """Dependency-injected passive BLE bridge core.

    All collaborators are injected so the next increment can hand it the
    Poller's already-built deps (ruleset, allowlist, notifier,
    severity_overrides) unchanged. The bridge keeps a per-MAC buffer of the
    latest advert and flushes it on ``flush_interval`` through
    ``process_observation``.
    """

    def __init__(
        self,
        *,
        db: Database,
        config,
        ruleset,
        allowlist_provider: Callable[[], Allowlist],
        notifier,
        severity_overrides,
        location_id: str,
        location_label: str,
        adapter: str,
        flush_interval: float,
    ) -> None:
        self.db = db
        self.config = config
        self.ruleset = ruleset
        # Allowlist is read LIVE at each flush via this provider, so the Poller's
        # hot-reloaded allowlist (reassigned atomically on edit) reaches the
        # bridge without rebuilding it. The standalone runner passes a lambda
        # returning a fixed Allowlist. ruleset/notifier/config/severity_overrides
        # are build-once and stay fixed.
        self._allowlist_provider = allowlist_provider
        self.notifier = notifier
        self.severity_overrides = severity_overrides
        self.location_id = location_id
        self.location_label = location_label
        self.adapter = adapter
        self.flush_interval = flush_interval
        self._buffer: dict[str, _BufferEntry] = {}
        self._dropped_over_cap = 0
        # ⛔ The bridge times its own flushes off `int(time.time())` rather than
        # riding poll_once's tick, so it needs its OWN opinion of clock trust --
        # it cannot borrow the Poller's. Without this the bridge fed jumped
        # timestamps straight into the watchful-recurrence arithmetic that
        # poll_once gates, i.e. a second door into the same defect.
        #
        # ⚠️ Known consequence of it being per-object: the bridge and the Poller
        # count holds independently, so at different cadences one can re-anchor
        # to a bad clock while the other is still refusing it, and watchful
        # counting becomes dependent on which path ingested the observation. A
        # bridge constructed AFTER a jump also anchors to the already-wrong
        # clock and never notices. Sharing one anchor process-wide, or deciding
        # trust on elapsed duration rather than each consumer's call count,
        # would fix both; that is a change to the daemon's clock contract and
        # belongs with whoever owns it, not smuggled in here.
        self._clock = ClockAnchor()
        # Bridge-lived: tracks locations already ensured so process_observation
        # does not re-commit the row on every flush (it owns the dedup check).
        self._ensured_locations: set[str] = set()
        # Bridge-owned per-rule_type suppression breakdown handed to
        # process_observation. Accumulates across flushes; not surfaced in this
        # increment (no periodic summary yet).
        self._rule_type_suppression_counter: dict[str, int] = {}
        # Thread-safe stop plumbing. stop() may be called from another thread
        # (the Poller's shutdown path) before or after run() has built its event
        # loop; _stop_requested bridges that gap and run() re-checks it on entry.
        self._stop_requested = threading.Event()
        # time.monotonic() of the first stop().
        self._stopped_at: float | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._asyncio_stop: asyncio.Event | None = None

    # --- buffer + observation construction (the unit-tested seams) ---------

    def _record_advert(
        self,
        *,
        mac_raw: str,
        rssi: int | None,
        manufacturer_data,
        service_uuids,
        service_data,
        local_name=None,
        address_type: str | None = None,
    ) -> None:
        """Fold one advertisement into the per-MAC buffer (merged; see _BufferEntry)."""
        try:
            mac = normalize_mac(mac_raw)  # lowercases + validates against _MAC_RE
        except ValueError:
            return  # non-MAC address form (e.g. a macOS UUID) — skip, never buffer
        now = int(time.time())
        # Keep only the company-id keys; the advert payload bytes are not needed
        # and are dropped (privacy-lean — we never retain advertisement content).
        manufacturer_ids = tuple(manufacturer_data or ())
        uuids = tuple(service_uuids or ())
        # Raw payload bytes are read HERE and nowhere else, and only the
        # derived label is kept — see ble_continuity's module docstring.
        device_class = classify_manufacturer_data(manufacturer_data)
        # Same contract for Open Drone ID: the service-data payload is decoded
        # into a serial and the bytes are dropped inside ble_odid. ODID arrives
        # in service data, not manufacturer data, which is why this field has
        # to be plumbed at all — see ble_odid's module docstring.
        drone_id_prefix = decode_service_data(service_data)
        # ⛔ Same "non-empty string else None" contract as Kismet's
        # ``_extract_ble_name``, deliberately. The two sources feed the SAME
        # ``watchlist_ble_local_name`` rule, which matches by case-sensitive
        # equality, so any normalisation difference between them would make the
        # same device match from one source and miss from the other.
        name = local_name if isinstance(local_name, str) and local_name else None
        existing = self._buffer.get(mac)
        if existing is None and len(self._buffer) >= MAX_BUFFERED_ADDRESSES:
            self._dropped_over_cap += 1
            return
        if existing is None:
            self._buffer[mac] = _BufferEntry(
                first_seen=now,
                last_seen=now,
                rssi=rssi,
                manufacturer_ids=manufacturer_ids,
                service_uuids=uuids,
                device_class=device_class,
                drone_id_prefix=drone_id_prefix,
                local_name=name,
                address_type=address_type,
            )
        else:
            # Merge into the window's entry; preserve its first_seen.
            existing.last_seen = now
            if address_type is not None:
                existing.address_type = address_type
            if rssi is not None and (existing.rssi is None or rssi > existing.rssi):
                existing.rssi = rssi
            existing.manufacturer_ids = existing.manufacturer_ids + tuple(
                m for m in manufacturer_ids if m not in existing.manufacturer_ids
            )
            existing.service_uuids = existing.service_uuids + tuple(
                u for u in uuids if u not in existing.service_uuids
            )
            existing.device_class = stronger_class(existing.device_class, device_class)
            # STICKY, unlike every other field here. An ODID transmitter
            # rotates Basic ID / Location / System / Operator ID, and only the
            # Basic ID carries the serial — so most adverts in a window decode
            # to None. Clearing on those would blank nearly every drone before
            # the flush. A newly decoded serial still replaces the old one.
            if drone_id_prefix is not None:
                existing.drone_id_prefix = drone_id_prefix
            # STICKY for the same reason, and it is not the same reason as
            # ODID's. The name usually rides in the SCAN RESPONSE, so a device
            # that named itself once will send many later adverts with no name
            # at all. Overwriting on those would blank it before the flush and
            # the rule would see None on a device that did identify itself.
            if name is not None:
                existing.local_name = name

    @staticmethod
    def _select_manufacturer_id(manufacturer_ids) -> str | None:
        """Pick a Bluetooth SIG 16-bit Company Identifier as canonical hex.

        ``f"{cid:04x}"`` with a ``0 <= cid <= 0xffff`` guard, matching the
        ble_manufacturer_id field validator (kismet.py:19). One advert almost
        always carries a single company id; when several are present we pick the
        lowest for a deterministic choice (curation is a later increment).
        Promoted from scripts/spike_ble_bridge.py:169-172.
        """
        valid = sorted(c for c in manufacturer_ids if isinstance(c, int) and 0 <= c <= 0xFFFF)
        return f"{valid[0]:04x}" if valid else None

    @staticmethod
    def _normalize_uuids(service_uuids) -> tuple[str, ...]:
        """Lowercase + validate to full 128-bit form, dropping anything invalid."""
        out: list[str] = []
        for u in service_uuids:
            try:
                out.append(normalize_uuid(u))
            except (ValueError, TypeError):
                logger.debug("dropping invalid BLE service uuid: %r", u)
        return tuple(out)

    def _build_observation(self, mac: str, entry: _BufferEntry) -> DeviceObservation:
        """Build ONE BLE DeviceObservation for a buffered MAC.

        Construction promoted from scripts/spike_ble_bridge.py:179-189, with
        provenance (``seen_by_sources``) and service UUIDs added for the bridge.
        """
        return DeviceObservation(
            device_type="ble",  # MUST be "ble" or ble fields get blanked (kismet.py:196)
            mac=mac,
            first_seen=entry.first_seen,
            last_seen=entry.last_seen,
            rssi=entry.rssi,
            ssid=None,
            oui_vendor=None,
            is_randomized=_derive_is_randomized(mac, entry.address_type),
            ble_manufacturer_id=self._select_manufacturer_id(entry.manufacturer_ids),
            ble_service_uuids=self._normalize_uuids(entry.service_uuids),
            # ⛔ Gated on capture.ble_friendly_names, mirroring the Kismet path
            # (kismet.py: `if capture_ble_name and radio_family == "ble"`). An
            # operator who opted out must get None from BOTH sources, or the
            # opt-out means "opted out of one capture backend".
            ble_local_name=(entry.local_name if self.config.capture.ble_friendly_names else None),
            seen_by_sources=(bridge_source_name(self.adapter),),
            ble_device_class=entry.device_class,
            drone_id_prefix=entry.drone_id_prefix,
        )

    def _flush(self, now_ts: int, *, final: bool = False) -> int:
        """Drain the buffer: one process_observation call per buffered MAC.

        Returns the number of observations the pipeline took. An entry it fails
        on goes back into the buffer for the next flush, and is given up after
        MAX_FLUSH_TRIES failures. A locked database is not the entry's fault, so
        it does not count, and the rest of the window goes back untried: each try
        would wait for the lock again, and this blocks the event loop. ``final``
        is the flush at shutdown, which has no next one, so it tries every entry
        once.
        """
        if self._dropped_over_cap:
            logger.warning(
                "BLE flush window dropped %d advert(s) from addresses past the %d-address cap; "
                "something nearby may be flooding random addresses",
                self._dropped_over_cap,
                MAX_BUFFERED_ADDRESSES,
            )
            self._dropped_over_cap = 0
        if not self._buffer:
            return 0
        buffered = list(self._buffer.items())
        self._buffer = {}
        # Fresh per-flush accumulators, mirroring poll_once's per-tick pair
        # (process_observation mutates them in place). The bridge does not
        # surface these counts in this increment.
        processed = [0]
        admitted = [0]
        allowlist = self._allowlist_provider()  # LIVE read — picks up hot reloads
        # ⚠️ Exactly once per flush: is_trusted mutates hold state, so calling
        # it per-observation would burn CLOCK_JUMP_MAX_HOLDS inside one flush
        # and re-anchor to the jumped clock immediately.
        clock_trusted = self._clock.is_trusted(now_ts)
        notifier = _StopAwareNotifier(self.notifier, lambda: self._stopped_at)
        count = 0
        lost = 0
        locked = False
        for mac, entry in buffered:
            if locked:
                self._buffer[mac] = entry
                continue
            try:
                obs = self._build_observation(mac, entry)
                process_observation(
                    obs,
                    self.db,
                    self.config,
                    now_ts,
                    effective_location_id=self.location_id,
                    effective_location_label=self.location_label,
                    ensured_locations=self._ensured_locations,
                    processed_counter=processed,
                    admitted_counter=admitted,
                    ruleset=self.ruleset,
                    allowlist=allowlist,
                    notifier=notifier,
                    clock_trusted=clock_trusted,
                    severity_overrides=self.severity_overrides,
                    rule_type_suppression_counter=self._rule_type_suppression_counter,
                )
            except Exception as exc:
                logger.warning("BLE flush: process_observation failed for %s: %s", mac, exc)
                # A failed alert write is re-raised as a RuntimeError whose text
                # holds the rule name, so ask about the error under it.
                contention = Database._is_lock_contention(exc.__cause__ or exc)
                locked = not final and contention
                if not contention:
                    entry.tries += 1
                if final or entry.tries >= MAX_FLUSH_TRIES:
                    lost += 1
                else:
                    self._buffer[mac] = entry
                continue
            count += 1
        if lost:
            logger.error("BLE flush: lost %d device(s) that could not be stored", lost)
        return count

    # --- scan loop -------------------------------------------------------
    # `_make_scanner` still needs a real adapter, but `_scan_until_stop`
    # itself is driven off-rig against a fake scanner by
    # tests/test_ble_bridge_stall_detection.py — the scan-liveness stamp it
    # writes is what the poller grades the bridge on, so it cannot be a
    # path that only ever runs where nothing is watching.

    def _ensure_startup_location(self) -> None:
        """Ensure the default location once at startup.

        Uses the Database's default busy_timeout (5s, the Python sqlite3
        default). Explicit busy_timeout tuning for the WAL second-writer case is
        a hardening follow-up and intentionally NOT done here — this increment
        must not modify the shared Database class.
        """
        if self.location_id not in self._ensured_locations:
            self.db.ensure_location(self.location_id, self.location_label)
            self._ensured_locations.add(self.location_id)

    def _detection_callback(self, device, advertisement_data) -> None:
        self._record_advert(
            mac_raw=device.address,
            rssi=getattr(advertisement_data, "rssi", None),
            manufacturer_data=getattr(advertisement_data, "manufacturer_data", None) or {},
            service_uuids=tuple(getattr(advertisement_data, "service_uuids", None) or ()),
            # ODID rides in service data. Omitting this field was the reason
            # the payload never entered the program at all (measured
            # 2026-08-03); _record_advert takes it as a required argument so a
            # future caller cannot quietly drop it again.
            service_data=getattr(advertisement_data, "service_data", None),
            # ⛔ bleak exposes this as the FIRST field of AdvertisementData and
            # the bridge dropped it, so `watchlist_ble_local_name` could never
            # fire on a bridge-only deployment: `ble_local_name` stayed None on
            # every observation the bridge produced. Measured 2026-09-01 with a
            # live scan, `shadow_seen:ble_local_name` sat at 0 while BLE devices
            # were being captured. That rule's whole corpus is Flock Safety
            # device names, 12 rows and 100% actionable.
            local_name=getattr(advertisement_data, "local_name", None),
            address_type=_address_type(device),
        )

    def _make_scanner(self):  # pragma: no cover - rig-only path
        if _BLEAK_IMPORT_ERROR is not None:
            raise RuntimeError(f"bleak is not importable here: {_BLEAK_IMPORT_ERROR}")
        or_patterns = [OrPattern(*spec) for spec in _or_pattern_specs()]
        # adapter goes INSIDE BlueZScannerArgs, not as a top-level BleakScanner
        # kwarg: the top-level form is deprecated in bleak 3.x and removed in
        # 4.x (which pyproject's <4.0 pin only defers). BlueZScannerArgs carries
        # an ``adapter`` field for exactly this. Verified against bleak 3.0.2 —
        # the old form emits a DeprecationWarning, this form does not.
        return BleakScanner(
            detection_callback=self._detection_callback,
            scanning_mode="passive",  # passive-only invariant — never active
            bluez=BlueZScannerArgs(or_patterns=or_patterns, adapter=self.adapter),
        )

    async def _stop_scanner(self, scanner) -> None:
        """Stop the scanner, tolerating BlueZ's teardown race and nothing else.

        ⛔ Deliberately NOT a blanket ``except Exception``. A stop() that fails
        for any other reason is a real fault and must reach the caller's restart
        path — swallowing it would hide a broken teardown behind a bridge that
        looks healthy. See tests/test_ble_bridge_scan_teardown.py, which pins
        both directions.
        """
        try:
            await scanner.stop()
        except Exception as exc:
            if not _is_monitor_already_gone(exc):
                raise
            logger.debug(
                "BLE scanner stop raised %s; BlueZ had already dropped the "
                "monitor, which is the normal teardown path on bleak 3.x",
                exc,
            )

    def _note_scan_alive(self) -> None:
        """Stamp "a scan session is turning right now" for the poller to read.

        ⛔ Called only from inside a started scan session, never from the
        restart-with-backoff handler. That is the whole point: the bridge
        survives a bleak/BlueZ failure by retrying forever, so the thread stays
        alive whether or not the adapter ever comes back, and `is_alive()`
        cannot tell an operator which of those they have.

        ⚠️ Stamped on the TICK, not on advert arrival. A quiet room is the
        normal case for this tool; keying liveness on devices seen would report
        a fault for most operators most of the time.

        Failure to stamp must not kill the scan — capture is worth more than
        the health signal — but it must not be silent either, because a stamp
        that never lands reads downstream as a stalled bridge.
        """
        try:
            self.db.set_state(STATE_KEY_BLE_BRIDGE_SCAN_TS, str(int(time.time())))
        except Exception as exc:
            logger.warning("BLE bridge: could not record scan liveness: %s", exc)

    async def _scan_until_stop(self, stop: asyncio.Event) -> None:
        scanner = self._make_scanner()
        # NOT `async with scanner:` — its __aexit__ calls stop() unguarded, and
        # on bleak 3.x that raises on every clean teardown, straight into the
        # caller's restart-with-backoff handler. A normal shutdown then logs
        # "BLE scan failed" and sleeps 5s for a failure that did not happen.
        await scanner.start()
        try:
            logger.info(
                "BLE passive scan started on %s (flush every %ss)",
                self.adapter,
                self.flush_interval,
            )
            # The scanner is up: that alone is the liveness signal, recorded
            # before the first flush interval elapses so a short-lived start is
            # still visible to the poller.
            self._note_scan_alive()
            while not stop.is_set():
                try:
                    await asyncio.wait_for(stop.wait(), timeout=self.flush_interval)
                except TimeoutError:
                    self._flush(int(time.time()))  # tick flush
                    self._note_scan_alive()
                else:
                    break  # stop signalled
        finally:
            await self._stop_scanner(scanner)

    def stop(self) -> None:
        """Request shutdown (thread-safe).

        Signals the scan + flush loops to exit; run()'s finally then drains the
        buffer and closes the bridge's own Database. Safe to call before run()
        has built its loop — run() re-checks ``_stop_requested`` on entry.
        Pushes may still start for STOP_SEND_GRACE_SECONDS after the first call.
        """
        if self._stopped_at is None:
            self._stopped_at = time.monotonic()
        self._stop_requested.set()
        loop = self._loop
        ev = self._asyncio_stop
        if loop is not None and ev is not None:
            try:
                loop.call_soon_threadsafe(ev.set)
            except RuntimeError:
                pass  # loop already closed — run() has exited

    async def run(self, *, duration: float | None = None) -> None:
        """Continuous passive scan until stop(); restarts on bleak/BlueZ failure.

        ``duration`` bounds the run (standalone smoke test); omit for the
        continuous daemon loop driven by stop(). A final flush drains the buffer
        and the bridge's OWN Database is closed at shutdown — the bridge owns its
        connection lifecycle so the threaded poller case needs no extra cleanup.
        """
        self._loop = asyncio.get_running_loop()
        self._asyncio_stop = asyncio.Event()
        stop = self._asyncio_stop
        if self._stop_requested.is_set():
            stop.set()  # stop() raced ahead of the loop — honor it immediately
        if duration is not None:
            self._loop.call_later(duration, stop.set)
        try:
            self._ensure_startup_location()
            if _BLEAK_IMPORT_ERROR is not None:
                # Flag enabled but bleak unavailable (e.g. dev box / missing
                # dependency): log once and fall through to a clean shutdown
                # rather than crashing the daemon — the scan simply never runs.
                logger.warning(
                    "BLE bridge enabled but bleak is unavailable (%s); scan disabled",
                    _BLEAK_IMPORT_ERROR,
                )
            else:
                while not stop.is_set():
                    try:
                        await self._scan_until_stop(stop)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # bleak/BlueZ failure — log, back off, restart
                        logger.warning(
                            "BLE scan failed (%s); restarting in %.0fs",
                            exc,
                            _RESTART_BACKOFF_SECONDS,
                        )
                        try:
                            await asyncio.wait_for(stop.wait(), timeout=_RESTART_BACKOFF_SECONDS)
                        except TimeoutError:
                            pass  # the backoff is over, so scan again
        finally:
            self._flush(int(time.time()), final=True)  # drain the buffer at shutdown
            self.db.close()  # bridge owns its connection lifecycle


# --- standalone CLI runner (rig smoke test only) --------------------------


def _guard_not_prod(db_path: str, config_db_path: str | None) -> None:
    """Hard-exit if the chosen DB resolves to a prod DB (the bridge writes)."""
    target = os.path.realpath(os.path.expanduser(db_path))
    for prod in _canonical_db_paths() + (config_db_path,):
        if prod and target == os.path.realpath(os.path.expanduser(prod)):
            sys.exit(
                f"REFUSING TO RUN: --db resolves to a prod DB ({prod}). This bridge "
                "WRITES devices/sightings. Copy it first: with all Lynceus programs "
                "stopped, copy the file and its -wal file if there is one, e.g.:\n"
                "  rm -f /tmp/ble_bridge_smoke.db-wal /tmp/ble_bridge_smoke.db-shm\n"
                f"  cp {prod} /tmp/ble_bridge_smoke.db\n"
                f"  cp {prod}-wal /tmp/ble_bridge_smoke.db-wal\n"
                "then re-run with --db /tmp/ble_bridge_smoke.db (or omit --db to use a "
                "throwaway temp copy)."
            )


def _make_temp_db(source_path: str) -> str:
    """Default DB target: a throwaway temp copy of the config DB.

    Copies the config DB when it exists so a smoke run exercises realistic data
    without ever writing prod; otherwise leaves an empty file for Database to
    migrate fresh.
    """
    fd, tmp = tempfile.mkstemp(prefix="ble_bridge_smoke_", suffix=".db")
    os.close(fd)
    src = os.path.expanduser(source_path)
    if os.path.exists(src):
        shutil.copy2(src, tmp)
    return tmp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Passive BLE bridge — standalone rig smoke runner")
    parser.add_argument("--config", required=True, help="path to lynceus.yaml")
    parser.add_argument(
        "--db",
        default=None,
        help="own Database path; default: a throwaway temp copy of config db_path",
    )
    parser.add_argument("--adapter", default="hci1", help="BlueZ adapter (default: hci1)")
    parser.add_argument(
        "--flush-interval",
        type=int,
        default=None,
        help="tick-flush seconds (its own interval); default: config.poll_interval_seconds",
    )
    parser.add_argument(
        "--duration", type=int, default=60, help="run seconds then stop (default: 60)"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="NullNotifier (no ntfy); default builds the config notifier",
    )
    args = parser.parse_args(argv)

    if _BLEAK_IMPORT_ERROR is not None:
        sys.exit(
            f"bleak is not importable here ({_BLEAK_IMPORT_ERROR}). Run on the rig "
            "in a python that has bleak installed."
        )

    config = load_config(args.config)
    db_path = args.db if args.db else _make_temp_db(config.db_path)
    _guard_not_prod(db_path, config.db_path)

    ruleset = load_ruleset(config.rules_path) if config.rules_path else Ruleset()
    allowlist = Allowlist()  # default empty — curation deferred
    notifier = NullNotifier() if args.dry_run else build_notifier(config)
    severity_overrides = load_runtime_severity_overrides(config.severity_overrides_path)
    flush_interval = (
        args.flush_interval if args.flush_interval is not None else config.poll_interval_seconds
    )

    db = Database(db_path)  # OWN connection on its own path — WAL second writer
    bridge = BleBridge(
        db=db,
        config=config,
        ruleset=ruleset,
        allowlist_provider=lambda: allowlist,  # standalone: fixed allowlist
        notifier=notifier,
        severity_overrides=severity_overrides,
        location_id=config.location_id,
        location_label=config.location_label,
        adapter=args.adapter,
        flush_interval=flush_interval,
    )
    print(
        f"[ble-bridge] passive scan on {args.adapter} for {args.duration}s, "
        f"flush every {flush_interval}s — DB={db_path}"
    )
    try:
        asyncio.run(bridge.run(duration=args.duration))
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
