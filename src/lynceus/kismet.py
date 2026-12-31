"""Kismet REST API client: query devices, alerts, and channel state."""

from __future__ import annotations

import json
import logging
import math
import re
import threading
import time
from collections.abc import Callable
from http.cookiejar import DefaultCookiePolicy
from typing import Any, Literal

import requests
from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator
from requests.adapters import HTTPAdapter
from requests.utils import get_auth_from_url, guess_json_utf
from urllib3.exceptions import ReadTimeoutError
from urllib3.util.retry import Retry

from .redact import url_without_password

logger = logging.getLogger(__name__)

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_BLE_MANUF_ID_RE = re.compile(r"^[0-9a-f]{4}$")
_DRONE_ID_RE = re.compile(r"^[A-Z0-9]{3,32}$")
# Separators tolerated inside a captured Remote-ID serial and removed
# before validation: surrounding/embedded whitespace, NUL padding from
# fixed-width wire fields, and the punctuation (hyphen, colon, dot,
# underscore) some RID decoders insert into the serial. Per Argus
# MAC-357 the stored prefixes carry none of these, so the captured
# value is coerced to the same separator-free shape rather than
# dropped — see _coerce_drone_id_prefix.
_DRONE_ID_SEP_RE = re.compile(r"[\s\x00:._-]+")

_TYPE_MAP: dict[str, Literal["wifi", "ble", "bt_classic", "remote_id"]] = {
    "Wi-Fi AP": "wifi",
    "Wi-Fi Client": "wifi",
    "Wi-Fi Bridged": "wifi",
    "Wi-Fi Device": "wifi",
    # Wireless Distribution System AP — Kismet's type string for a
    # Wi-Fi bridge/repeater. Live in the Parrot-OS probe's device-type
    # frequency table; absent from this map until v0.7.6 Tier 3 they
    # dropped as unparseable.
    "Wi-Fi WDS AP": "wifi",
    # Wireless Distribution System member (distinct from the WDS AP
    # above) and ad-hoc/IBSS stations. Both are IEEE802.11 phy and
    # appear in every sampled session of the operator's live 11k-device
    # capture (~10-20 devices/session); absent from this map until now
    # they dropped silently at ingest.
    "Wi-Fi WDS": "wifi",
    "Wi-Fi Ad-Hoc": "wifi",
    "BTLE": "ble",
    "Bluetooth": "bt_classic",
    # Kismet's literal device-type string for Bluetooth Classic
    # devices ("Basic Rate / Enhanced Data Rate"). Distinct from the
    # generic "Bluetooth" string above — both appear in real captures
    # depending on Kismet version and bluetooth datasource. Live in
    # the Parrot-OS probe's device-type frequency table.
    "BR/EDR": "bt_classic",
    # Remote-ID Kismet device-type strings — UNVERIFIED guesses
    # against a live Kismet capture as of 2026-05-17. The Lynceus
    # codebase had no prior consumer of Remote-ID records, and
    # Kismet's exact emission for ASTM F3411 Remote-ID devices
    # varies by version + datasource configuration. The two
    # forms below cover the most plausible canonical shapes
    # (Kismet's general convention is "Hyphenated Title Case" for
    # the radio family, but Remote-ID-specific docs sometimes
    # use the bare "Remote ID" string).
    #
    # Operator follow-up: capture a live Remote-ID record from
    # /devices/views/all/devices.json and confirm the actual
    # kismet.device.base.type value. Add the confirmed string to
    # the front of this map; remove any stale guesses behind it.
    # See the rc5 CHANGELOG caveat for the residual probe-path
    # verification step.
    # VERIFIED 2026-08-02 against Kismet's source: these two strings do
    # not exist. Kismet's UAV phy sets phyname = "UAV"
    # (phy_uav_drone.cc:111) and attaches a "uav.device" component to a
    # device the Wi-Fi or BTLE phy already tracks -- it never mints a
    # base type of its own. A drone therefore arrives typed "Wi-Fi
    # Device" or "BTLE", and is recognised by the presence of the
    # component, not by its type string. See _DRONE_ID_PATHS.
    #
    # Kept as inert aliases rather than deleted: they cost one dict
    # miss, they cannot produce a false positive (no Kismet version
    # emits them), and removing the "remote_id" device_type would
    # ripple through the Literal, migration 014 and devices.device_type
    # for no gain.
    "Remote ID": "remote_id",
    "Remote ID Drone": "remote_id",
}


class DeviceObservation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    mac: str
    device_type: Literal["wifi", "ble", "bt_classic", "remote_id"]
    first_seen: int
    last_seen: int
    rssi: int | None
    ssid: str | None
    oui_vendor: str | None
    is_randomized: bool
    ble_service_uuids: tuple[str, ...] = ()
    seen_by_sources: tuple[str, ...] = ()
    probe_ssids: tuple[str, ...] | None = None
    # BLE Core Spec §4.5.2 Complete Local Name extracted from the
    # Kismet device record via _extract_ble_name (gated on
    # capture_ble_name / capture.ble_friendly_names). Field name
    # matches the watchlist pattern_type 'ble_local_name' so the
    # rule matcher can read obs.ble_local_name against a pattern_type=
    # 'ble_local_name' DB row directly. None when capture is disabled
    # or the field is absent in the record. The devices.ble_name
    # column (migrations 006/014) is a separate forensic surface and
    # retains its historical name — renaming the column would force
    # an unnecessary table-rebuild migration.
    ble_local_name: str | None = None
    # Canonical persistent form of the Bluetooth SIG 16-bit Company
    # Identifier extracted from the BTLE advertisement payload — 4
    # lowercase hex chars, no '0x' prefix (e.g. '004c' for Apple).
    # Matches the form stored in watchlist.pattern for pattern_type
    # 'ble_manufacturer_id' so rules.evaluate's watchlist_ble_
    # manufacturer_id branch can equality-lookup directly. None
    # when not present in the Kismet record — see _extract_ble_
    # manufacturer_id for the field-path uncertainty caveat.
    ble_manufacturer_id: str | None = None
    # Derived Apple Continuity class (see ble_continuity.classify) — one
    # of 'find_my_separated', 'find_my', 'find_my_paired', 'airpods',
    # 'nearby', 'apple_unknown', or None when the advert carried no decodable
    # Continuity message. This is a DERIVED label, never raw
    # advertisement content; the payload bytes it came from are not
    # retained anywhere. Only the passive BLE bridge populates it — the
    # Kismet classic-HCI path has no payload and always leaves it None.
    ble_device_class: str | None = None
    # Canonical persistent form of an ANSI/CTA-2063-A Remote-ID
    # serial-number prefix extracted from a drone Remote-ID
    # broadcast — uppercase ASCII alphanumeric, 3-32 chars (e.g.
    # '21239ESA2'). Matches the form stored in watchlist.pattern
    # for pattern_type 'drone_id_prefix'. None when not present in
    # the Kismet record — see _extract_drone_id_prefix for the
    # field-path uncertainty caveat.
    drone_id_prefix: str | None = None
    # Where the RECEIVER was when it heard this device (not the device's own
    # position). Only read while "Record GPS with every sighting" is on; see
    # _extract_receiver_gps for what counts as a usable fix.
    gps_lat: float | None = None
    gps_lon: float | None = None
    gps_alt: float | None = None
    # Carries the original Kismet device record so the alert path can hand
    # it to evidence capture without a second REST call. Only populated by
    # parse_kismet_device — test stubs that build observations directly
    # leave this None and the capture path no-ops.
    raw_record: dict | None = None
    #: Wi-Fi only: the AP this client last associated with (Kismet
    #: ``dot11.device.last_bssid``), normalized like ``mac``. None when absent,
    #: all zeros or malformed. Home presence uses it to ignore clients of the
    #: operator's own networks.
    associated_bssid: str | None = None

    @field_validator("mac")
    @classmethod
    def _validate_mac(cls, v: str) -> str:
        if not _MAC_RE.match(v):
            raise ValueError(f"invalid mac: {v!r}")
        return v

    @field_validator("ble_service_uuids")
    @classmethod
    def _validate_uuids(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        for u in v:
            if not _UUID_RE.match(u):
                raise ValueError(f"invalid ble service uuid: {u!r}")
        return v

    @field_validator("seen_by_sources")
    @classmethod
    def _validate_seen_by_sources(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        if len(v) > 16:
            raise ValueError(f"seen_by_sources may have at most 16 entries, got {len(v)}")
        for s in v:
            if not isinstance(s, str) or not s:
                raise ValueError(f"seen_by_sources entries must be non-empty strings: {s!r}")
        return v

    @field_validator("probe_ssids")
    @classmethod
    def _validate_probe_ssids(cls, v: tuple[str, ...] | None) -> tuple[str, ...] | None:
        if v is None:
            return None
        for s in v:
            if not isinstance(s, str):
                raise ValueError(f"probe_ssids entries must be strings: {s!r}")
        return v

    @field_validator("first_seen")
    @classmethod
    def _validate_first_seen(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("first_seen must be > 0")
        return v

    @model_validator(mode="after")
    def _validate_last_after_first(self) -> DeviceObservation:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must be >= first_seen")
        return self

    @field_validator("ble_manufacturer_id")
    @classmethod
    def _validate_ble_manufacturer_id(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not _BLE_MANUF_ID_RE.match(v):
            raise ValueError(
                f"invalid ble_manufacturer_id: {v!r} "
                f"(expected 4 lowercase hex chars, no '0x' prefix)"
            )
        return v

    @field_validator("drone_id_prefix")
    @classmethod
    def _validate_drone_id_prefix(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if not _DRONE_ID_RE.match(v):
            raise ValueError(
                f"invalid drone_id_prefix: {v!r} "
                f"(expected 3-32 uppercase ASCII alphanumeric chars)"
            )
        return v

    @model_validator(mode="after")
    def _drop_uuids_for_non_ble(self) -> DeviceObservation:
        # ⛔ "remote_id" is a CLASSIFICATION, not a radio. Kismet's UAV phy
        # decorates a device the BTLE phy already tracks, so a BT-RID drone is
        # promoted to remote_id while its service UUIDs remain genuine BLE
        # advertisement data. Blanking them here re-stripped exactly what
        # parse_kismet_device had just been fixed to keep -- the extraction
        # gate and this validator are two paths to the same mechanism, and
        # closing one is not closing it.
        #
        # wifi and bt_classic CANNOT have carried a BLE advert, so they keep
        # the original guard: a wrong caller still cannot persist BLE-only
        # fields on an observation whose radio has no such concept.
        if self.device_type not in ("ble", "remote_id"):
            if self.ble_service_uuids:
                object.__setattr__(self, "ble_service_uuids", ())
            # A decoded Continuity class is meaningless on a non-BLE
            # observation; blank it so a wrong caller can't persist one.
            if self.ble_device_class is not None:
                object.__setattr__(self, "ble_device_class", None)
        return self


def normalize_mac(mac: str) -> str:
    s = mac.strip().lower().replace("-", ":")
    if not _MAC_RE.match(s):
        raise ValueError(f"invalid mac: {mac!r}")
    return s


def normalize_uuid(s: str) -> str:
    """Canonicalize a BLE service UUID to full 128-bit form.

    ⛔ Delegates to the SAME function the watchlist side uses
    (``patterns.normalize_pattern("ble_uuid", …)``). Do not reimplement the
    parsing here — the two sides matching is the entire point, and they can
    only be guaranteed to agree by calling one function.

    🪤 They did not agree, and the failure was total and silent. This used to
    require the full dashed 128-bit form and raise for anything else, while the
    watchlist side expanded 16- and 32-bit assigned UUIDs into the Bluetooth
    base UUID per Core Spec §3.2.1. So an operator who watchlisted ``fd5a`` —
    the form a real advertisement carries — stored
    ``0000fd5a-0000-1000-8000-00805f9b34fb``, and every observation of that
    device arrived as ``fd5a``, was rejected here, and was dropped by the
    caller with a DEBUG line. Measured before the fix:

        operator types      : 'fd5a'
        stored in watchlist : '0000fd5a-0000-1000-8000-00805f9b34fb'
        Kismet advertises   : ['fd5a']
        parsed obs UUIDs    : ()
        watchlist match     : NO

    The watchlist entry could never fire. ⚠️ This is the chokepoint for three
    paths — ``parse_kismet_device``, ``rules`` pattern normalization, and
    ``bridges/ble.py``'s live radio capture — so the same miss applied to
    directly-captured BLE adverts, not only Kismet-sourced ones.

    Still raises ``ValueError`` for genuine garbage; the caller drops those and
    logs. Full dashed UUIDs canonicalize to themselves, so existing behaviour
    for well-formed input is unchanged.
    """
    from .patterns import canonicalize_ble_uuid

    return canonicalize_ble_uuid(s)


def is_locally_administered(mac: str) -> bool:
    norm = normalize_mac(mac)
    first_octet = int(norm[:2], 16)
    return bool(first_octet & 0x02)


_DOT11_DEVICE_FIELD = "dot11.device"
# Kismet serializes the probed-SSID collection as a LIST of records under
# dot11.device.probed_ssid_map (confirmed against a live capture: the
# earlier dot11.device.last_probed_ssid_csum_map key does not exist in
# Kismet's output, so this read silently returned nothing on real hardware).
_PROBED_SSID_MAP_FIELD = "dot11.device.probed_ssid_map"
_PROBED_SSID_RECORD_FIELD = "dot11.probedssid.ssid"
_BLE_NAME_FIELD = "kismet.device.base.name"


def _extract_probe_ssids(raw: dict) -> tuple[str, ...]:
    """Pull probed-SSID strings out of a Wi-Fi client's dot11.device sub-tree.

    Only called when ``capture.probe_ssids`` is True — opt-out callers
    must not invoke this function so the data does not enter memory.
    """
    dot11 = raw.get(_DOT11_DEVICE_FIELD)
    if not isinstance(dot11, dict):
        return ()
    probed_records = dot11.get(_PROBED_SSID_MAP_FIELD)
    if not isinstance(probed_records, list):
        return ()
    collected: list[str] = []
    seen: set[str] = set()
    for record in probed_records:
        if not isinstance(record, dict):
            continue
        ssid = record.get(_PROBED_SSID_RECORD_FIELD)
        if not isinstance(ssid, str) or not ssid:
            continue
        if ssid in seen:
            continue
        seen.add(ssid)
        collected.append(ssid)
    return tuple(collected)


_LAST_BSSID_FIELD = "dot11.device.last_bssid"


def _extract_associated_bssid(raw: dict) -> str | None:
    """The AP a Wi-Fi client last associated with, or None.

    Only called when ``capture_associated_bssid`` is True, which the poller
    sets only while home presence has home networks listed: the AP a phone
    joined is location data, so it is not read otherwise.

    ⚠️ Field path taken from Kismet's dot11 device record; not yet confirmed
    against a live capture from this project's rigs. /presence reports whether
    any observation has carried it, so an empty field is visible, not silent.
    """
    dot11 = raw.get(_DOT11_DEVICE_FIELD)
    if not isinstance(dot11, dict):
        return None
    value = dot11.get(_LAST_BSSID_FIELD)
    if not isinstance(value, str):
        return None
    try:
        bssid = normalize_mac(value)
    except ValueError:
        return None
    return None if bssid == "00:00:00:00:00:00" else bssid


def _extract_ble_name(raw: dict) -> str | None:
    """Pull the BLE friendly name out of a kismet device record.

    Only called when ``capture.ble_friendly_names`` is True. Returns
    None when the field is absent or an empty string.
    """
    name = raw.get(_BLE_NAME_FIELD)
    if isinstance(name, str) and name:
        return name
    return None


# Kismet field-path table for BLE manufacturer-specific advertisement
# data. UNVERIFIED against a live Kismet capture as of 2026-05-17 —
# the Lynceus codebase had no prior consumer of this surface, so the
# paths here are derived from public Kismet schema documentation
# rather than confirmed against an emission. Each entry is a
# dotted-key sequence walked depth-first; the first path that
# resolves to a parseable 16-bit company id wins.
#
# Operators verifying this against a live deployment:
#   1. Capture one BTLE device record JSON (Kismet REST
#      /devices/by-mac/<mac>/device.json).
#   2. Identify the field name carrying the manufacturer-data
#      company id (often nested under an advertising_data / adv_data
#      structure with a 'company' / 'company_id' / 'cid' leaf).
#   3. Add the confirmed path to the front of this tuple; remove the
#      stale guesses behind it.
#
# Until then the resolver returns None for nearly every observation,
# the watchlist_ble_manufacturer_id delegation rule fires zero
# alerts on real hardware, and the import + DB pipeline is the only
# half of the feature that's load-bearing.
_BLE_MANUFACTURER_ID_PATHS: tuple[tuple[str, ...], ...] = (
    ("kismet.device.base.advdata", "manufacturer_data", "company_id"),
    ("kismet.device.base.advdata", "manufacturer_data", "company"),
    ("kismet.device.base.advdata", "company_id"),
    ("bluetooth.device.adv_data", "manufacturer_data", "company_id"),
    ("bluetooth.device.adv_data", "manufacturer_data", "company"),
    ("bluetooth.device", "manufacturer", "company_id"),
)


def _walk(raw: dict, path: tuple[str, ...]) -> object:
    cursor: object = raw
    for key in path:
        if isinstance(cursor, dict):
            cursor = cursor.get(key)
        elif isinstance(cursor, list) and cursor and isinstance(cursor[0], dict):
            # Manufacturer data is sometimes a list of dicts (one per
            # advertised company). Walk the first entry — multi-company
            # advertisements are vanishingly rare and the watchlist
            # equality lookup keys off a single company id anyway.
            cursor = cursor[0].get(key)
        else:
            return None
        if cursor is None:
            return None
    return cursor


def _coerce_ble_manufacturer_id(value: object) -> str | None:
    """Normalize a Kismet manufacturer-data company id to canonical form.

    Accepts int (BLE spec native shape) or hex/decimal-string (some
    decoders emit the human-readable hex form). Returns the canonical
    4-lowercase-hex-char string, or None for any value that can't be
    coerced cleanly (None, empty string, out-of-range int, non-hex).
    """
    if value is None:
        return None
    if isinstance(value, bool):
        # bool is an int subclass; reject explicitly. A true/false leaf
        # at one of the probe paths means we walked into a flag, not
        # the company id field.
        return None
    if isinstance(value, int):
        if not 0 <= value <= 0xFFFF:
            return None
        return f"{value:04x}"
    if isinstance(value, str):
        s = value.strip().lower()
        if not s:
            return None
        if s.startswith("0x"):
            s = s[2:]
        if not s or len(s) > 4 or not all(c in "0123456789abcdef" for c in s):
            return None
        return s.zfill(4)
    return None


def _extract_ble_manufacturer_id(raw: dict) -> str | None:
    """Best-effort extraction of the BLE company id from a Kismet record.

    See _BLE_MANUFACTURER_ID_PATHS for the field-path caveat. Returns
    None when no path resolves to a coercible value, which is the
    expected state until the paths are confirmed against a live
    capture.
    """
    for path in _BLE_MANUFACTURER_ID_PATHS:
        coerced = _coerce_ble_manufacturer_id(_walk(raw, path))
        if coerced is not None:
            return coerced
    return None


# Kismet field-path table for Remote-ID drone serial-number prefixes.
# Same UNVERIFIED caveat as _BLE_MANUFACTURER_ID_PATHS — Kismet's
# Remote-ID datasource (uavmon / similar) is a separate optional
# module and the Lynceus codebase had no prior consumer of its
# emission. Paths derived from public schema documentation; first
# match wins. The serial-number field typically lives under a
# remoteid.device.basic_id structure with leaves named 'serial',
# 'serial_number', or 'uas_id' depending on the broadcast variant
# (ANSI/CTA-2063-A Serial vs. CAA Registration vs. UAS UUID), or
# under the canonical Kismet kismet.device.base.* prefix that
# every other Kismet field uses.
#
# As of rc5 (migration 014 + _TYPE_MAP extension landing in the
# same commit) Remote-ID-typed records are admitted by _TYPE_MAP
# and devices.device_type, so a record reaching this helper has
# already cleared the type-layer gate. Drone Remote-ID can also
# arrive on records typed as 'Wi-Fi Device' (OCABS transmitters)
# or 'BTLE' (BT-RID broadcast variants), which is why this helper
# runs on every observation regardless of device_type — see the
# control-flow comment in parse_kismet_device.
#
# That "arrives on records typed Wi-Fi Device or BTLE" note is exactly
# right, and it is now the whole story: Kismet's UAV phy decorates an
# existing device rather than minting a device type of its own, so
# running on every observation is not defensive, it is the only way a
# drone is ever seen.
#
# Residual unknown: a live capture is still worth taking to confirm
# the JSON nests "uav.serialnumber" inside "uav.device" as the
# tracker_component layout implies, rather than flattening it. The
# helper tolerates either -- see the flattened-key fallback below.
_DRONE_ID_PATHS: tuple[tuple[str, ...], ...] = (
    # VERIFIED against Kismet's source, 2026-08-02. The UAV phy is a
    # decorator, not a device type: it attaches a "uav.device"
    # component to a device already tracked by the Wi-Fi or BTLE phy.
    #
    #   phy_uav_drone.cc:128  register_field("uav.device", ...)
    #   phy_uav_drone.h:323   __ImportField(uav_serialnumber, ...)
    #                         -> serialises as "uav.serialnumber"
    #
    # The five paths this replaces (kismet.device.base.remote_id and
    # remoteid.device.basic_id, with serial / serial_number / uas_id
    # leaves) were documentation guesses. None of them exists in
    # Kismet, so watchlist_drone_id_prefix could never fire.
    ("uav.device", "uav.serialnumber"),
    # Flattened fallback. Kismet's JSON serialiser emits nested tracker
    # components as a sub-object under the component name, but some
    # endpoints and older versions flatten the dotted key to the top
    # level. Cheap to tolerate, and it costs one dict lookup on a miss.
    ("uav.serialnumber",),
)


def _coerce_drone_id_prefix(value: object) -> str | None:
    """Normalize a Kismet Remote-ID serial-number to canonical form.

    Strip-don't-reject (Argus MAC-357): removes whitespace, NUL
    padding, and separator punctuation (hyphen/colon/dot/underscore)
    that a decoder may have inserted, then uppercases. Only after that
    cleanup is the result shape-checked — a value that is STILL not
    clean ASCII alphanumeric (3-32 chars) is genuine garbage and
    returns None. Previously any embedded separator was rejected
    outright, which dropped every hyphenated serial before it could
    reach the leading-substring match.
    """
    if not isinstance(value, str):
        return None
    s = _DRONE_ID_SEP_RE.sub("", value).upper()
    if not (3 <= len(s) <= 32):
        return None
    if not s.isascii() or not s.isalnum():
        return None
    return s


def _extract_drone_id_prefix(raw: dict) -> str | None:
    """Best-effort extraction of a Remote-ID drone serial prefix.

    See _DRONE_ID_PATHS for the field-path caveat. Returns None
    when no path resolves to a coercible value, which is the
    expected state until the paths are confirmed against a live
    capture AND _TYPE_MAP is extended to admit Remote-ID device
    records.
    """
    for path in _DRONE_ID_PATHS:
        coerced = _coerce_drone_id_prefix(_walk(raw, path))
        if coerced is not None:
            return coerced
    return None


_LOCATION_FIELD = "kismet.device.base.location"
_LOCATION_LAST_FIELD = "kismet.common.location.last"
_LOCATION_GEOPOINT_FIELD = "kismet.common.location.geopoint"
_LOCATION_ALT_FIELD = "kismet.common.location.alt"
_LOCATION_TIME_FIELD = "kismet.common.location.time_sec"
# A fix further than this from the sighting is from before the GPS lost lock
# (or after it regained it), so it says where the scanner was at some other time.
GPS_FIX_MAX_AGE_SECONDS = 120


def _finite(v: object) -> float | None:
    if isinstance(v, bool) or not isinstance(v, int | float):
        return None
    f = float(v)
    return f if math.isfinite(f) else None


def _extract_receiver_gps(
    raw: dict, seen_at: int
) -> tuple[float | None, float | None, float | None]:
    """The scanner's GPS fix when it heard this device, or three Nones.

    Kismet's geopoint is [lon, lat]. It reports [0, 0] when it has no fix,
    and the fix it keeps can be stale, so a position is kept only when it is
    in range, not 0,0, and timed within GPS_FIX_MAX_AGE_SECONDS of the
    sighting. A record without a fix time is not trusted: a court-style
    record should show no position rather than a wrong one.
    """
    none = (None, None, None)
    loc = raw.get(_LOCATION_FIELD)
    if not isinstance(loc, dict):
        return none
    last = loc.get(_LOCATION_LAST_FIELD)
    if not isinstance(last, dict):
        return none
    point = last.get(_LOCATION_GEOPOINT_FIELD)
    if not isinstance(point, list) or len(point) < 2:
        return none
    lon, lat = _finite(point[0]), _finite(point[1])
    if lat is None or lon is None or not (-90 <= lat <= 90) or not (-180 <= lon <= 180):
        return none
    if lat == 0 and lon == 0:
        return none
    fix_ts = last.get(_LOCATION_TIME_FIELD)
    if isinstance(fix_ts, bool) or not isinstance(fix_ts, int):
        return none
    if abs(fix_ts - seen_at) > GPS_FIX_MAX_AGE_SECONDS:
        return none
    return (lat, lon, _finite(last.get(_LOCATION_ALT_FIELD)))


#: Most lines one poll writes about records it drops.
KISMET_DROP_LINES_PER_POLL = 10


class _DropLog:
    """Logs the first few dropped records of a poll, then counts the rest."""

    def __init__(self) -> None:
        self._seen = 0

    def __call__(self, level: int, msg: str, *args: Any, **kwargs: Any) -> None:
        if not logger.isEnabledFor(level):
            return
        self._seen += 1
        if self._seen <= KISMET_DROP_LINES_PER_POLL:
            logger.log(level, msg, *args, **kwargs)

    def finish(self) -> None:
        rest = self._seen - KISMET_DROP_LINES_PER_POLL
        if rest > 0:
            logger.warning("%d more dropped kismet devices were not logged one by one", rest)


def parse_kismet_device(
    raw: dict,
    *,
    capture_probe_ssids: bool = False,
    capture_ble_name: bool = False,
    evidence_capture_enabled: bool = False,
    capture_gps: bool = False,
    capture_associated_bssid: bool = False,
    drop_log: _DropLog | None = None,
) -> DeviceObservation | None:
    """Parse one Kismet device record, or None if it cannot be understood.

    ⛔ **This function must not raise.** The client parses EAGERLY inside the
    fetch, so anything that escapes here escapes `poll_once` entirely: the tick
    aborts, `last_poll` never advances, and the next tick re-fetches the same
    record. The daemon stays alive and never progresses — finding A1's
    livelock, where one malformed record stops capture forever.

    ⚠️ That containment was closed for `ValidationError` at the model
    construction site and nowhere else, which left three measured escapes
    (`normalize_mac` on a non-string or bytes mac; `_TYPE_MAP.get` on an
    unhashable type). Those now have named guards, in `_parse_kismet_device`,
    so the journal names the real cause.

    ⭐ The net below exists because enumerating shapes is the move that left
    `ValidationError` alone in the first place. It catches what nobody
    predicted, at ERROR with a traceback — a parser raising on its own bug
    should be loud, and contained is not the same as silent.

    ⚠️ It is deliberately the OUTERMOST layer and nothing else widened. A
    blanket except placed inside would turn records with junk in a skippable
    field — which parse correctly today — into silent drops, and the product
    would stop seeing devices Kismet reported perfectly well.
    """
    log = drop_log or logger.log
    try:
        return _parse_kismet_device(
            raw,
            capture_probe_ssids=capture_probe_ssids,
            capture_ble_name=capture_ble_name,
            evidence_capture_enabled=evidence_capture_enabled,
            capture_gps=capture_gps,
            capture_associated_bssid=capture_associated_bssid,
            log=log,
        )
    except Exception:
        # ⚠️ The record's SHAPE, not any value out of it.
        #
        # This branch means "the parser raised on a shape nobody predicted",
        # so the thing needed to reproduce it is which KEYS the record had --
        # those are Kismet schema names, identical across every install, and
        # they carry no device data. The traceback gives the rest. An earlier
        # version logged the MAC and then the OUI; CodeQL flagged both as
        # py/clear-text-logging-sensitive-data, and on reflection neither was
        # the useful field: a device identifier does not tell you what shape
        # broke the parser, and this is a log the product writes constantly.
        try:
            keys = sorted(raw)[:12] if isinstance(raw, dict) else []
            shape_hint = f"{len(raw)} keys, first: {_cut(repr(keys))}" if keys else "<unreadable>"
        except Exception:
            shape_hint = "<unreadable>"
        log(
            logging.ERROR,
            "dropping kismet device, parser raised on an unhandled record "
            "shape (%s) — this is a defect in the parser or a change in "
            "Kismet's output, not a normal drop",
            shape_hint,
            exc_info=True,
        )
        return None


def _parse_kismet_device(
    raw: dict,
    *,
    capture_probe_ssids: bool = False,
    capture_ble_name: bool = False,
    evidence_capture_enabled: bool = False,
    capture_gps: bool = False,
    capture_associated_bssid: bool = False,
    log: Callable[..., None],
) -> DeviceObservation | None:
    raw_mac = raw.get("kismet.device.base.macaddr")
    kismet_type = raw.get("kismet.device.base.type")
    first_time = raw.get("kismet.device.base.first_time")
    last_time = raw.get("kismet.device.base.last_time")

    if raw_mac is None or kismet_type is None or first_time is None or last_time is None:
        # ⛔ No MAC in these drop lines: the record is usually a bystander's
        # and the journal keeps it. Which field is missing is the diagnostic
        # (CodeQL #1313, 2026-12-14).
        missing = [
            name
            for name, value in (
                ("macaddr", raw_mac),
                ("type", kismet_type),
                ("first_time", first_time),
                ("last_time", last_time),
            )
            if value is None
        ]
        log(
            logging.WARNING,
            "dropping kismet device, missing required field(s): %s",
            ", ".join(missing),
        )
        return None

    # ⛔ isinstance BEFORE the dict lookup. Kismet is not the only writer of
    # these records — plugin extensions and proxies sit in the path — and
    # _TYPE_MAP.get(unhashable) raises TypeError, which escapes this function,
    # aborts the eager fetch, and freezes last_poll on a record the next tick
    # re-fetches. Finding A1's livelock, arriving one line earlier than the
    # site that was fixed for it.
    if not isinstance(kismet_type, str):
        # The TYPE is the diagnostic here; the MAC is not, and is not logged
        # by any of these drop lines.
        log(
            logging.WARNING,
            "dropping kismet device, non-string type: type=%s", _cut(repr(kismet_type))
        )
        return None
    device_type = _TYPE_MAP.get(kismet_type)
    if device_type is None:
        log(
            logging.DEBUG,
            "dropping kismet device, unrecognized type: type=%s",
            _cut(repr(kismet_type)),
        )
        return None

    # The radio family this record ARRIVED on, captured before the
    # Remote-ID promotion below can overwrite device_type.
    #
    # ⛔ Every extraction gate further down asks "which radio carried
    # this advert", NOT "how is this device classified". Those are
    # different questions and the promotion only answers the second.
    # Gating them on device_type meant promoting a drone to 'remote_id'
    # silently switched off all five of ssid, probe_ssids,
    # ble_service_uuids, ble_local_name and ble_manufacturer_id --
    # measured against two records differing only by the uav component:
    #
    #   wifi drone        type=wifi      ssid='DJI-Phantom4'
    #   wifi drone + uav  type=remote_id ssid=None
    #
    # which is the SSID the bundled ssid_pattern signatures match a DJI
    # airframe on, deleted on precisely the aircraft that announce
    # themselves. See tests/test_remote_id_promotion_keeps_radio_fields.py.
    radio_family = device_type

    # Kismet's UAV phy decorates rather than types: a Remote-ID drone
    # arrives as "Wi-Fi Device" or "BTLE" carrying an extra
    # "uav.device" component (phy_uav_drone.cc:111,128). Presence of
    # that component IS the drone signal -- there is no base type to
    # match on. Promoting here is what makes the 'remote_id'
    # device_type reachable at all; migration 014 added it and the
    # CHECK admits it, but until now nothing could produce one.
    if isinstance(raw.get("uav.device"), dict) or "uav.serialnumber" in raw:
        device_type = "remote_id"

    # normalize_mac calls .strip() and matches a str regex, so a non-string
    # mac raises AttributeError (int / list / dict) or TypeError (bytes) —
    # neither of which `except ValueError` catches. Measured: all four escaped.
    try:
        mac = normalize_mac(raw_mac)
    except (ValueError, TypeError, AttributeError):
        log(logging.WARNING, "dropping kismet device, malformed mac: %s", _cut(repr(raw_mac)))
        return None

    signal = raw.get("kismet.device.base.signal")
    rssi = signal.get("kismet.common.signal.last_signal") if isinstance(signal, dict) else None

    oui_vendor = raw.get("kismet.device.base.manuf")

    if radio_family == "wifi":
        ssid = raw.get("kismet.device.base.name")
    else:
        ssid = None

    ble_service_uuids: tuple[str, ...] = ()
    if radio_family == "ble":
        raw_uuids = raw.get("kismet.device.base.service_uuids") or []
        if isinstance(raw_uuids, list):
            normalized: list[str] = []
            for u in raw_uuids:
                if not isinstance(u, str):
                    logger.debug("dropping non-string ble service uuid: %s", _cut(repr(u)))
                    continue
                try:
                    normalized.append(normalize_uuid(u))
                except ValueError:
                    logger.debug("dropping malformed ble service uuid: %s", _cut(repr(u)))
            ble_service_uuids = tuple(normalized)

    seen_by_sources: tuple[str, ...] = ()
    raw_seenby = raw.get("kismet.device.base.seenby")
    if isinstance(raw_seenby, list):
        collected: list[str] = []
        seen: set[str] = set()
        for entry in raw_seenby:
            if not isinstance(entry, dict):
                continue
            # Real Kismet emits each seenby entry with the source name
            # NESTED inside kismet.common.seenby.source — which is a dict
            # of kismet.datasource.* keys mirroring the datasource record
            # (name, uuid, interface, …) — alongside top-level
            # kismet.common.seenby.uuid / first_time / last_time /
            # num_packets. The interface name the poller's
            # source_allowlist gate equality-matches against lives at
            # entry["kismet.common.seenby.source"]["kismet.datasource.name"],
            # NOT at a top-level kismet.common.seenby.name (which does
            # not exist in real Kismet output).
            #
            # Defensive fallback for legacy Kismet builds that may have
            # stored the source as a bare string: if `source` is a string
            # we use it directly as the label. UUID fallback (top-level
            # kismet.common.seenby.uuid) keeps records admittable when
            # the nested dict is missing or empty; operators can then
            # put UUIDs in their allowlist to recover.
            source_v = entry.get("kismet.common.seenby.source")
            uuid_v = entry.get("kismet.common.seenby.uuid")
            label: str | None = None
            if isinstance(source_v, dict):
                ds_name = source_v.get("kismet.datasource.name")
                if isinstance(ds_name, str) and ds_name:
                    label = ds_name
            elif isinstance(source_v, str) and source_v:
                label = source_v
            if label is None and isinstance(uuid_v, str) and uuid_v:
                label = uuid_v
                logger.debug(
                    "seenby source name missing, falling back to uuid: "
                    "mac=%s uuid=%s",
                    _cut(repr(raw_mac)), _cut(repr(uuid_v)),
                )
            if label is None or label in seen:
                continue
            seen.add(label)
            collected.append(label)
            if len(collected) >= 16:
                break
        seen_by_sources = tuple(collected)

    probe_ssids: tuple[str, ...] | None = None
    if capture_probe_ssids and radio_family == "wifi":
        probe_ssids = _extract_probe_ssids(raw)

    ble_name: str | None = None
    if capture_ble_name and radio_family == "ble":
        ble_name = _extract_ble_name(raw)

    # BLE manufacturer id is BLE-specific. Probe the advertisement
    # data only on ble records — Wi-Fi devices don't have a 16-bit
    # company id in their adverts. Drone Remote-ID is type-agnostic
    # at the probe layer (Kismet's RID datasource may carry the
    # serial on records typed as 'Wi-Fi Device' for OCABS
    # transmitters or 'BTLE' for BT-RID, depending on broadcast
    # variant), so it runs on every record that reaches this point.
    ble_manufacturer_id: str | None = None
    if radio_family == "ble":
        ble_manufacturer_id = _extract_ble_manufacturer_id(raw)
    drone_id_prefix = _extract_drone_id_prefix(raw)

    # A record that clears the guards above can still fail a pydantic
    # validator or type coercion here (first_seen<=0, last<first,
    # non-coercible rssi/oui_vendor). Containing that to None — same as the
    # guarded drops — keeps one poison record from raising out of the eager
    # get_devices_since fetch and aborting the whole poll tick, which froze
    # last_poll and livelocked the daemon. The caller counts the None in
    # unparseable_counter exactly like the missing-field/bad-mac drops.
    gps = (
        _extract_receiver_gps(raw, last_time)
        if capture_gps and isinstance(last_time, int)
        else (None, None, None)
    )
    try:
        return DeviceObservation(
            mac=mac,
            device_type=device_type,
            first_seen=first_time,
            last_seen=last_time,
            rssi=rssi,
            ssid=ssid,
            oui_vendor=oui_vendor,
            is_randomized=is_locally_administered(mac),
            ble_service_uuids=ble_service_uuids,
            seen_by_sources=seen_by_sources,
            probe_ssids=probe_ssids,
            ble_local_name=ble_name,
            ble_manufacturer_id=ble_manufacturer_id,
            drone_id_prefix=drone_id_prefix,
            gps_lat=gps[0],
            gps_lon=gps[1],
            gps_alt=gps[2],
            associated_bssid=(
                _extract_associated_bssid(raw)
                if capture_associated_bssid and radio_family == "wifi"
                else None
            ),
            # Only carry the full Kismet record forward when evidence
            # capture is enabled. Each record is tens of KB; for a poll
            # batch of hundreds of devices, holding all of them in memory
            # until poll_once returns is multi-MB of needless overhead
            # when the evidence path will not consume them.
            raw_record=raw if evidence_capture_enabled else None,
        )
    except ValidationError as e:
        log(
            logging.WARNING,
            "dropping kismet device, failed validation: mac=%s: %s", _cut(repr(raw_mac)), e
        )
        return None


#: Largest device reply that is read, counted after decompression. Parsing 60 MB
#: of records takes several hundred MB of memory, so more would not help a Pi.
KISMET_REPLY_MAX_BYTES = 64 * 1024 * 1024


#: The same for system status and the datasource list, which are a few KiB each.
KISMET_SMALL_REPLY_MAX_BYTES = 4 * 1024 * 1024

#: Limits on what parsing a reply makes, counted in the body before it is parsed,
#: as a few hundred bytes of compressed reply could otherwise become gigabytes.
#: Text inside strings, such as a network's name, makes nothing and is not counted.
#: 64 MiB of whole device records, with their vectors and channel lists, holds
#: about 8 million ``{``, ``[`` and ``,``, most before small numbers, and under
#: 300,000 ``{`` and ``[``. A map or list costs far more than a number, so those
#: have the lower limit.
KISMET_REPLY_MAX_ITEMS = 16_000_000
KISMET_REPLY_MAX_CONTAINERS = 1_500_000
# The exact count copies this much of the body at a time.
_COUNT_CHUNK_BYTES = 64 * 1024

# Total time for one request: every retry, the backoff and the whole body.
# ``timeout`` only limits each wait, so without this a reply that trickles never
# ends. The device reply gets long enough for a full 64 MiB at under 0.5 MB/s,
# which covers a slow Pi building it or a weak Wi-Fi link carrying it. The small
# replies are answered from memory, so 30 s is already generous. A larger
# configured ``timeout`` stretches both.
KISMET_DEVICE_DEADLINE_SECONDS = 180.0
KISMET_SMALL_DEADLINE_SECONDS = 30.0

#: A request given up at its deadline can leave its thread waiting on the server.
#: Past this many, a client refuses to start another.
KISMET_MAX_STUCK_REQUESTS = 4


#: Longest error or urllib3 log line passed on. Either can quote what the server
#: sent, up to 64 KiB of it.
KISMET_ERROR_MAX_CHARS = 200


def _cut(text: str) -> str:
    """``text`` within the limit, keeping both ends: the cause is often last."""
    if len(text) <= KISMET_ERROR_MAX_CHARS:
        return text
    return f"{text[:130]} ... {text[-(KISMET_ERROR_MAX_CHARS - 135) :]}"


def _cut_log_line(record: logging.LogRecord) -> bool:
    text = record.getMessage()
    if len(text) > KISMET_ERROR_MAX_CHARS or record.exc_info:
        # A traceback would quote the same text again.
        record.msg, record.args, record.exc_info = _cut(text), (), None
    return True


# The two that warn about a reply: retries, and headers that do not parse.
for _name in ("urllib3.connectionpool", "urllib3.connection"):
    logging.getLogger(_name).addFilter(_cut_log_line)


class KismetReplyTooLarge(requests.RequestException):
    """A reply is over its size limit, so the request fails."""

    def __init__(self, read: int, limit: int | None = None, *, message: str = "") -> None:
        limit = KISMET_REPLY_MAX_BYTES if limit is None else limit
        super().__init__(
            message
            or f"Kismet reply is over the {limit} byte limit (stopped after reading {read} bytes)"
        )


class KismetDeadlinePassed(requests.ReadTimeout):
    """A request is given up at its total deadline."""

    def __init__(self, seconds: float) -> None:
        super().__init__(f"Kismet request passed its {seconds:g}s total deadline")
        self.seconds = seconds


class KismetReadTimeout(requests.ConnectionError):
    """Nothing came from Kismet for the whole timeout, at the last retry too."""


class _Retry(Retry):
    """urllib3 reads an error reply to its end before retrying. Close it first."""

    def increment(self, *args: Any, **kwargs: Any) -> Retry:
        response = kwargs.get("response")
        if response is not None:
            response.close()
        return super().increment(*args, **kwargs)


def _refuse_redirect(response: requests.Response, **_: Any) -> None:
    # requests reads a redirect's whole body, with no limit, before max_redirects
    # refuses it. A response hook runs first.
    if response.is_redirect:
        response.close()
        raise requests.TooManyRedirects("Exceeded 0 redirects.", response=response)


def _count_outside_strings(body: bytearray) -> tuple[int, int]:
    """``{`` and ``[`` together, and commas, outside the strings of UTF-8 JSON.

    Strings start and end where ``json.loads`` sees them. It stops at the first
    thing that is not JSON, so what is counted after that does not matter.
    """
    containers = commas = inside = 0
    held = b""
    for start in range(0, len(body), _COUNT_CHUNK_BYTES):
        chunk = held + body[start : start + _COUNT_CHUNK_BYTES]
        held = b""
        if b"\\" in chunk:
            # An odd backslash at the end escapes a character of the next piece.
            if (len(chunk) - len(chunk.rstrip(b"\\"))) % 2:
                chunk, held = chunk[:-1], b"\\"
            # Pairs first, so that a quote left after a backslash is an escaped one.
            chunk = chunk.replace(b"\\\\", b"").replace(b'\\"', b"")
        parts = chunk.split(b'"')
        outside = b"".join(parts[inside::2])
        inside = (inside + len(parts) - 1) % 2
        containers += outside.count(b"{") + outside.count(b"[")
        commas += outside.count(b",")
    return containers, commas


def _over_limits(containers: int, commas: int) -> str:
    if containers > KISMET_REPLY_MAX_CONTAINERS:
        return f"{KISMET_REPLY_MAX_CONTAINERS} maps and lists"
    if containers + commas > KISMET_REPLY_MAX_ITEMS:
        return f"{KISMET_REPLY_MAX_ITEMS} values"
    return ""


def _read_limited(response: requests.Response, limit: int) -> bytearray:
    # length_remaining is urllib3's reading of Content-Length. It counts the bytes
    # on the wire, so it can only refuse early. The count below decides.
    if (response.raw.length_remaining or 0) > limit:
        raise KismetReplyTooLarge(0, limit)
    body = bytearray()
    try:
        for chunk in response.iter_content(64 * 1024):
            body += chunk
            if len(body) > limit:
                raise KismetReplyTooLarge(len(body), limit)
        # The plain count is quick and never too low. Only a body it puts over a
        # limit is counted again without its strings. That needs UTF-8: in
        # UTF-16 and UTF-32 a quote byte can be part of another character.
        too_many = _over_limits(body.count(b"{") + body.count(b"["), body.count(b","))
        if too_many and (guess_json_utf(bytes(body[:4])) or "utf-8").startswith("utf-8"):
            too_many = _over_limits(*_count_outside_strings(body))
        if too_many:
            raise KismetReplyTooLarge(
                len(body), message=f"Kismet reply holds more than {too_many}"
            )
    except BaseException:
        # The error's traceback keeps this frame, so empty the body now.
        body.clear()
        raise
    return body


def _parse_reply(response: requests.Response) -> Any:
    """The JSON of a reply already read.

    Only UTF-8, UTF-16 and UTF-32 are told apart, from the first bytes, as JSON
    allows no others. The charset the server names plays no part: some codecs
    take hours on a few MiB. Bytes that do not decode, such as in a network
    name, are replaced. Raises what ``response.json()`` raised.
    """
    body = response.content
    text = body.decode(guess_json_utf(bytes(body[:4])) or "utf-8", "replace")
    body.clear()  # the text is enough; do not hold both while parsing
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise requests.JSONDecodeError(e.msg, e.doc, e.pos) from None
    except RecursionError:
        raise requests.JSONDecodeError("reply is nested too deeply", "", 0) from None


class KismetClient:
    def __init__(self, base_url: str, api_key: str | None = None, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout
        # Mount a urllib3 Retry policy so a single Kismet 5xx, transient
        # connection error, or read timeout no longer crashes the poll
        # tick. Auth (4xx) failures are caller's problem — retrying won't
        # change the answer — so they are NOT in status_forcelist.
        self._session = requests.Session()
        # Cookies a reply sets are not kept, so none is ever sent back. The API
        # key cookie is passed with each request.
        self._session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
        # A name and password in the URL become the session's login, so that no
        # request URL, and so no error or log line, holds them. requests sends
        # the same Authorization header either way.
        head, sep, rest = self.base_url.partition("://")
        # requests ends the host part at any of these, so an "@" later on is
        # no login.
        netloc = re.split(r"[/?#\\]", rest, maxsplit=1)[0]
        if "@" in netloc:
            login, _, host = netloc.rpartition("@")
            # Only the login is parsed here: a bad host is the request's error.
            # A bare bracket there reads as part of an IPv6 address.
            login = login.replace("[", "%5B").replace("]", "%5D")
            auth = get_auth_from_url(f"http://{login}@host")
            if any(auth):
                self._session.auth = auth
            self.base_url = head + sep + host + rest[len(netloc) :]
        self._stuck: list[threading.Thread] = []
        # ⛔ No redirects. The API key rides in a per-request cookie, and
        # requests re-sends those to a redirect target on another host. Kismet
        # does not redirect its API, so a redirect is a misconfiguration or an
        # attack; TooManyRedirects surfaces it as a failed fetch (audit
        # 2026-12-12).
        self._session.max_redirects = 0
        retry = _Retry(
            total=3,
            backoff_factor=0.5,
            status_forcelist=(502, 503, 504),
            allowed_methods=("GET",),
            raise_on_status=False,
            # urllib3 would sleep for as long as the server's Retry-After says.
            respect_retry_after_header=False,
        )
        adapter = HTTPAdapter(max_retries=retry)
        self._session.mount("http://", adapter)
        self._session.mount("https://", adapter)

    def get_devices_since(
        self,
        since_ts: int,
        *,
        capture_probe_ssids: bool = False,
        capture_ble_name: bool = False,
        evidence_capture_enabled: bool = False,
        capture_gps: bool = False,
        capture_associated_bssid: bool = False,
        unparseable_counter: list[int] | None = None,
    ) -> list[DeviceObservation]:
        url = f"{self.base_url}/devices/last-time/{since_ts}/devices.json"
        kwargs: dict[str, Any] = {"timeout": self.timeout}
        if self.api_key:
            kwargs["cookies"] = {"KISMET": self.api_key}
        response = self._get(
            url, kwargs, KISMET_REPLY_MAX_BYTES, KISMET_DEVICE_DEADLINE_SECONDS, 6
        )
        data = _parse_reply(response)
        if not isinstance(data, list):
            raise ValueError(f"expected list response, got {type(data).__name__}")
        results: list[DeviceObservation] = []
        drop_log = _DropLog()
        for raw in data:
            obs = parse_kismet_device(
                raw,
                capture_probe_ssids=capture_probe_ssids,
                capture_ble_name=capture_ble_name,
                evidence_capture_enabled=evidence_capture_enabled,
                capture_gps=capture_gps,
                capture_associated_bssid=capture_associated_bssid,
                drop_log=drop_log,
            )
            if obs is None:
                if unparseable_counter is not None:
                    unparseable_counter[0] += 1
                continue
            results.append(obs)
        drop_log.finish()
        return results

    def _get(
        self,
        url: str,
        kwargs: dict[str, Any],
        limit: int,
        floor_seconds: float,
        waits: int,
    ) -> requests.Response:
        """GET ``url`` and its body, within ``limit`` bytes and a total deadline.

        The deadline is ``floor_seconds``, or ``waits`` times ``timeout`` if that
        is longer. As in notify.py, the request runs on its own thread so the
        caller can stop waiting; here the socket is also shut down, which ends a
        body read at once.
        """
        deadline = max(floor_seconds, waits * self.timeout)
        self._stuck = [t for t in self._stuck if t.is_alive()]
        if len(self._stuck) >= KISMET_MAX_STUCK_REQUESTS:
            raise requests.ConnectionError(
                f"{len(self._stuck)} earlier Kismet requests are still running"
            )
        outcome: dict[str, Any] = {}
        given_up = threading.Event()

        def _on_response(response: requests.Response, **_: Any) -> None:
            _refuse_redirect(response)
            outcome["raw"] = response.raw
            if given_up.is_set():
                response.close()
                raise requests.ReadTimeout("given up")

        def _run() -> None:
            try:
                with self._session.get(
                    url, stream=True, hooks={"response": _on_response}, **kwargs
                ) as response:
                    response.raise_for_status()
                    # Kept on the reply, for the caller to parse.
                    response._content = _read_limited(response, limit)
                    # The reply refers back to ``outcome`` through its hook, so
                    # nothing may stay there that the caller will not take out.
                    if not given_up.is_set():
                        outcome["response"] = response
            except BaseException as e:  # handed to the caller below
                outcome["error"] = e

        thread = threading.Thread(target=_run, name="kismet-get", daemon=True)
        try:
            thread.start()
        except RuntimeError:
            raise requests.ConnectionError("could not start a thread for the request") from None
        thread.join(deadline)
        if thread.is_alive():
            given_up.set()
            self._stuck.append(thread)
            try:
                outcome["raw"].shutdown()
            except (KeyError, ValueError, RuntimeError, OSError):
                pass  # no reply yet, or its connection is already gone
            raise KismetDeadlinePassed(deadline)
        error = outcome.pop("error", None)
        if error is None:
            return outcome.pop("response")
        try:
            # requests files a read timeout under its plain ConnectionError. A
            # list that Kismet is too slow to build looks like this.
            cause = error.args[0] if isinstance(error, requests.ConnectionError) else None
            if isinstance(getattr(cause, "reason", cause), ReadTimeoutError):
                error = KismetReadTimeout(*error.args, request=error.request)
            if isinstance(error, KismetReplyTooLarge):
                raise error  # our own short text, with no address in it
            # A login still in the address means it did not split cleanly, and
            # the error text may quote part of a password.
            left = url_without_password(self.base_url) != self.base_url
            if left and isinstance(error, requests.RequestException):
                raise type(error)(
                    f"{type(error).__name__} for {url_without_password(url)}",
                    response=error.response,
                ) from None
            if isinstance(error, requests.RequestException) and len(str(error)) > (
                KISMET_ERROR_MAX_CHARS
            ):
                raise type(error)(
                    _cut(str(error)), response=error.response, request=error.request
                ) from None
            raise error
        finally:
            del error  # its traceback holds this frame

    def health_check(self) -> dict:
        url = f"{self.base_url}/system/status.json"
        kwargs: dict[str, Any] = {"timeout": self.timeout}
        if self.api_key:
            kwargs["cookies"] = {"KISMET": self.api_key}
        try:
            response = self._get(
                url, kwargs, KISMET_SMALL_REPLY_MAX_BYTES, KISMET_SMALL_DEADLINE_SECONDS, 3
            )
            data = _parse_reply(response)
        except requests.RequestException as e:
            # status_code is the HTTP status when Kismet actually answered
            # (e.g. 401/403 — an auth rejection retrying can't fix) and None
            # when no response was received (connection refused / timeout —
            # Kismet down or unreachable). The startup health check keys its
            # actionable failure message off this distinction.
            status = getattr(getattr(e, "response", None), "status_code", None)
            return {"reachable": False, "version": None, "error": str(e), "status_code": status}
        except ValueError as e:
            return {
                "reachable": False,
                "version": None,
                "error": f"invalid json: {e}",
                "status_code": None,
            }
        version: str | None = None
        if isinstance(data, dict):
            v = data.get("kismet.system.version")
            if isinstance(v, str) and v:
                version = v
        return {
            "reachable": True,
            "version": version,
            "error": None,
            "status_code": response.status_code,
        }

    def list_sources(self, *, only_running: bool = True) -> list[dict[str, Any]]:
        """Query Kismet's configured datasources.

        Returns one normalized dict per source with keys: ``name``,
        ``interface``, ``capture_interface``, ``uuid``, ``driver``,
        ``running``. The ``name`` is the value Kismet uses on the wire and
        is what the poller filters against — distinct from the kernel
        interface (``wlan1``) and the actual capture interface
        (``wlan1mon``). Misalignment between the wizard-prompted value and
        the source name is the silent-drop bug this method fixes.

        Sources whose ``kismet.datasource.running`` is falsy are excluded by
        default (a source in error state can't produce observations and
        offering it to the operator just confuses things).

        Raises ``requests.HTTPError`` on non-2xx responses, ``ValueError``
        on malformed JSON or non-list payloads, and ``requests.RequestException``
        subclasses (Timeout, ConnectionError) on transport failures. Caller
        decides how to handle each.
        """
        url = f"{self.base_url}/datasource/all_sources.json"
        kwargs: dict[str, Any] = {"timeout": self.timeout}
        if self.api_key:
            kwargs["cookies"] = {"KISMET": self.api_key}
        response = self._get(
            url, kwargs, KISMET_SMALL_REPLY_MAX_BYTES, KISMET_SMALL_DEADLINE_SECONDS, 3
        )
        data = _parse_reply(response)
        if not isinstance(data, list):
            raise ValueError(f"expected list response, got {type(data).__name__}")
        sources: list[dict[str, Any]] = []
        for raw in data:
            if not isinstance(raw, dict):
                continue
            running = bool(raw.get("kismet.datasource.running", False))
            if only_running and not running:
                continue
            type_driver = raw.get("kismet.datasource.type_driver")
            driver = ""
            if isinstance(type_driver, dict):
                d = type_driver.get("kismet.datasource.driver.type")
                if isinstance(d, str):
                    driver = d
            sources.append(
                {
                    "name": str(raw.get("kismet.datasource.name") or ""),
                    "interface": str(raw.get("kismet.datasource.interface") or ""),
                    "capture_interface": str(raw.get("kismet.datasource.capture_interface") or ""),
                    "uuid": str(raw.get("kismet.datasource.uuid") or ""),
                    "driver": driver,
                    "running": running,
                }
            )
        return sources


#: A shifted fixture anchors its NEWEST record this far in the past, never at
#: `now`. Measured reason: the poll loop treats future-dated records as a clock
#: problem (``CLOCK_JUMP_TOLERANCE_SECONDS``), so anchoring at `now` puts every
#: record one scheduling delay away from being distrusted. Mirrors the anchor
#: ``scripts/rebump_dev_fixture.py`` has used since v0.2.
FIXTURE_ANCHOR_LAG_SECONDS = 3600

#: Every key whose value is an epoch-seconds clock, at any depth. Matched by
#: SUFFIX rather than by a hand-written list of full key names, because a
#: transcribed list is how the redaction gap in #215 happened: the ingest layer
#: grew a third Bluetooth type and the copied set did not.
_FIXTURE_TIME_KEY_SUFFIXES = ("first_time", "last_time")


class FakeKismetClient(KismetClient):
    def __init__(self, fixture_path: str, *, shift_to_now: bool = False) -> None:
        super().__init__(base_url="", api_key=None)
        self._fixture_path = fixture_path
        with open(fixture_path, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, list):
            raise ValueError(f"fixture must be a list, got {type(data).__name__}")
        self._fixture: list[dict] = data
        if shift_to_now:
            self._shift_fixture_to_now()

    def _shift_fixture_to_now(self) -> None:
        """Move every clock in the fixture forward by one offset.

        ⛔ ONE offset for the whole fixture, applied to every timestamp at every
        depth. Shifting records independently would flatten the spread, and the
        spread is the point: clustering every device at one instant makes the
        sparkline and the per-hour counters uninformative, which is exactly the
        empty-looking dashboard this exists to prevent.
        """
        clocks = list(self._iter_time_values())
        if not clocks:
            return
        offset = (int(time.time()) - FIXTURE_ANCHOR_LAG_SECONDS) - max(clocks)
        self._apply_time_offset(self._fixture, offset)

    def _iter_time_values(self):
        def walk(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if isinstance(value, int) and key.endswith(_FIXTURE_TIME_KEY_SUFFIXES):
                        yield value
                    else:
                        yield from walk(value)
            elif isinstance(node, list):
                for item in node:
                    yield from walk(item)

        yield from walk(self._fixture)

    def _apply_time_offset(self, node, offset: int) -> None:
        if isinstance(node, dict):
            for key, value in list(node.items()):
                if isinstance(value, int) and key.endswith(_FIXTURE_TIME_KEY_SUFFIXES):
                    node[key] = value + offset
                else:
                    self._apply_time_offset(value, offset)
        elif isinstance(node, list):
            for item in node:
                self._apply_time_offset(item, offset)

    def get_devices_since(
        self,
        since_ts: int,
        *,
        capture_probe_ssids: bool = False,
        capture_ble_name: bool = False,
        evidence_capture_enabled: bool = False,
        capture_gps: bool = False,
        capture_associated_bssid: bool = False,
        unparseable_counter: list[int] | None = None,
    ) -> list[DeviceObservation]:
        results: list[DeviceObservation] = []
        drop_log = _DropLog()
        for raw in self._fixture:
            # Strictly after, as Kismet does it.
            if raw.get("kismet.device.base.last_time", 0) > since_ts:
                obs = parse_kismet_device(
                    raw,
                    capture_probe_ssids=capture_probe_ssids,
                    capture_ble_name=capture_ble_name,
                    evidence_capture_enabled=evidence_capture_enabled,
                    capture_gps=capture_gps,
                    capture_associated_bssid=capture_associated_bssid,
                    drop_log=drop_log,
                )
                if obs is None:
                    if unparseable_counter is not None:
                        unparseable_counter[0] += 1
                    continue
                results.append(obs)
        drop_log.finish()
        return results

    def health_check(self) -> dict:
        return {"reachable": True, "version": "fake-fixture", "error": None, "status_code": 200}
