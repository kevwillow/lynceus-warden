"""Home presence: while armed, alert on any unknown device close to the scanner.

The use case is a quiet property where nobody is supposed to be near the
house. "Close" means a signal at or above a per-radio dBm threshold; "unknown"
means not on the allowlist and, for a Wi-Fi client, not connected to one of
the operator's own networks.

Configured from the web UI, not rules.yaml. The config, the manual override and
the test-mode counts live in the ``poller_state`` key/value table, which the UI,
the poller and the BLE bridge thread already share read-write. The UI process
cannot safely write ``/etc/lynceus`` and the ruleset only loads at startup, so a
YAML rule would need a file-write path and a reload path that this avoids.

Passive only: everything here reads observations the capture sources already
made.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, ConfigDict, ValidationError, field_validator, model_validator

from lynceus.kismet import DeviceObservation, normalize_mac
from lynceus.rules import RuleHit

if TYPE_CHECKING:
    from lynceus.db import Database

logger = logging.getLogger(__name__)

RULE_NAME = "home_presence"
CONFIG_KEY = "presence_config"
OVERRIDE_KEY = "presence_override"
TEST_SINCE_KEY = "presence_test_since"
TEST_COUNT_PREFIX = "presence_test:"
BSSID_SEEN_KEY = "presence_bssid_last_ts"

RSSI_MIN = -120
RSSI_MAX = -1  # 0 is the bogus "no reading" value some sources send
MAX_WINDOWS = 4
MAX_HOME_BSSIDS = 16

_WINDOW_RE = re.compile(r"^\s*(\d{2}):(\d{2})\s*-\s*(\d{2}):(\d{2})\s*$")
_RADIO_LABEL = {"wifi": "Wi-Fi", "ble": "BLE"}


# ---- schedule -------------------------------------------------------------


def parse_window(s: str) -> tuple[int, int]:
    """``"HH:MM-HH:MM"`` -> (start, end) in minutes after local midnight.

    A window may cross midnight. Start equal to end is rejected: it is either
    "never" or "always", and the form gives no way to tell which was meant.
    """
    m = _WINDOW_RE.match(s or "")
    if not m:
        raise ValueError(f"schedule window must look like 22:00-06:00, got {s!r}")
    sh, sm, eh, em = (int(x) for x in m.groups())
    if sh > 23 or eh > 23 or sm > 59 or em > 59:
        raise ValueError(f"schedule window has an impossible time: {s!r}")
    start, end = sh * 60 + sm, eh * 60 + em
    if start == end:
        raise ValueError(f"schedule window starts and ends at the same time: {s!r}")
    return start, end


def in_schedule(windows: list[tuple[int, int]], minute: int) -> bool:
    """Start inclusive, end exclusive."""
    for start, end in windows:
        if start < end:
            if start <= minute < end:
                return True
        elif minute >= start or minute < end:
            return True
    return False


def _local_minute(ts: int) -> int:
    t = dt.datetime.fromtimestamp(ts)
    return t.hour * 60 + t.minute


#: How far ahead next_boundary_ts looks. Two days covers any daily schedule.
_BOUNDARY_HORIZON_MINUTES = 2 * 24 * 60


def next_boundary_ts(windows: list[tuple[int, int]], now_ts: int) -> int | None:
    """When the schedule's armed state next CHANGES after ``now_ts``.

    Walks forward a real minute at a time and asks ``in_schedule`` at each
    step, so the answer is by construction the moment ``is_armed`` flips:
    overlapping or touching windows (22:00-06:00 plus 05:00-07:00 changes at
    07:00, not 05:00) and DST jumps (a 02:30 that does not exist) come out
    right without special cases. None when nothing changes within two days,
    which includes having no schedule.
    """
    if not windows:
        return None
    current = in_schedule(windows, _local_minute(now_ts))
    step = now_ts - now_ts % 60 + 60
    for _ in range(_BOUNDARY_HORIZON_MINUTES):
        if in_schedule(windows, _local_minute(step)) != current:
            return step
        step += 60
    return None


def _valid_override(ov: object) -> dict | None:
    if not isinstance(ov, dict):
        return None
    armed, until = ov.get("armed"), ov.get("until", "missing")
    if not isinstance(armed, bool):
        return None
    if until is not None and (isinstance(until, bool) or not isinstance(until, int)):
        return None
    return {"armed": armed, "until": until}


def is_armed(
    windows: list[tuple[int, int]],
    override: object,
    now_ts: int,
    *,
    clock_trusted: bool = True,
) -> tuple[bool, str]:
    """(armed, source) with source one of ``"override"``, ``"schedule"``, ``"off"``.

    A malformed override counts as no override. It falls back to the schedule,
    never to "armed".

    While the clock is untrusted an override does not expire: a jump forward at
    boot must not silently cancel a manual arm or disarm.
    """
    ov = _valid_override(override) if override is not None else None
    if override is not None and ov is None:
        logger.warning("ignoring malformed home presence override: %r", override)
    if ov is not None:
        until = ov["until"]
        if until is None or not clock_trusted or now_ts < until:
            return ov["armed"], "override"
    if not windows:
        return False, "off"
    return in_schedule(windows, _local_minute(now_ts)), "schedule"


# ---- config ---------------------------------------------------------------


class PresenceConfig(BaseModel):
    """What the operator set on /presence. Validated on write AND on read."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = False
    #: "test" counts what would have alerted and alerts on nothing (shadow mode).
    mode: Literal["test", "live"] = "test"
    min_rssi_wifi: int | None = -60
    #: None = BLE is not watched. Off by default: BLE door-distance separation
    #: from the house's own rotating-address gear has not been measured.
    min_rssi_ble: int | None = None
    schedule: list[str] = []
    cooldown_seconds: int = 300
    severity: Literal["low", "med", "high"] = "high"
    home_bssids: list[str] = []

    @field_validator("min_rssi_wifi", "min_rssi_ble")
    @classmethod
    def _rssi_range(cls, v: int | None) -> int | None:
        if v is not None and not (RSSI_MIN <= v <= RSSI_MAX):
            raise ValueError(f"threshold must be between {RSSI_MIN} and {RSSI_MAX} dBm")
        return v

    @field_validator("schedule")
    @classmethod
    def _schedule(cls, v: list[str]) -> list[str]:
        if len(v) > MAX_WINDOWS:
            raise ValueError(f"at most {MAX_WINDOWS} schedule windows")
        out = []
        for w in v:
            start, end = parse_window(w)
            out.append(f"{start // 60:02d}:{start % 60:02d}-{end // 60:02d}:{end % 60:02d}")
        return out

    @field_validator("cooldown_seconds")
    @classmethod
    def _cooldown(cls, v: int) -> int:
        if not (0 <= v <= 86400):
            raise ValueError("cooldown must be between 0 and 86400 seconds")
        return v

    @field_validator("home_bssids")
    @classmethod
    def _bssids(cls, v: list[str]) -> list[str]:
        if len(v) > MAX_HOME_BSSIDS:
            raise ValueError(f"at most {MAX_HOME_BSSIDS} home networks")
        out: list[str] = []
        for b in v:
            n = normalize_mac(b)
            if n not in out:
                out.append(n)
        return out

    @model_validator(mode="after")
    def _needs_a_radio(self) -> PresenceConfig:
        if self.enabled and self.min_rssi_wifi is None and self.min_rssi_ble is None:
            raise ValueError("set a Wi-Fi or a BLE threshold before turning home presence on")
        return self

    def windows(self) -> list[tuple[int, int]]:
        return [parse_window(w) for w in self.schedule]


def load_config(db: Database) -> PresenceConfig | None:
    """The stored config, or None when unset or invalid (invalid logs a WARNING)."""
    raw = db.get_state(CONFIG_KEY)
    if raw is None:
        return None
    try:
        return PresenceConfig.model_validate(json.loads(raw))
    except (ValueError, ValidationError) as exc:
        logger.warning("stored home presence config is invalid; treating it as off: %s", exc)
        return None


def save_config(db: Database, cfg: PresenceConfig) -> None:
    db.set_state(CONFIG_KEY, cfg.model_dump_json())


def load_override(db: Database) -> object:
    raw = db.get_state(OVERRIDE_KEY)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return raw  # is_armed logs it and treats it as no override


def override_until(cfg: PresenceConfig, *, armed: bool, now_ts: int) -> int | None:
    """When an Arm now / Disarm now pressed at ``now_ts`` should end.

    At the schedule's next change, so the schedule takes over again. But when
    the button agrees with what the schedule says right now (Arm now at 05:45
    under 22:00-06:00), ending at that next change would undo it 15 minutes
    later. It then lasts until the schedule comes back round to agree with it.
    """
    windows = cfg.windows()
    first = next_boundary_ts(windows, now_ts)
    if first is None:
        return None
    if armed == in_schedule(windows, _local_minute(now_ts)):
        return next_boundary_ts(windows, first)
    return first


def set_override(db: Database, cfg: PresenceConfig, *, armed: bool, now_ts: int) -> dict:
    """Arm or disarm now; see ``override_until`` for how long it lasts."""
    ov = {"armed": armed, "until": override_until(cfg, armed=armed, now_ts=now_ts)}
    db.set_state(OVERRIDE_KEY, json.dumps(ov))
    return ov


def clear_override(db: Database) -> None:
    db.set_state(OVERRIDE_KEY, "null")


@dataclass(frozen=True)
class PresenceState:
    config: PresenceConfig | None
    armed: bool
    source: str
    override: dict | None


def wants_associated_bssid(db: Database) -> bool:
    """True when the parser should read each Wi-Fi client's joined AP.

    The AP a phone joined hints at where its owner lives or works, so the
    parser only looks when home presence is on and has home networks to
    skip. Otherwise nothing under dot11.device is read unless probe SSID
    capture is on.
    """
    cfg = load_config(db)
    return cfg is not None and cfg.enabled and bool(cfg.home_bssids)


def current_state(db: Database, now_ts: int, *, clock_trusted: bool = True) -> PresenceState:
    cfg = load_config(db)
    raw_ov = load_override(db)
    windows = cfg.windows() if cfg else []
    armed, source = is_armed(windows, raw_ov, now_ts, clock_trusted=clock_trusted)
    if cfg is None or not cfg.enabled:
        armed = False
    return PresenceState(cfg, armed, source, _valid_override(raw_ov))


# ---- matching -------------------------------------------------------------


def bucket(rssi: int) -> int:
    """Floor to a multiple of 5: -55 -> -55, -56 -> -60."""
    return (rssi // 5) * 5


def threshold_for(cfg: PresenceConfig, device_type: str) -> int | None:
    if device_type == "wifi":
        return cfg.min_rssi_wifi
    if device_type == "ble":
        return cfg.min_rssi_ble
    return None


def match(cfg: PresenceConfig, obs: DeviceObservation, *, armed: bool) -> RuleHit | None:
    """One hit for an unknown device at or above its radio's threshold, else None.

    The allowlist is checked by the caller before this runs.
    """
    if not (cfg.enabled and armed):
        return None
    threshold = threshold_for(cfg, obs.device_type)
    rssi = obs.rssi
    if threshold is None or rssi is None or rssi >= 0 or rssi < threshold:
        return None
    if obs.associated_bssid is not None and obs.associated_bssid in cfg.home_bssids:
        return None
    label = _RADIO_LABEL[obs.device_type]
    return RuleHit(
        rule_name=RULE_NAME,
        rule_type="home_presence",
        severity=cfg.severity,
        message=f"home presence: unknown {label} device at {rssi} dBm (threshold {threshold})",
        mac=obs.mac,
    )


_bssid_note_last: dict[str, int] = {}


def note_bssid_seen(db: Database, obs: DeviceObservation, now_ts: int) -> None:
    """Record that Kismet reported a connected network, at most once a minute.

    /presence shows this so an operator can tell "home networks are working"
    from "Kismet never sends that field" — the field path is unconfirmed.
    """
    if obs.associated_bssid is None:
        return
    key = str(getattr(db, "path", id(db)))
    if now_ts - _bssid_note_last.get(key, 0) < 60:
        return
    _bssid_note_last[key] = now_ts
    db.set_state(BSSID_SEEN_KEY, str(now_ts))


# ---- test mode ------------------------------------------------------------


def record_test_hit(db: Database, hit_obs: DeviceObservation, now_ts: int) -> None:
    """Count a would-be alert into its RSSI bucket. Best-effort: never raises."""
    try:
        if db.get_state(TEST_SINCE_KEY) is None:
            db.set_state(TEST_SINCE_KEY, str(now_ts))
        db.increment_state(f"{TEST_COUNT_PREFIX}{hit_obs.device_type}:{bucket(hit_obs.rssi)}")
    except Exception as exc:  # noqa: BLE001
        logger.warning("home presence test-mode count failed (counts only): %s", exc)


def counts_by_bucket(db: Database) -> dict[str, dict[int, int]]:
    """{"wifi": {bucket: n}, "ble": {...}} from the stored test-mode counters."""
    out: dict[str, dict[int, int]] = {"wifi": {}, "ble": {}}
    for key, value in db.list_state_prefix(TEST_COUNT_PREFIX):
        try:
            radio, b = key[len(TEST_COUNT_PREFIX):].split(":", 1)
            out.setdefault(radio, {})[int(b)] = int(value)
        except ValueError:
            continue
    return out


def reset_test_counts(db: Database) -> None:
    db.delete_state_prefix(TEST_COUNT_PREFIX)
    db.delete_state(TEST_SINCE_KEY)
