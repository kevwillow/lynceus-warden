"""Canonical CBOR encoding and authentication for mesh messages.

Error contract:

* ``decode`` handles untrusted radio bytes. Anything that is not the exact
  canonical encoding of a schema-valid version 1 message raises ``Malformed``;
  a well-formed message whose tag does not verify raises ``BadSignature``.
* ``encode_*`` handle values from our own code. The same schema check runs
  before signing, and an out-of-schema value raises ``ValueError`` (a
  programming error, never ``Malformed``), so nothing invalid is ever signed
  or transmitted. ``PayloadTooLarge`` is raised for the radio size limit.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Callable
from typing import Any

_VERSION = 1
#: Truncated HMAC-SHA256 tag length. Pinned by tests: changing it is a wire break.
_SIGNATURE_BYTES = 16
_RADIO_MAX_BYTES = 180
_INSTALL_ID_BYTES = 8
#: Every integer field except ``v`` must be in [0, 2**63).
_INT_LIMIT = 2**63
_ALERT_FIELDS = frozenset({"e", "t", "rt", "s", "a"})

#: Node-ID grammar, shared with ``lynceus-mesh-keygen``. Always use ``fullmatch``.
NODE_ID_RE = re.compile(r"[a-z0-9-]{1,16}")
#: Argus record ids are 16 lowercase hex digits. Always use ``fullmatch``.
ARGUS_ID_RE = re.compile(r"[0-9a-f]{16}")
#: Ids ``lynceus-seed-watchlist`` synthesises for hand-seeded entries. They are an
#: unsalted hash of the operator's own MAC or SSID pattern, so they could be
#: brute-forced back to it: ``encode_alert`` leaves ``a`` out for them.
SYNTHETIC_ARGUS_ID_RE = re.compile(r"yaml-[0-9a-f]{16}")

ALL_KINDS = frozenset({"al", "hb", "ack"})

#: ``lynceus.rules.RuleType`` plus ``"test"`` (for ``--send-test``). A test
#: pins this to ``typing.get_args(RuleType)`` so the two cannot drift; it is
#: copied rather than imported so the wire format does not pull in pydantic.
RULE_TYPES = frozenset(
    {
        "watchlist_mac",
        "watchlist_oui",
        "watchlist_ssid",
        "watchlist_mac_range",
        "ble_uuid",
        "watchlist_ble_manufacturer_id",
        "watchlist_drone_id_prefix",
        "watchlist_ble_local_name",
        "new_non_randomized_device",
        "watchful_recurrence",
        "ble_device_class",
        "home_presence",
        "test",
    }
)
_SEVERITIES = frozenset({"low", "med", "high"})
_TIME_QUALITIES = frozenset({"ntp", "unk"})


class PayloadError(Exception):
    """Base class for invalid mesh payloads."""


class PayloadTooLarge(PayloadError):
    """An encoded radio payload exceeds the mesh transport limit."""


class BadSignature(PayloadError):
    """A payload's authentication tag does not match its contents."""


class Malformed(PayloadError):
    """A payload does not conform to the version 1 wire format."""


def _signature(message: dict[str, Any], key: bytes) -> bytes:
    import cbor2

    encoded = cbor2.dumps(message, canonical=True)
    return hmac.new(key, encoded, hashlib.sha256).digest()[:_SIGNATURE_BYTES]


def _encode(message: dict[str, Any], key: bytes) -> bytes:
    import cbor2

    # Validate exactly as decode would, with a placeholder tag, before signing.
    try:
        _validate_message(dict(message, h=bytes(_SIGNATURE_BYTES)))
    except Malformed as exc:
        raise ValueError(f"refusing to encode invalid mesh message: {exc}") from None

    signed = dict(message)
    signed["h"] = _signature(message, key)
    encoded = cbor2.dumps(signed, canonical=True)
    if len(encoded) > _RADIO_MAX_BYTES:
        raise PayloadTooLarge(
            f"encoded payload is {len(encoded)} bytes; maximum is {_RADIO_MAX_BYTES}"
        )
    return encoded


def encode_alert(
    *,
    node: str,
    install_id: bytes,
    fields: dict,
    tq: str,
    ir: int | None,
    key: bytes,
) -> bytes:
    """Encode an authenticated alert without allowing raw observations on air.

    ``fields`` may contain only the five columns returned by
    ``Database.get_mesh_alert_fields``. Rejecting every other key is the guard
    that keeps raw MACs, SSIDs, and message text off the radio link; the value
    checks (``rt`` from a fixed set, ``a`` as 16 hex digits) keep them out of
    the allowed keys too. A synthetic ``yaml-`` id (``SYNTHETIC_ARGUS_ID_RE``) is
    a hash of the operator's own pattern, so ``a`` is omitted for it.
    """
    unexpected = set(fields) - _ALERT_FIELDS
    if unexpected:
        names = ", ".join(sorted(repr(name) for name in unexpected))
        raise ValueError(f"unexpected alert field(s): {names}")

    message: dict[str, Any] = {
        "v": _VERSION,
        "k": "al",
        "n": node,
        "b": install_id,
        "e": fields["e"],
        "t": fields["t"],
        "tq": tq,
        "rt": fields["rt"],
        "s": fields["s"],
    }
    argus_id = fields.get("a")
    if argus_id is not None and not (
        isinstance(argus_id, str) and SYNTHETIC_ARGUS_ID_RE.fullmatch(argus_id)
    ):
        message["a"] = argus_id
    if ir is not None:
        message["ir"] = ir
    return _encode(message, key)


def encode_heartbeat(
    *,
    node: str,
    install_id: bytes,
    q: int,
    t: int,
    oq: int,
    ox: int,
    ir: int | None,
    key: bytes,
) -> bytes:
    """Encode an authenticated outpost heartbeat (sent by the bridge, read by the collector)."""
    message: dict[str, Any] = {
        "v": _VERSION,
        "k": "hb",
        "n": node,
        "b": install_id,
        "q": q,
        "t": t,
        "oq": oq,
        "ox": ox,
    }
    if ir is not None:
        message["ir"] = ir
    return _encode(message, key)


def encode_ack(*, node: str, install_id: bytes, e: int, key: bytes) -> bytes:
    """Encode an authenticated alert acknowledgement."""
    message = {
        "v": _VERSION,
        "k": "ack",
        "n": node,
        "b": install_id,
        "e": e,
    }
    return _encode(message, key)


def _require_exact_keys(
    message: dict[Any, Any],
    *,
    required: frozenset[str],
    optional: frozenset[str] = frozenset(),
) -> None:
    keys = set(message)
    missing = required - keys
    extra = keys - required - optional
    if missing or extra:
        details = []
        if missing:
            details.append(f"missing keys: {', '.join(sorted(missing))}")
        if extra:
            details.append(f"extra keys: {', '.join(sorted(map(repr, extra)))}")
        raise Malformed("; ".join(details))


def _require_type(message: dict[Any, Any], name: str, expected: type) -> None:
    # Exact type: rejects bool for int, and str/bytes subclasses.
    if type(message[name]) is not expected:
        raise Malformed(f"{name} must be {expected.__name__}")


def _require_uint(message: dict[Any, Any], name: str) -> None:
    _require_type(message, name, int)
    if not 0 <= message[name] < _INT_LIMIT:
        raise Malformed(f"{name} must be in [0, 2**63)")


def _require_enum(message: dict[Any, Any], name: str, allowed: frozenset[str]) -> None:
    _require_type(message, name, str)
    if message[name] not in allowed:
        raise Malformed(f"{name} has unsupported value {message[name]!r}")


def _validate_common(message: dict[Any, Any]) -> str:
    _require_type(message, "v", int)
    if message["v"] != _VERSION:
        raise Malformed(f"unsupported payload version: {message['v']!r}")
    _require_type(message, "k", str)
    kind = message["k"]
    if kind not in ALL_KINDS:
        raise Malformed(f"unknown payload kind: {kind!r}")
    _require_type(message, "n", str)
    if not NODE_ID_RE.fullmatch(message["n"]):
        raise Malformed(f"invalid node id: {message['n']!r}")
    _require_type(message, "b", bytes)
    if len(message["b"]) != _INSTALL_ID_BYTES:
        raise Malformed(f"b must be exactly {_INSTALL_ID_BYTES} bytes")
    _require_type(message, "h", bytes)
    if len(message["h"]) != _SIGNATURE_BYTES:
        raise Malformed(f"h must be exactly {_SIGNATURE_BYTES} bytes")
    return kind


def _validate_alert(message: dict[Any, Any]) -> None:
    _require_exact_keys(
        message,
        required=frozenset({"v", "k", "n", "b", "e", "t", "tq", "rt", "s", "h"}),
        optional=frozenset({"a", "ir"}),
    )
    for name in ("e", "t"):
        _require_uint(message, name)
    _require_enum(message, "tq", _TIME_QUALITIES)
    _require_enum(message, "rt", RULE_TYPES)
    _require_enum(message, "s", _SEVERITIES)
    if "a" in message:
        _require_type(message, "a", str)
        if not ARGUS_ID_RE.fullmatch(message["a"]):
            raise Malformed(f"a must be 16 lowercase hex digits, got {message['a']!r}")
    if "ir" in message:
        _require_uint(message, "ir")


def _validate_heartbeat(message: dict[Any, Any]) -> None:
    _require_exact_keys(
        message,
        required=frozenset({"v", "k", "n", "b", "q", "t", "oq", "ox", "h"}),
        optional=frozenset({"ir"}),
    )
    for name in ("q", "t", "oq", "ox"):
        _require_uint(message, name)
    if "ir" in message:
        _require_uint(message, "ir")


def _validate_ack(message: dict[Any, Any]) -> None:
    _require_exact_keys(
        message,
        required=frozenset({"v", "k", "n", "b", "e", "h"}),
    )
    _require_uint(message, "e")


def _validate_common_keys(message: dict[Any, Any]) -> str:
    common = frozenset({"v", "k", "n", "b", "h"})
    if not common.issubset(message):
        missing = common - set(message)
        raise Malformed(f"missing keys: {', '.join(sorted(missing))}")
    return _validate_common(message)


_KIND_VALIDATORS = {"al": _validate_alert, "hb": _validate_heartbeat, "ack": _validate_ack}


def _validate_message(message: dict[Any, Any]) -> str:
    kind = _validate_common_keys(message)
    _KIND_VALIDATORS[kind](message)
    return kind


def _require_flat_map(data: bytes) -> None:
    """Refuse anything but one map of integers and strings, before cbor2 sees it.

    Every valid message is that. CBOR's reference tags (28 and 29) let a packet
    of under 200 bytes describe a value with millions of items: it decodes at
    once, then takes seconds and gigabytes to encode again, or to hash as a key.
    """

    def head(pos: int) -> tuple[int, int, int]:
        """The type of the item at ``pos``, its value or length, and where that ends."""
        major, value, end = data[pos] >> 5, data[pos] & 31, pos + 1
        if value > 27:
            raise Malformed("payload must be a flat map with every length stated")
        if value >= 24:
            end += 1 << (value - 24)
            value = int.from_bytes(data[pos + 1 : end], "big")
        return major, value, end

    if not data:
        raise Malformed("payload is empty")
    major, pairs, pos = head(0)
    if major != 5:
        raise Malformed("payload must be a flat map")
    for _ in range(2 * pairs):
        if pos >= len(data):
            return  # cut short: cbor2 refuses it
        major, value, pos = head(pos)
        if major in (2, 3):  # bytes and text; their content follows
            pos += value
        elif major > 1:
            raise Malformed("payload must be a flat map of integers and strings")


def decode(
    data: bytes,
    *,
    key_for_node: Callable[[str], bytes | None],
    kinds: frozenset[str],
    max_len: int = _RADIO_MAX_BYTES,
) -> dict:
    """Validate and authenticate one version 1 payload, returning it without ``h``.

    ``kinds`` is the set of message kinds this receiver accepts (a subset of
    ``ALL_KINDS``); any other kind is ``Malformed``. ``key_for_node`` is only
    called with a node id that already matches ``NODE_ID_RE``.
    """
    import cbor2

    if type(kinds) is not frozenset:
        raise TypeError("kinds must be a frozenset")
    if not kinds or not kinds <= ALL_KINDS:
        raise ValueError(f"kinds must be a non-empty subset of {sorted(ALL_KINDS)}")

    if len(data) > max_len:
        raise Malformed(f"payload exceeds maximum length of {max_len} bytes")
    _require_flat_map(data)
    try:
        message = cbor2.loads(data)
    except Exception as exc:  # cbor2 exposes different subclasses with/without its C extension
        raise Malformed("payload is not valid CBOR") from exc
    # Accept only the one canonical encoding. This rejects duplicate keys
    # (cbor2 keeps the last), indefinite lengths, non-minimal ints, bignums for
    # small ints, and trailing bytes (cbor2.loads ignores them).
    try:
        canonical = cbor2.dumps(message, canonical=True)
    except Exception as exc:
        raise Malformed("payload cannot be re-encoded canonically") from exc
    if canonical != data:
        raise Malformed("payload is not canonical CBOR")
    if type(message) is not dict:
        raise Malformed("payload must be a CBOR map")

    kind = _validate_common_keys(message)
    if kind not in kinds:
        raise Malformed(f"payload kind {kind!r} is not accepted here")
    _KIND_VALIDATORS[kind](message)

    key = key_for_node(message["n"])
    if key is None:
        raise Malformed(f"unknown node: {message['n']!r}")
    unsigned = dict(message)
    supplied = unsigned.pop("h")
    expected = _signature(unsigned, key)
    if not hmac.compare_digest(supplied, expected):
        raise BadSignature("payload signature does not match")
    return unsigned


def generate_key() -> bytes:
    """Return a new 256-bit mesh HMAC key from the OS CSPRNG."""
    return secrets.token_bytes(32)
