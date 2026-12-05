"""Canonical CBOR encoding and authentication for mesh messages."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from collections.abc import Callable
from typing import Any

_VERSION = 1
_SIGNATURE_BYTES = 16
_RADIO_MAX_BYTES = 180
_ALERT_FIELDS = frozenset({"e", "t", "rt", "s", "a"})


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


def _encode(message: dict[str, Any], key: bytes, *, enforce_radio_limit: bool) -> bytes:
    import cbor2

    signed = dict(message)
    signed["h"] = _signature(message, key)
    encoded = cbor2.dumps(signed, canonical=True)
    if enforce_radio_limit and len(encoded) > _RADIO_MAX_BYTES:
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
    that keeps raw MACs, SSIDs, and message text off the radio link.
    """
    unexpected = set(fields) - _ALERT_FIELDS
    if unexpected:
        names = ", ".join(sorted(str(name) for name in unexpected))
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
    if fields.get("a") is not None:
        message["a"] = fields["a"]
    if ir is not None:
        message["ir"] = ir
    return _encode(message, key, enforce_radio_limit=True)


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
    return _encode(message, key, enforce_radio_limit=True)


def encode_ack(*, node: str, install_id: bytes, e: int, key: bytes) -> bytes:
    """Encode an authenticated alert acknowledgement."""
    message = {
        "v": _VERSION,
        "k": "ack",
        "n": node,
        "b": install_id,
        "e": e,
    }
    return _encode(message, key, enforce_radio_limit=False)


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
            details.append(f"extra keys: {', '.join(sorted(map(str, extra)))}")
        raise Malformed("; ".join(details))


def _require_type(message: dict[Any, Any], name: str, expected: type) -> None:
    if type(message[name]) is not expected:
        raise Malformed(f"{name} must be {expected.__name__}")


def _validate_common(message: dict[Any, Any]) -> str:
    _require_type(message, "v", int)
    if message["v"] != _VERSION:
        raise Malformed(f"unsupported payload version: {message['v']!r}")
    _require_type(message, "k", str)
    kind = message["k"]
    if kind not in {"al", "hb", "ack"}:
        raise Malformed(f"unknown payload kind: {kind!r}")
    _require_type(message, "n", str)
    _require_type(message, "b", bytes)
    if len(message["b"]) != 8:
        raise Malformed("b must be exactly 8 bytes")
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
        _require_type(message, name, int)
    for name in ("tq", "rt", "s"):
        _require_type(message, name, str)
    if message["tq"] not in {"ntp", "unk"}:
        raise Malformed("tq must be 'ntp' or 'unk'")
    if message["s"] not in {"low", "med", "high"}:
        raise Malformed("s must be 'low', 'med', or 'high'")
    if "a" in message:
        _require_type(message, "a", str)
    if "ir" in message:
        _require_type(message, "ir", int)


def _validate_heartbeat(message: dict[Any, Any]) -> None:
    _require_exact_keys(
        message,
        required=frozenset({"v", "k", "n", "b", "q", "t", "oq", "ox", "h"}),
        optional=frozenset({"ir"}),
    )
    for name in ("q", "t", "oq", "ox"):
        _require_type(message, name, int)
    if "ir" in message:
        _require_type(message, "ir", int)


def _validate_ack(message: dict[Any, Any]) -> None:
    _require_exact_keys(
        message,
        required=frozenset({"v", "k", "n", "b", "e", "h"}),
    )
    _require_type(message, "e", int)


def decode(
    data: bytes,
    *,
    key_for_node: Callable[[str], bytes | None],
    max_len: int = 240,
) -> dict:
    """Validate and authenticate one version 1 payload, returning it without ``h``."""
    import cbor2

    if len(data) > max_len:
        raise Malformed(f"payload exceeds maximum length of {max_len} bytes")
    try:
        message = cbor2.loads(data)
    except Exception as exc:  # cbor2 exposes different subclasses with/without its C extension
        raise Malformed("payload is not valid CBOR") from exc
    if type(message) is not dict:
        raise Malformed("payload must be a CBOR map")

    common = frozenset({"v", "k", "n", "b", "h"})
    if not common.issubset(message):
        missing = common - set(message)
        raise Malformed(f"missing keys: {', '.join(sorted(missing))}")
    kind = _validate_common(message)
    if kind == "al":
        _validate_alert(message)
    elif kind == "hb":
        _validate_heartbeat(message)
    else:
        _validate_ack(message)

    key = key_for_node(message["n"])
    if key is None:
        raise Malformed(f"unknown node: {message['n']}")
    unsigned = dict(message)
    supplied = unsigned.pop("h")
    expected = _signature(unsigned, key)
    if not hmac.compare_digest(supplied, expected):
        raise BadSignature("payload signature does not match")
    return unsigned


def generate_key() -> bytes:
    """Return a new 256-bit mesh HMAC key from the OS CSPRNG."""
    return secrets.token_bytes(32)
