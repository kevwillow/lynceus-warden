"""Tests for the authenticated mesh payload wire format.

Error contract under test:

* ``decode`` sees untrusted radio bytes. Anything that is not a canonical,
  schema-valid version 1 message raises ``Malformed``; a well-formed message
  whose tag does not verify raises ``BadSignature``.
* ``encode_*`` sees values from our own code. An out-of-schema value is a
  programming error and raises ``ValueError`` (never ``Malformed``), so an
  invalid message is never signed or put on air. ``PayloadTooLarge`` is kept
  for the radio limit.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import inspect
import typing
from pathlib import Path

import cbor2
import pytest

from lynceus.mesh import payload
from lynceus.mesh.payload import (
    ALL_KINDS,
    NODE_ID_RE,
    RULE_TYPES,
    BadSignature,
    Malformed,
    PayloadTooLarge,
    decode,
    encode_ack,
    encode_alert,
    encode_heartbeat,
)
from lynceus.rules import RuleType

KEY = bytes(range(32))
OTHER_KEY = bytes(range(32, 64))
INSTALL_ID = b"install1"
ARGUS_ID = "0123456789abcdef"
SYNTHETIC_MAC = "02:00:00:00:00:01"


def _key_for_node(node: str) -> bytes | None:
    return {"o1": KEY, "o2": OTHER_KEY}.get(node)


class _KeySpy:
    """``key_for_node`` double that records every lookup."""

    def __init__(self) -> None:
        self.calls: list[object] = []

    def __call__(self, node: str) -> bytes | None:
        self.calls.append(node)
        return _key_for_node(node)


def _decode(data: bytes, **kwargs) -> dict:
    kwargs.setdefault("key_for_node", _key_for_node)
    kwargs.setdefault("kinds", ALL_KINDS)
    return decode(data, **kwargs)


def _tag(message: dict, key: bytes = KEY) -> bytes:
    """Independent re-implementation of the v1 tag, deliberately not using payload.py."""
    encoded = cbor2.dumps(message, canonical=True)
    return hmac.new(key, encoded, hashlib.sha256).digest()[:16]


def _signed(message: dict, key: bytes = KEY) -> bytes:
    """Hand-build a correctly signed canonical message, bypassing encode-side checks."""
    signed = dict(message)
    signed["h"] = _tag(message, key)
    return cbor2.dumps(signed, canonical=True)


def _alert_fields(**overrides) -> dict:
    fields = {
        "e": 42,
        "t": 1_800_000_000,
        "rt": "watchlist_mac",
        "s": "high",
        "a": ARGUS_ID,
    }
    fields.update(overrides)
    return fields


def _alert_message(**overrides) -> dict:
    message = {
        "v": 1,
        "k": "al",
        "n": "o1",
        "b": INSTALL_ID,
        "e": 42,
        "t": 1_800_000_000,
        "tq": "ntp",
        "rt": "watchlist_mac",
        "s": "high",
        "a": ARGUS_ID,
        "ir": 17,
    }
    message.update(overrides)
    return message


def _heartbeat_message(**overrides) -> dict:
    message = {
        "v": 1,
        "k": "hb",
        "n": "o1",
        "b": INSTALL_ID,
        "q": 7,
        "t": 1_800_000_001,
        "oq": 3,
        "ox": 1,
    }
    message.update(overrides)
    return message


def _ack_message(**overrides) -> dict:
    message = {"v": 1, "k": "ack", "n": "o1", "b": INSTALL_ID, "e": 42}
    message.update(overrides)
    return message


def _encode_alert(**overrides) -> bytes:
    kwargs = {
        "node": "o1",
        "install_id": INSTALL_ID,
        "fields": _alert_fields(),
        "tq": "ntp",
        "ir": 17,
        "key": KEY,
    }
    kwargs.update(overrides)
    return encode_alert(**kwargs)


def _encode_heartbeat(**overrides) -> bytes:
    kwargs = {
        "node": "o1",
        "install_id": INSTALL_ID,
        "q": 7,
        "t": 1_800_000_001,
        "oq": 3,
        "ox": 1,
        "ir": 17,
        "key": KEY,
    }
    kwargs.update(overrides)
    return encode_heartbeat(**kwargs)


def _encode_ack(**overrides) -> bytes:
    kwargs = {"node": "o1", "install_id": INSTALL_ID, "e": 42, "key": KEY}
    kwargs.update(overrides)
    return encode_ack(**kwargs)


# --- round trip -------------------------------------------------------------


def test_all_message_kinds_round_trip(capsys):
    alert = _encode_alert()
    print(f"typical alert size: {len(alert)} bytes")
    assert len(alert) < 120
    assert _decode(alert) == _alert_message()

    heartbeat = _encode_heartbeat(ir=None)
    assert _decode(heartbeat) == _heartbeat_message()

    ack = _encode_ack()
    assert _decode(ack) == _ack_message()
    assert "typical alert size:" in capsys.readouterr().out


def test_encoders_match_an_independent_implementation_of_the_tag():
    """Byte-for-byte: canonical CBOR, h = HMAC-SHA256(key, unsigned)[:16]."""
    assert _encode_alert() == _signed(_alert_message())
    assert _encode_heartbeat(ir=None) == _signed(_heartbeat_message())
    assert _encode_ack() == _signed(_ack_message())


# Wire bytes pinned for the fixtures above, under KEY. The other tag tests use
# cbor2 on both sides, so only these catch a cbor2 upgrade that changes the
# canonical bytes (and with them every tag) between outpost and collector.
GOLDEN_ALERT = bytes.fromhex(
    "ac61617030313233343536373839616263646566616248696e7374616c6c316165182a"
    "616850cc172d4e9eab77f9dacc189237e353d2616b62616c616e626f3161736468696768"
    "61741a6b49d200617601626972116272746d77617463686c6973745f6d6163627471636e7470"
)
GOLDEN_HEARTBEAT = bytes.fromhex(
    "a9616248696e7374616c6c31616850e88aadd0dc86601d68f07c4e10e0dfb5616b6268"
    "62616e626f3161710761741a6b49d201617601626f7103626f7801"
)
GOLDEN_ACK = bytes.fromhex(
    "a6616248696e7374616c6c316165182a616850ad44f38211e9388ed08b3a59cb62e690"
    "616b6361636b616e626f31617601"
)


def test_encoders_match_pinned_golden_bytes():
    assert _encode_alert() == GOLDEN_ALERT
    assert _encode_heartbeat(ir=None) == GOLDEN_HEARTBEAT
    assert _encode_ack() == GOLDEN_ACK
    assert _decode(GOLDEN_ALERT) == _alert_message()


def test_hand_seeded_yaml_argus_id_is_omitted_not_sent():
    """``yaml-<16hex>`` is sha256 of the operator's own MAC/SSID pattern, so it
    must never go on air; the alert still encodes, without ``a``."""
    from lynceus.cli.seed_watchlist import _synthetic_argus_record_id

    yaml_id = _synthetic_argus_record_id(SYNTHETIC_MAC, "mac")
    decoded = _decode(_encode_alert(fields=_alert_fields(a=yaml_id)))
    assert "a" not in decoded
    assert _encode_alert(fields=_alert_fields(a=yaml_id)) == _encode_alert(
        fields=_alert_fields(a=None)
    )


def test_decode_rejects_signed_yaml_argus_id():
    with pytest.raises(Malformed):
        _decode(_signed(_alert_message(a="yaml-0123456789abcdef")))


def test_rule_type_test_is_accepted_for_send_test():
    encoded = _encode_alert(fields=_alert_fields(rt="test", a=None))
    assert _decode(encoded)["rt"] == "test"


def test_largest_valid_messages_fit_the_radio_limit():
    """With every field bounded, no schema-valid message can exceed 180 bytes."""
    big = 2**63 - 1
    longest_rt = max(RULE_TYPES, key=len)
    alert = _encode_alert(
        node="z" * 16,
        fields=_alert_fields(e=big, t=big, rt=longest_rt, s="high", a="f" * 16),
        tq="ntp",
        ir=big,
    )
    heartbeat = _encode_heartbeat(node="z" * 16, q=big, t=big, oq=big, ox=big, ir=big)
    ack = _encode_ack(node="z" * 16, e=big)
    for encoded in (alert, heartbeat, ack):
        assert len(encoded) <= 180


# --- field allow-list (no raw observations on air) --------------------------


@pytest.mark.parametrize("forbidden", ["mac", "message"])
def test_alert_refuses_fields_that_could_leak_radio_identifiers(forbidden):
    fields = _alert_fields()
    fields[forbidden] = SYNTHETIC_MAC

    with pytest.raises(ValueError, match="unexpected alert field"):
        _encode_alert(fields=fields)


def test_mac_like_message_has_no_allowed_route_into_alert():
    fields = _alert_fields(message="seen 02:00:00:00:00:02 nearby")

    with pytest.raises(ValueError, match="message"):
        _encode_alert(fields=fields, tq="unk", ir=None)


# --- item 3: value validation, enforced on encode and decode ----------------


def test_rule_types_cannot_drift_from_rules_module():
    assert RULE_TYPES == frozenset(typing.get_args(RuleType)) | {"test"}


@pytest.mark.parametrize(
    "fields",
    [
        pytest.param(_alert_fields(rt=SYNTHETIC_MAC), id="mac-in-rt"),
        pytest.param(_alert_fields(rt="WATCHLIST_MAC"), id="unknown-rt"),
        pytest.param(_alert_fields(a=SYNTHETIC_MAC), id="mac-in-a"),
        pytest.param(_alert_fields(a="argus-0000123"), id="non-hex-a"),
        pytest.param(_alert_fields(a="0123456789ABCDEF"), id="uppercase-a"),
        pytest.param(_alert_fields(a="0123456789abcde"), id="15-hex-a"),
        pytest.param(_alert_fields(a=ARGUS_ID + SYNTHETIC_MAC), id="hex-then-mac-a"),
        pytest.param(_alert_fields(a="yaml-" + SYNTHETIC_MAC), id="yaml-then-mac-a"),
        pytest.param(_alert_fields(a="yaml-0123456789abcde"), id="yaml-15-hex-a"),
        pytest.param(_alert_fields(a="yaml-0123456789abcdef0"), id="yaml-17-hex-a"),
        pytest.param(_alert_fields(a="YAML-0123456789abcdef"), id="upper-yaml-a"),
        pytest.param(_alert_fields(a="argus-0123456789abcdef"), id="other-prefix-a"),
        pytest.param(_alert_fields(s="critical"), id="bad-severity"),
    ],
)
def test_encode_refuses_out_of_schema_alert_values(fields):
    with pytest.raises(ValueError) as exc_info:
        _encode_alert(fields=fields)
    assert not isinstance(exc_info.value, payload.PayloadError)


@pytest.mark.parametrize(
    "encoder", [_encode_alert, _encode_heartbeat, _encode_ack], ids=["al", "hb", "ack"]
)
def test_encode_refuses_mac_as_node(encoder):
    with pytest.raises(ValueError):
        encoder(node=SYNTHETIC_MAC)


def test_encode_refuses_bad_tq_and_install_id():
    with pytest.raises(ValueError):
        _encode_alert(tq="gps")
    with pytest.raises(ValueError):
        _encode_ack(install_id=b"short")


@pytest.mark.parametrize(
    "message",
    [
        pytest.param(_alert_message(rt=SYNTHETIC_MAC), id="mac-in-rt"),
        pytest.param(_alert_message(a=SYNTHETIC_MAC), id="mac-in-a"),
        pytest.param(_alert_message(a="argus-0000123"), id="non-hex-a"),
        pytest.param(_alert_message(a=ARGUS_ID + "0"), id="17-hex-a"),
        pytest.param(_alert_message(tq="gps"), id="bad-tq"),
        pytest.param(_alert_message(s="critical"), id="bad-severity"),
    ],
)
def test_decode_refuses_signed_out_of_schema_alert_values(message):
    with pytest.raises(Malformed):
        _decode(_signed(message))


# --- item 2: node-id grammar, checked before any key lookup -----------------


@pytest.mark.parametrize(
    "node",
    [
        pytest.param("../../etc/x", id="path-traversal"),
        pytest.param("o1\n", id="trailing-newline"),
        pytest.param("o1\x1b[31m", id="ansi-escape"),
        pytest.param("x" * 17, id="17-chars"),
        pytest.param("O1", id="uppercase"),
        pytest.param("", id="empty"),
        pytest.param(SYNTHETIC_MAC, id="mac"),
    ],
)
def test_decode_rejects_bad_node_before_key_lookup(node):
    spy = _KeySpy()

    with pytest.raises(Malformed) as exc_info:
        _decode(_signed(_ack_message(n=node)), key_for_node=spy)

    assert spy.calls == []
    # Attacker-controlled text is echoed only via repr(), so no raw control bytes.
    assert "\n" not in str(exc_info.value)
    assert "\x1b" not in str(exc_info.value)


def test_node_id_regex_is_shared_with_keygen():
    from lynceus.cli import mesh_keygen

    assert mesh_keygen.NODE_ID_RE is NODE_ID_RE
    assert NODE_ID_RE.pattern == "[a-z0-9-]{1,16}"


def test_extra_key_names_are_echoed_with_repr():
    message = _ack_message()
    message["x\x1b[2J"] = 1
    with pytest.raises(Malformed) as exc_info:
        _decode(_signed(message))
    assert "\x1b" not in str(exc_info.value)
    assert "'x\\x1b[2J'" in str(exc_info.value)


def test_unknown_kind_is_echoed_with_repr():
    with pytest.raises(Malformed) as exc_info:
        _decode(_signed(_ack_message(k="x\x1b")))
    assert "\x1b" not in str(exc_info.value)


def test_unknown_but_well_formed_node_is_malformed():
    spy = _KeySpy()
    with pytest.raises(Malformed, match="unknown node: 'o3'"):
        _decode(_signed(_ack_message(n="o3")), key_for_node=spy)
    assert spy.calls == ["o3"]


# --- item 4: integer bounds -------------------------------------------------


@pytest.mark.parametrize(
    "message",
    [
        pytest.param(_ack_message(e=-5), id="ack-e-negative"),
        pytest.param(_ack_message(e=2**63), id="ack-e-2^63"),
        pytest.param(_alert_message(e=-5), id="alert-e-negative"),
        pytest.param(_alert_message(t=2**63), id="alert-t-2^63"),
        pytest.param(_alert_message(ir=-1), id="alert-ir-negative"),
        pytest.param(_heartbeat_message(q=2**63), id="hb-q-2^63"),
        pytest.param(_heartbeat_message(oq=-1), id="hb-oq-negative"),
        pytest.param(_heartbeat_message(ox=2**64 - 1), id="hb-ox-uint64-max"),
        pytest.param(_ack_message(e=True), id="ack-e-bool"),
    ],
)
def test_decode_rejects_signed_out_of_range_ints(message):
    with pytest.raises(Malformed):
        _decode(_signed(message))


def test_int_bounds_edges_are_accepted():
    assert _decode(_signed(_ack_message(e=0)))["e"] == 0
    assert _decode(_signed(_ack_message(e=2**63 - 1)))["e"] == 2**63 - 1


@pytest.mark.parametrize(
    "call",
    [
        pytest.param(lambda: _encode_ack(e=-5), id="ack-e-negative"),
        pytest.param(lambda: _encode_ack(e=2**63), id="ack-e-2^63"),
        pytest.param(lambda: _encode_ack(e=True), id="ack-e-bool"),
        pytest.param(lambda: _encode_alert(fields=_alert_fields(e=-5)), id="alert-e"),
        pytest.param(lambda: _encode_alert(ir=2**63), id="alert-ir"),
        pytest.param(lambda: _encode_heartbeat(q=2**63), id="hb-q-2^63"),
        pytest.param(lambda: _encode_heartbeat(ox=-1), id="hb-ox-negative"),
    ],
)
def test_encode_rejects_out_of_range_ints(call):
    with pytest.raises(ValueError):
        call()


# --- item 1: canonical-only input -------------------------------------------


def _ack_pairs(e_value: bytes = b"\x18\x2a") -> list[tuple[bytes, bytes]]:
    """Encoded (key, value) pairs of the signed ack, in canonical order."""
    message = _ack_message()
    signed = dict(message, h=_tag(message))
    pairs = []
    for name in sorted(signed):  # all keys are length 1, so bytewise == canonical
        value = e_value if name == "e" else cbor2.dumps(signed[name], canonical=True)
        pairs.append((cbor2.dumps(name), value))
    return pairs


def _map(pairs, header: bytes | None = None) -> bytes:
    body = b"".join(k + v for k, v in pairs)
    return (header if header is not None else bytes([0xA0 + len(pairs)])) + body


def test_hand_built_ack_baseline_is_accepted():
    """Guards the fixtures below: without the defect, the same bytes decode."""
    assert _map(_ack_pairs()) == _encode_ack()
    assert _decode(_map(_ack_pairs()))["e"] == 42


def _duplicate_key() -> bytes:
    pairs = _ack_pairs()
    index = [k for k, _ in pairs].index(cbor2.dumps("e"))
    pairs.insert(index, (cbor2.dumps("e"), cbor2.dumps(43)))
    return _map(pairs)


def _str_in_tag(tag_header: bytes) -> bytes:
    pairs = [(k, tag_header + v if k == cbor2.dumps("n") else v) for k, v in _ack_pairs()]
    return _map(pairs)


@pytest.mark.parametrize(
    "build",
    [
        pytest.param(_duplicate_key, id="duplicate-key"),
        pytest.param(lambda: _map(_ack_pairs(), header=b"\xbf") + b"\xff", id="indefinite-map"),
        pytest.param(lambda: _map(_ack_pairs(e_value=b"\x19\x00\x2a")), id="non-minimal-int"),
        pytest.param(lambda: _map(_ack_pairs(e_value=b"\xc2\x41\x2a")), id="bignum-small-int"),
        pytest.param(lambda: _str_in_tag(b"\xd8\x20"), id="str-in-tag-32"),
        pytest.param(lambda: _str_in_tag(b"\xd9\x0f\xa0"), id="str-in-unknown-tag"),
        pytest.param(lambda: _encode_ack() + b"\x00", id="trailing-byte"),
        pytest.param(lambda: _encode_ack() + _encode_ack(), id="trailing-message"),
    ],
)
def test_non_canonical_encodings_are_malformed(build):
    with pytest.raises(Malformed):
        _decode(build())


# --- item 5: kinds is required and enforced ---------------------------------


def test_decode_requires_kinds_keyword():
    params = inspect.signature(decode).parameters
    assert params["kinds"].kind is inspect.Parameter.KEYWORD_ONLY
    assert params["kinds"].default is inspect.Parameter.empty
    with pytest.raises(TypeError):
        decode(_encode_ack(), key_for_node=_key_for_node)


@pytest.mark.parametrize(
    ("encoded", "kinds"),
    [
        pytest.param(lambda: _encode_alert(), frozenset({"ack"}), id="alert-to-ack-only"),
        pytest.param(lambda: _encode_ack(), frozenset({"al", "hb"}), id="ack-to-outpost"),
        pytest.param(lambda: _encode_heartbeat(), frozenset({"al"}), id="hb-to-alert-only"),
    ],
)
def test_decode_rejects_kinds_not_allowed(encoded, kinds):
    spy = _KeySpy()
    with pytest.raises(Malformed, match="not accepted"):
        _decode(encoded(), kinds=kinds, key_for_node=spy)
    assert spy.calls == []


def test_decode_accepts_allowed_kind_subset():
    assert _decode(_encode_ack(), kinds=frozenset({"ack"}))["k"] == "ack"


@pytest.mark.parametrize(
    "kinds",
    [
        pytest.param("ack", id="str"),
        pytest.param({"ack"}, id="mutable-set"),
        pytest.param(frozenset({"ack", "bogus"}), id="unknown-kind"),
        pytest.param(frozenset(), id="empty"),
    ],
)
def test_decode_rejects_bad_kinds_argument(kinds):
    with pytest.raises((TypeError, ValueError)):
        _decode(_encode_ack(), kinds=kinds)


# --- item 6: tag length pinned; tag binds to the named node -----------------


def test_signature_length_is_pinned_to_16_bytes():
    assert payload._SIGNATURE_BYTES == 16
    assert len(cbor2.loads(_encode_ack())["h"]) == 16


def test_valid_message_with_8_byte_tag_is_malformed():
    message = _ack_message()
    signed = dict(message, h=_tag(message)[:8])
    with pytest.raises(Malformed):
        _decode(cbor2.dumps(signed, canonical=True))


def test_payload_signed_with_node_a_key_naming_node_b_is_bad_signature():
    encoded = _encode_ack(node="o2", key=KEY)  # o1's key, claims to be o2
    with pytest.raises(BadSignature):
        _decode(encoded)


def test_decode_uses_constant_time_compare():
    """``==`` and ``compare_digest`` behave identically in a test; pin it in source."""
    tree = ast.parse(Path(inspect.getsourcefile(payload)).read_text())
    decode_def = next(
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and node.name == "decode"
    )
    calls = [
        node
        for node in ast.walk(decode_def)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "compare_digest"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "hmac"
    ]
    assert len(calls) == 1
    compares_bytes = [
        node
        for node in ast.walk(decode_def)
        if isinstance(node, ast.Compare)
        and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops)
        and any(
            isinstance(side, ast.Name) and side.id in {"supplied", "expected"}
            for side in [node.left, *node.comparators]
        )
    ]
    assert compares_bytes == []


# --- misc decode rejections -------------------------------------------------


@pytest.mark.parametrize(
    "encoded",
    [
        pytest.param(b"not cbor", id="non-cbor"),
        pytest.param(cbor2.dumps([1, 2, 3]), id="list"),
    ],
)
def test_non_map_inputs_are_malformed(encoded):
    with pytest.raises(Malformed):
        _decode(encoded)


@pytest.mark.parametrize(
    ("change", "value"),
    [
        pytest.param("v", 2, id="wrong-version"),
        pytest.param("k", "xx", id="unknown-kind"),
        pytest.param("e", "42", id="string-int"),
        pytest.param("e", True, id="bool-int"),
        pytest.param("b", b"1234567", id="short-install-id"),
    ],
)
def test_malformed_alert_fields_are_rejected(change, value):
    message = _alert_message()
    message[change] = value

    with pytest.raises(Malformed):
        _decode(_signed(message))


def test_missing_required_field_is_malformed():
    message = _alert_message()
    del message["e"]

    with pytest.raises(Malformed):
        _decode(_signed(message))


def test_extra_signed_field_is_malformed():
    with pytest.raises(Malformed, match="extra keys"):
        _decode(_signed(_alert_message(mac=SYNTHETIC_MAC)))


def test_oversize_input_is_malformed_before_cbor_decode():
    with pytest.raises(Malformed, match="maximum"):
        _decode(b"\x00" * 181)


def test_decode_default_max_len_is_radio_limit():
    assert inspect.signature(decode).parameters["max_len"].default == 180


def test_wrong_key_and_unknown_node_are_rejected():
    encoded = _encode_ack()

    with pytest.raises(BadSignature):
        _decode(encoded, key_for_node=lambda _node: b"x" * 32)
    with pytest.raises(Malformed, match="unknown node"):
        _decode(encoded, key_for_node=lambda _node: None)


@pytest.mark.parametrize("encoder", [_encode_alert, _encode_heartbeat, _encode_ack])
def test_flipping_each_encoded_byte_never_decodes_successfully(encoder):
    encoded = encoder()

    for index in range(len(encoded)):
        tampered = bytearray(encoded)
        tampered[index] ^= 0x01
        with pytest.raises((BadSignature, Malformed)):
            _decode(bytes(tampered))


# --- item 7: radio limit on every encoder -----------------------------------


@pytest.mark.parametrize(
    "encoder", [_encode_alert, _encode_heartbeat, _encode_ack], ids=["al", "hb", "ack"]
)
def test_every_encoder_enforces_radio_payload_limit(encoder, monkeypatch):
    """Valid messages always fit (see above), so shrink the limit to reach the check."""
    monkeypatch.setattr(payload, "_RADIO_MAX_BYTES", 20)
    with pytest.raises(PayloadTooLarge):
        encoder()


def _nested_references(depth: int, *, in_a_key: bool) -> bytes:
    """Lists that each hold the one before twice, through CBOR tags 28 and 29.

    Small on the wire and in memory, but 2**depth items once written out or hashed.
    """
    body = b"\xd8\x1c\x82\x00\x00"
    for i in range(depth):
        ref = b"\xd8\x1d" + cbor2.dumps(i)
        body += b"\xd8\x1c\x82" + ref + ref
    lists = bytes([0x80 + depth + 1]) + body
    return b"\xa1" + (lists + b"\x00" if in_a_key else b"\x00" + lists)


@pytest.mark.parametrize("in_a_key", [False, True])
def test_decode_refuses_nesting_before_the_library_sees_it(monkeypatch, in_a_key):
    def must_not_run(*args, **kwargs):
        raise AssertionError("cbor2 was given a nested payload")

    data = _nested_references(12, in_a_key=in_a_key)
    monkeypatch.setattr(cbor2, "loads", must_not_run)
    with pytest.raises(Malformed, match="flat map"):
        decode(data, key_for_node=lambda n: None, kinds=ALL_KINDS)


@pytest.mark.parametrize(
    "data",
    [
        b"\xa1\x61a\xc1\x00",  # a tag
        b"\xa1\x61a\x81\x00",  # a list
        b"\xa1\x61a\xf5",  # true
        b"\xa1\x61a\xfb" + bytes(8),  # a float
        b"\xbf\x61a\x00\xff",  # a map with no stated length
        b"\x00",  # not a map
        b"\xbb" + b"\xff" * 8,  # claims 2**64 - 1 entries
        b"\xa1\x7b" + b"\xff" * 8,  # a string longer than the packet
    ],
)
def test_decode_refuses_anything_but_a_flat_map(data):
    with pytest.raises(Malformed):
        decode(data, key_for_node=lambda n: None, kinds=ALL_KINDS)
