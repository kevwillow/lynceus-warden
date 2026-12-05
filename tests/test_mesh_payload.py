"""Tests for the authenticated mesh payload wire format."""

from __future__ import annotations

import pytest

cbor2 = pytest.importorskip("cbor2")

from lynceus.mesh.payload import (  # noqa: E402
    BadSignature,
    Malformed,
    PayloadTooLarge,
    decode,
    encode_ack,
    encode_alert,
    encode_heartbeat,
)

KEY = bytes(range(32))
INSTALL_ID = b"install1"


def _key_for_node(node: str) -> bytes | None:
    return KEY if node == "o1" else None


def _alert_fields(**overrides) -> dict:
    fields = {
        "e": 42,
        "t": 1_800_000_000,
        "rt": "watchlist_mac",
        "s": "high",
        "a": "argus-0000123",
    }
    fields.update(overrides)
    return fields


def test_all_message_kinds_round_trip(capsys):
    alert = encode_alert(
        node="o1",
        install_id=INSTALL_ID,
        fields=_alert_fields(),
        tq="ntp",
        ir=17,
        key=KEY,
    )
    print(f"typical alert size: {len(alert)} bytes")
    assert len(alert) < 120
    assert decode(alert, key_for_node=_key_for_node) == {
        "v": 1,
        "k": "al",
        "n": "o1",
        "b": INSTALL_ID,
        "e": 42,
        "t": 1_800_000_000,
        "tq": "ntp",
        "rt": "watchlist_mac",
        "s": "high",
        "a": "argus-0000123",
        "ir": 17,
    }

    heartbeat = encode_heartbeat(
        node="o1",
        install_id=INSTALL_ID,
        q=7,
        t=1_800_000_001,
        oq=3,
        ox=1,
        ir=None,
        key=KEY,
    )
    assert decode(heartbeat, key_for_node=_key_for_node) == {
        "v": 1,
        "k": "hb",
        "n": "o1",
        "b": INSTALL_ID,
        "q": 7,
        "t": 1_800_000_001,
        "oq": 3,
        "ox": 1,
    }

    ack = encode_ack(node="o1", install_id=INSTALL_ID, e=42, key=KEY)
    assert decode(ack, key_for_node=_key_for_node) == {
        "v": 1,
        "k": "ack",
        "n": "o1",
        "b": INSTALL_ID,
        "e": 42,
    }
    assert "typical alert size:" in capsys.readouterr().out


@pytest.mark.parametrize("forbidden", ["mac", "message"])
def test_alert_refuses_fields_that_could_leak_radio_identifiers(forbidden):
    fields = _alert_fields()
    fields[forbidden] = "02:00:00:00:00:01"

    with pytest.raises(ValueError, match="unexpected alert field"):
        encode_alert(
            node="o1",
            install_id=INSTALL_ID,
            fields=fields,
            tq="ntp",
            ir=None,
            key=KEY,
        )


def test_mac_like_message_has_no_allowed_route_into_alert():
    fields = _alert_fields(message="seen 02:00:00:00:00:02 nearby")

    with pytest.raises(ValueError, match="message"):
        encode_alert(
            node="o1",
            install_id=INSTALL_ID,
            fields=fields,
            tq="unk",
            ir=None,
            key=KEY,
        )


@pytest.mark.parametrize(
    "encoded",
    [
        pytest.param(b"not cbor", id="non-cbor"),
        pytest.param(cbor2.dumps([1, 2, 3]), id="list"),
    ],
)
def test_non_map_inputs_are_malformed(encoded):
    with pytest.raises(Malformed):
        decode(encoded, key_for_node=_key_for_node)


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
    encoded = encode_alert(
        node="o1",
        install_id=INSTALL_ID,
        fields=_alert_fields(),
        tq="ntp",
        ir=17,
        key=KEY,
    )
    message = cbor2.loads(encoded)
    message[change] = value

    with pytest.raises(Malformed):
        decode(cbor2.dumps(message, canonical=True), key_for_node=_key_for_node)


def test_missing_required_field_is_malformed():
    encoded = encode_alert(
        node="o1",
        install_id=INSTALL_ID,
        fields=_alert_fields(),
        tq="ntp",
        ir=17,
        key=KEY,
    )
    message = cbor2.loads(encoded)
    del message["e"]

    with pytest.raises(Malformed):
        decode(cbor2.dumps(message, canonical=True), key_for_node=_key_for_node)


def test_oversize_input_is_malformed_before_cbor_decode():
    with pytest.raises(Malformed, match="maximum"):
        decode(b"\x00" * 241, key_for_node=_key_for_node)


def test_wrong_key_and_unknown_node_are_rejected():
    encoded = encode_ack(node="o1", install_id=INSTALL_ID, e=42, key=KEY)

    with pytest.raises(BadSignature):
        decode(encoded, key_for_node=lambda _node: b"x" * 32)
    with pytest.raises(Malformed, match="unknown node"):
        decode(encoded, key_for_node=lambda _node: None)


@pytest.mark.parametrize("encoder", ["alert", "heartbeat", "ack"])
def test_flipping_each_encoded_byte_never_decodes_successfully(encoder):
    if encoder == "alert":
        encoded = encode_alert(
            node="o1",
            install_id=INSTALL_ID,
            fields=_alert_fields(),
            tq="ntp",
            ir=17,
            key=KEY,
        )
    elif encoder == "heartbeat":
        encoded = encode_heartbeat(
            node="o1",
            install_id=INSTALL_ID,
            q=7,
            t=1_800_000_001,
            oq=3,
            ox=1,
            ir=17,
            key=KEY,
        )
    else:
        encoded = encode_ack(node="o1", install_id=INSTALL_ID, e=42, key=KEY)

    for index in range(len(encoded)):
        tampered = bytearray(encoded)
        tampered[index] ^= 0x01
        with pytest.raises((BadSignature, Malformed)):
            decode(bytes(tampered), key_for_node=_key_for_node)


def test_alert_and_heartbeat_enforce_radio_payload_limit():
    long_node = "n" * 181
    with pytest.raises(PayloadTooLarge):
        encode_alert(
            node=long_node,
            install_id=INSTALL_ID,
            fields=_alert_fields(a=None),
            tq="unk",
            ir=None,
            key=KEY,
        )
    with pytest.raises(PayloadTooLarge):
        encode_heartbeat(
            node=long_node,
            install_id=INSTALL_ID,
            q=1,
            t=1,
            oq=1,
            ox=1,
            ir=None,
            key=KEY,
        )
