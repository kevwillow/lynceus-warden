#!/usr/bin/env python3
"""Fuzz the BLE advertisement decoders with arbitrary payloads.

Contract: ``ble_odid.decode_serial``, ``ble_odid.decode_service_data``,
``ble_continuity.classify`` and ``ble_continuity.classify_manufacturer_data``
never raise. They run inside the bleak detection callback on bytes any nearby
transmitter controls.
"""

import logging
import sys

import atheris

with atheris.instrument_imports():
    from lynceus import ble_continuity, ble_odid

logging.disable(logging.CRITICAL)


def TestOneInput(data: bytes) -> None:
    if len(data) < 3:
        return
    # Bytes 0-1: company id (little-endian, as on air); byte 2 bit 0: which
    # service UUID; the rest is the payload.
    company_id = int.from_bytes(data[0:2], "little")
    use_odid_uuid = bool(data[2] & 1)
    payload = data[3:]

    ble_odid.decode_serial(payload)
    uuid = ble_odid.ODID_SERVICE_UUID if use_odid_uuid else "0000feaa-0000-1000-8000-00805f9b34fb"
    ble_odid.decode_service_data({uuid: payload})
    ble_continuity.classify(company_id, payload)
    ble_continuity.classify_manufacturer_data({company_id: payload})


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
