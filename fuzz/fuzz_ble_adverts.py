#!/usr/bin/env python3
"""Fuzz the BLE advertisement decoders with arbitrary payloads.

Contract: ``ble_odid.decode_serial``, ``ble_odid.decode_service_data``,
``ble_continuity.classify``, ``ble_continuity.classify_manufacturer_data``,
``ble_trackers.classify_service_data`` and ``ble_classes.classify_advert`` never
raise, and the last two return a ranked label or None. They run inside the bleak
detection callback on bytes any nearby transmitter controls.
"""

import logging
import sys

import atheris

with atheris.instrument_imports():
    from lynceus import ble_classes, ble_continuity, ble_odid, ble_trackers

logging.disable(logging.CRITICAL)

LABELS = frozenset(ble_classes.ALL_CLASSES)
TRACKER_UUIDS = tuple(ble_trackers._DECODERS)


def TestOneInput(data: bytes) -> None:
    if len(data) < 3:
        return
    # Bytes 0-1: company id (little-endian, as on air); byte 2 bit 0: which
    # service UUID for ODID, its other bits which tracker UUID; the rest is the
    # payload.
    company_id = int.from_bytes(data[0:2], "little")
    use_odid_uuid = bool(data[2] & 1)
    payload = data[3:]

    ble_odid.decode_serial(payload)
    uuid = ble_odid.ODID_SERVICE_UUID if use_odid_uuid else "0000feaa-0000-1000-8000-00805f9b34fb"
    ble_odid.decode_service_data({uuid: payload})
    ble_continuity.classify(company_id, payload)
    ble_continuity.classify_manufacturer_data({company_id: payload})

    service_data = {TRACKER_UUIDS[(data[2] >> 1) % len(TRACKER_UUIDS)]: payload}
    # ⛔ Not only "does not raise": a value outside this set would be something
    # read off the air on its way to the database.
    for label in (
        ble_trackers.classify_service_data(service_data),
        ble_classes.classify_advert({company_id: payload}, service_data, tuple(service_data)),
    ):
        assert label is None or label in LABELS, label


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
