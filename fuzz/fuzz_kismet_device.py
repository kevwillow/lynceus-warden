#!/usr/bin/env python3
"""Fuzz the Kismet device parser with arbitrary JSON.

Contract (``lynceus.kismet.parse_kismet_device``): it must not raise, because
anything that escapes stops capture. The public function has a catch-all net,
so this target calls the inner ``_parse_kismet_device``: a raise there is
caught in production but logged as "a defect in the parser", which is exactly
what a fuzzer should report.
"""

import json
import logging
import sys

import atheris

with atheris.instrument_imports():
    from lynceus import kismet

logging.disable(logging.CRITICAL)


def TestOneInput(data: bytes) -> None:
    if not data:
        return
    # Byte 0 picks the three capture flags; the rest is the JSON document.
    flags = data[0]
    try:
        doc = json.loads(data[1:])
    except (ValueError, RecursionError):
        return  # not JSON: Kismet's response.json() would have raised first
    records = doc if isinstance(doc, list) else [doc]
    for raw in records:
        if not isinstance(raw, dict):
            continue
        kismet._parse_kismet_device(
            raw,
            capture_probe_ssids=bool(flags & 1),
            capture_ble_name=bool(flags & 2),
            evidence_capture_enabled=bool(flags & 4),
            log=kismet.logger.log,
        )


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
