#!/usr/bin/env python3
"""Write a seed corpus per fuzz target into OUT_DIR, from files already in the repo.

Usage: make_seeds.py REPO_ROOT OUT_DIR

Seeds come from tracked test fixtures and the bundled watchlist, which the
identifier-hygiene check already covers, so nothing captured is added here.
"""

import json
import pathlib
import sys

repo = pathlib.Path(sys.argv[1])
out = pathlib.Path(sys.argv[2])

kismet = out / "fuzz_kismet_device"
kismet.mkdir(parents=True, exist_ok=True)
n = 0
for name in ("kismet_devices.json", "dev_kismet.json", "integration_kismet_t1.json"):
    for record in json.loads((repo / "tests/fixtures" / name).read_text()):
        # One flags byte first (all three on), then the record.
        (kismet / f"seed{n}").write_bytes(b"\x07" + json.dumps(record).encode())
        n += 1

ble = out / "fuzz_ble_adverts"
ble.mkdir(parents=True, exist_ok=True)
# Apple company id, Find My type; an ODID-shaped service payload.
# Layout: company id (2 bytes LE), UUID selector, payload.
(ble / "apple").write_bytes(b"\x4c\x00\x00" + bytes([0x12, 0x19]) + bytes(25))
(ble / "odid").write_bytes(b"\x00\x00\x01" + bytes([0x0D, 0x00, 0x02]) + bytes(25))
# One per tracker network. The selector byte is the decoder's index, shifted
# past the ODID bit; see TRACKER_UUIDS in fuzz_ble_adverts.py.
for index, payload in enumerate(
    (
        b"\x12" + bytes(19),  # Samsung SmartTag, lost
        b"\x41" + bytes(21),  # Google Find Hub, separated
        b"\x01\x00",  # shared standard, separated
        b"\x02\x00" + bytes(8),  # Tile
    )
):
    (ble / f"tracker{index}").write_bytes(bytes([0x00, 0x00, index << 1]) + payload)

argus = out / "fuzz_argus_csv"
argus.mkdir(parents=True, exist_ok=True)
with open(repo / "src/lynceus/data/default_watchlist.csv", "rb") as f:
    head = b"".join(f.readline() for _ in range(40))
(argus / "watchlist_head").write_bytes(head)
