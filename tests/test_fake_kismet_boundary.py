"""FakeKismetClient filters by last_time the way Kismet does.

Kismet's /devices/last-time drops a device last seen at or before the asked
second (devicetracker.cc: ``if (dev_ts <= ts) return false``).
"""

import json

import pytest

from lynceus.kismet import FakeKismetClient

SEEN = 1_700_000_000


@pytest.mark.parametrize(("since", "found"), [(SEEN - 1, 1), (SEEN, 0), (SEEN + 1, 0)])
def test_a_device_is_returned_only_if_seen_after_since(tmp_path, since, found):
    path = tmp_path / "fx.json"
    record = {
        "kismet.device.base.macaddr": "aa:bb:cc:dd:ee:01",
        "kismet.device.base.type": "Wi-Fi AP",
        "kismet.device.base.first_time": SEEN,
        "kismet.device.base.last_time": SEEN,
    }
    path.write_text(json.dumps([record]), encoding="utf-8")

    assert len(FakeKismetClient(str(path)).get_devices_since(since)) == found
