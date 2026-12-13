"""A concurrent second "watch" click is refused with ValueError, not a 500.

create_watchful_from_alert checks for an active entry in Python, then INSERTs.
Two writers can both pass the check; the second INSERT then hits migration
028's partial unique index. The handler for that matched the index NAME in the
exception text, which SQLite never includes ("UNIQUE constraint failed:
watchful_recurrence.mac"), so the IntegrityError escaped and the route, which
catches only ValueError, answered 500. Blind review 2026-12-12 (glm 5.2).
"""

from __future__ import annotations

import pytest

from lynceus.db import Database

MAC = "ac:de:48:01:00:00"
T0 = 1_700_000_000


def test_the_losing_writer_gets_value_error_naming_the_winner(tmp_path):
    path = str(tmp_path / "w.db")
    a = Database(path)
    b = Database(path)
    try:
        a.upsert_device(mac=MAC, device_type="wifi", oui_vendor=None, is_randomized=0, now_ts=T0)
        alert = a.add_alert(ts=T0, rule_name="r", mac=MAC, message="m", severity="high")

        # Writer A's pre-check runs before writer B commits.
        real = a.get_active_watchful_recurrence_by_mac
        calls = {"n": 0}

        def stale_first_check(mac):
            calls["n"] += 1
            return None if calls["n"] == 1 else real(mac)

        a.get_active_watchful_recurrence_by_mac = stale_first_check
        winner = b.create_watchful_from_alert(alert, None, T0)
        assert winner is not None

        with pytest.raises(ValueError, match=str(winner)):
            a.create_watchful_from_alert(alert, None, T0 + 1)
    finally:
        a.close()
        b.close()
