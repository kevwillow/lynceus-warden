"""Search text is matched literally: `%` and `_` are not wildcards.

The searches built `%{q}%` straight from user input, so a search for `_`
or `%` matched every row. Parameter binding already prevented injection;
this is about results. Audit 2026-12-12.
"""

from __future__ import annotations

import pytest

from lynceus.db import Database


@pytest.fixture
def db(tmp_path):
    d = Database(str(tmp_path / "like.db"))
    d.add_alert(1000, "rulea", None, "plain message", "low")
    d.add_alert(1001, "ruleb", None, "has 100% in it", "low")
    d.add_alert(1002, "rulec", None, "under_score here", "low")
    yield d
    d.close()


@pytest.mark.parametrize(
    ("needle", "expected"),
    [("%", ["has 100% in it"]), ("_", ["under_score here"]), ("plain", ["plain message"])],
)
def test_alert_search_is_literal(db, needle, expected):
    assert sorted(a["message"] for a in db.list_alerts(search=needle)) == expected
    assert sorted(a["message"] for a in db.list_alerts(q=needle)) == expected
