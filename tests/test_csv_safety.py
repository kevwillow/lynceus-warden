"""csv_safe_cell: the leading-character formula guard (CWE-1236)."""

from __future__ import annotations

import pytest

from lynceus.csv_safety import csv_safe_cell


@pytest.mark.parametrize("cell", ["=1+1", "+1", "-1", "@SUM(A1)"])
def test_formula_prefixes_are_neutralised(cell):
    assert csv_safe_cell(cell) == "'" + cell


@pytest.mark.parametrize("cell", ["\t=HYPERLINK(1)", "\r=1+1", " =1+1", "  @SUM(A1)"])
def test_tab_cr_and_leading_spaces_do_not_hide_a_formula(cell):
    """OWASP lists tab and CR as formula triggers, and some spreadsheets trim
    leading spaces before evaluating. Blind review 2026-12-12."""
    assert csv_safe_cell(cell).startswith("'")


@pytest.mark.parametrize("cell", ["plain", " plain", "a=b", ""])
def test_ordinary_cells_are_untouched(cell):
    assert csv_safe_cell(cell) == cell


def test_none_stays_empty():
    assert csv_safe_cell(None) == ""
