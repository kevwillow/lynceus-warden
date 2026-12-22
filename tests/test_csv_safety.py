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


@pytest.mark.parametrize(
    ("value", "text"),
    [(-50, "-50"), (-71.060012, "-71.060012"), (0, "0"), (42.36, "42.36")],
)
def test_real_numbers_are_written_as_numbers(value, text):
    """A Python int or float cannot carry a formula, and quoting it turned every
    signal strength and longitude in a case file into text ('-50) for any tool
    that is not a spreadsheet. Strings stay guarded: "-1" above is still quoted."""
    assert csv_safe_cell(value) == text


@pytest.mark.parametrize("value", [True, float("-inf"), float("nan")])
def test_bools_and_non_finite_floats_are_not_treated_as_numbers(value):
    assert csv_safe_cell(value) == csv_safe_cell(str(value))


def test_a_leading_line_feed_does_not_hide_a_formula():
    assert csv_safe_cell("\n=1+1") == "'\n=1+1"
