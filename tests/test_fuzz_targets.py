"""The targets in ``fuzz/`` still fit the code they call.

ClusterFuzzLite runs them on pull requests only. Here each one gets its seeds
once, with a stand-in for atheris, which is not a test dependency.
"""

from __future__ import annotations

import contextlib
import logging
import runpy
import subprocess
import sys
import tempfile
import types
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
TARGETS = sorted(p.stem for p in (REPO / "fuzz").glob("fuzz_*.py"))


@pytest.fixture
def seeds(tmp_path):
    subprocess.run(
        [sys.executable, str(REPO / "fuzz" / "make_seeds.py"), str(REPO), str(tmp_path)],
        check=True,
    )
    return tmp_path


@pytest.mark.parametrize("name", TARGETS)
def test_a_fuzz_target_takes_its_seeds(name, seeds, monkeypatch, tmp_path_factory):
    atheris = types.SimpleNamespace(instrument_imports=contextlib.nullcontext)
    monkeypatch.setitem(sys.modules, "atheris", atheris)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path_factory.mktemp("work")))
    files = sorted((seeds / name).iterdir())
    assert files
    try:
        target = runpy.run_path(str(REPO / "fuzz" / f"{name}.py"))["TestOneInput"]
        for file in files:
            target(file.read_bytes())
    finally:
        logging.disable(logging.NOTSET)  # the targets turn logging off
