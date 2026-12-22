"""The allowlist module must import on a system without `fcntl` (Windows).

Windows is for development only. There, importing and reading must work, and
saving must refuse with a clear message: a save that silently skipped the lock
could lose another process's change.

Each test runs a fresh Python process, because this one has already imported
`fcntl`. Setting `sys.modules["fcntl"] = None` makes `import fcntl` raise
ModuleNotFoundError, as it does on Windows. This does not imitate anything else
about Windows. The real lock is covered by `test_allowlist_concurrent_writes.py`.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

M1 = "ac:de:48:00:00:01"
M2 = "ac:de:48:00:00:02"

BLOCK_FCNTL = f"""
import sys
sys.path.insert(0, {str(SRC)!r})
sys.modules["fcntl"] = None
from pathlib import Path
import lynceus.allowlist as al
"""


def _run_without_fcntl(code: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", BLOCK_FCNTL + code, *args],
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_the_module_imports_without_fcntl():
    result = _run_without_fcntl("print('imported')")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "imported"


def test_reading_still_works_without_fcntl(tmp_path):
    """Readers never take the lock, so they have no reason to refuse."""
    primary = tmp_path / "allowlist.yaml"
    primary.write_text(
        f"entries:\n- pattern: {M1}\n  pattern_type: mac\n", encoding="utf-8"
    )
    result = _run_without_fcntl(
        "print([e.pattern for e in al.load_allowlist(sys.argv[1]).entries])",
        str(primary),
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == repr([M1])


@pytest.mark.parametrize(
    "save",
    [
        f"al.add_ui_entry(ui, al.AllowlistEntry(pattern={M2!r}, pattern_type='mac'))",
        f"al.remove_ui_entry(ui, {M1!r}, 'mac')",
        f"al.bulk_remove_ui_entries(ui, [({M1!r}, 'mac')])",
        # The entry below is dated 2000, so at 1000 the repair would rewrite it.
        "al.repair_future_dated_ui_entries(ui, 1000)",
    ],
    ids=["add", "remove", "bulk_remove", "repair"],
)
def test_saving_without_fcntl_refuses_and_changes_nothing(tmp_path, save):
    ui = tmp_path / "allowlist_ui.yaml"
    before = (
        f"entries:\n- pattern: {M1}\n  pattern_type: mac\n"
        "  added_at: 2000\n  expires_at: 5000\n"
    )
    ui.write_text(before, encoding="utf-8")

    result = _run_without_fcntl(
        f"""
ui = Path(sys.argv[1])
try:
    {save}
except RuntimeError as exc:
    print(exc)
else:
    sys.exit("the save went ahead without a lock")
""",
        str(ui),
    )

    assert result.returncode == 0, result.stderr
    assert "fcntl" in result.stdout
    assert "not saved" in result.stdout
    assert ui.read_text(encoding="utf-8") == before
    assert list(tmp_path.iterdir()) == [ui], "a refused save left a file behind"
