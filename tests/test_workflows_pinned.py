"""Every GitHub Action is pinned to a full commit SHA, and no workflow grants
write access at the top level.

A tag such as ``@v7`` can be moved to other code by whoever controls the action
repository; a SHA cannot. Dependabot (``github-actions`` ecosystem) keeps the
pins current and updates the version comment beside each one. A top-level
``permissions:`` applies to every job, so a write scope there reaches jobs that
never needed it. Both are OpenSSF Scorecard checks (Pinned-Dependencies,
Token-Permissions), 2026-12-13.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

WORKFLOWS = sorted((Path(__file__).resolve().parents[1] / ".github" / "workflows").glob("*.yml"))
USES = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)


def test_there_are_workflows_to_check():
    assert WORKFLOWS


def test_every_action_is_pinned_to_a_commit_sha():
    loose = []
    for wf in WORKFLOWS:
        for ref in USES.findall(wf.read_text(encoding="utf-8")):
            if ref.startswith("./"):
                continue
            _, _, version = ref.partition("@")
            if not re.fullmatch(r"[0-9a-f]{40}", version):
                loose.append(f"{wf.name}: {ref}")
    assert not loose, "actions not pinned to a full SHA: " + ", ".join(loose)


def test_no_workflow_grants_write_at_the_top_level():
    loose = []
    for wf in WORKFLOWS:
        perms = yaml.safe_load(wf.read_text(encoding="utf-8")).get("permissions")
        assert perms is not None, f"{wf.name} has no top-level permissions"
        if isinstance(perms, str):
            if perms != "read-all":
                loose.append(f"{wf.name}: {perms}")
            continue
        loose += [f"{wf.name}: {k}: {v}" for k, v in perms.items() if v != "read"]
    assert not loose, "top-level write scopes: " + ", ".join(loose)


SCRIPTS = WORKFLOWS + sorted((WORKFLOWS[0].parents[2] / ".clusterfuzzlite").glob("*.sh"))
PIP_INSTALL = re.compile(r"\bpip3?\s+install\b(.*)")


def _pip_install_is_pinned(args: str) -> bool:
    """The forms OpenSSF Scorecard's Pinned-Dependencies check accepts."""
    words = args.split()
    if "--require-hashes" in words:
        return True
    if "--no-deps" in words and words[-2:] == ["-e", "."]:
        return True
    return (
        bool(words)
        and all(w.endswith(".whl") or w.startswith("-") for w in words)
        and any(w.endswith(".whl") for w in words)
    )


def test_every_ci_pip_install_is_hash_pinned_or_marked_exempt():
    """A ``pip install`` in CI takes hashed requirements, or installs this
    project with ``--no-deps``, or a wheel. Anything else needs a
    ``# pin-exempt: <why>`` comment on the line above (the weekly drift and
    audit jobs resolve fresh on purpose)."""
    loose = []
    for path in SCRIPTS:
        lines = path.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if line.lstrip().startswith("#"):
                continue
            m = PIP_INSTALL.search(line)
            if not m or _pip_install_is_pinned(m.group(1)):
                continue
            if i and "pin-exempt:" in lines[i - 1]:
                continue
            loose.append(f"{path.name}:{i + 1}: {line.strip()}")
    assert not loose, "unpinned pip installs: " + "; ".join(loose)
