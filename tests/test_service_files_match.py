"""The two sets of systemd files must not drift apart by accident.

``systemd/`` is what ``install.sh --system`` installs. ``deploy/`` is for the
manual wheel install described in ``deploy/README.md``. Both run the same two
programs, so a setting added to one set and forgotten in the other is usually a
mistake.

Every difference must be listed in ``ON_PURPOSE`` with both values. An entry
that no longer matches the files also fails, so the list cannot go stale. A file
that exists only in ``systemd/`` is fine: the manual install does not cover the
refresh timer, for example.

These tests read the files as text. They cannot show that a unit starts; the
``integrity / systemd-units`` CI job checks that systemd accepts them.
"""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SYSTEMD_DIR = REPO_ROOT / "systemd"
DEPLOY_DIR = REPO_ROOT / "deploy"

PAIRED_UNITS = ("lynceus.service", "lynceus-ui.service")

# Text for people. It changes nothing about how the service runs.
IGNORED = {("Unit", "Description"), ("Unit", "Documentation")}

# Settings that hold a set of names, where order and line breaks don't matter.
UNORDERED = {"After", "Wants", "ReadWritePaths", "RestrictAddressFamilies"}

# (file, section, setting): (value in systemd/, value in deploy/).
# None means the setting is absent from that file.
ON_PURPOSE = {
    # install.sh builds a venv under /opt; the manual install uses pip's
    # default location.
    ("lynceus.service", "Service", "ExecStart"): (
        "/opt/lynceus/.venv/bin/lynceus --config /etc/lynceus/lynceus.yaml",
        "/usr/local/bin/lynceus --config /etc/lynceus/lynceus.yaml",
    ),
    ("lynceus-ui.service", "Service", "ExecStart"): (
        "/opt/lynceus/.venv/bin/lynceus-ui --config /etc/lynceus/lynceus.yaml",
        "/usr/local/bin/lynceus-ui --config /etc/lynceus/lynceus.yaml",
    ),
    # The manual install lets the UI run without the daemon.
    ("lynceus-ui.service", "Unit", "Wants"): (
        "lynceus.service network-online.target",
        "network-online.target",
    ),
}
for _unit, _log, _memory, _cpu in (
    ("lynceus.service", "daemon", "256M", "50%"),
    ("lynceus-ui.service", "ui", "128M", "25%"),
):
    ON_PURPOSE.update(
        {
            # Only the manual install has a step that creates this file.
            (_unit, "Service", "EnvironmentFile"): (None, "-/etc/lynceus/lynceus.env"),
            # install.sh logs to files; the manual install logs to the journal.
            (_unit, "Service", "StandardOutput"): (f"append:/var/log/lynceus/{_log}.log", None),
            (_unit, "Service", "StandardError"): (f"append:/var/log/lynceus/{_log}.err", None),
            # install.sh creates both directories itself. In the manual install
            # systemd creates them, and LogsDirectory= also makes
            # /var/log/lynceus writable, so ReadWritePaths= need not name it.
            (_unit, "Service", "ReadWritePaths"): (
                "/var/lib/lynceus /var/log/lynceus",
                "/var/lib/lynceus",
            ),
            (_unit, "Service", "StateDirectory"): (None, "lynceus"),
            (_unit, "Service", "StateDirectoryMode"): (None, "0750"),
            (_unit, "Service", "LogsDirectory"): (None, "lynceus"),
            (_unit, "Service", "LogsDirectoryMode"): (None, "0750"),
            # Not settled: whether install.sh's units should have limits, and
            # which, is the owner's decision. Update these when it is made.
            (_unit, "Service", "MemoryMax"): (None, _memory),
            (_unit, "Service", "CPUQuota"): (None, _cpu),
        }
    )


def _parse_unit(text: str) -> dict[tuple[str, str], str]:
    """``{(section, setting): value}``.

    Repeated settings are joined with a space. An empty value clears what came
    before it, as systemd does for list settings.
    """
    values: dict[tuple[str, str], list[str]] = {}
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        assert not line.endswith("\\"), f"line continuation is not supported here: {raw!r}"
        if line.startswith("["):
            section = line.strip("[]")
            continue
        name, _, value = line.partition("=")
        key = (section, name.strip())
        if value.strip():
            values.setdefault(key, []).append(value.strip())
        else:
            values[key] = []
    return {
        key: " ".join(sorted(" ".join(parts).split()) if key[1] in UNORDERED else parts)
        for key, parts in values.items()
    }


def _differences(unit: str, installed: str, manual: str) -> dict:
    ours, theirs = _parse_unit(installed), _parse_unit(manual)
    return {
        (unit, *key): (ours.get(key), theirs.get(key))
        for key in (ours.keys() | theirs.keys()) - IGNORED
        if ours.get(key) != theirs.get(key)
    }


def _read(directory: Path, unit: str) -> str:
    return (directory / unit).read_text(encoding="utf-8")


@pytest.mark.parametrize("unit", PAIRED_UNITS)
def test_the_two_sets_differ_only_on_purpose(unit):
    found = _differences(unit, _read(SYSTEMD_DIR, unit), _read(DEPLOY_DIR, unit))
    expected = {key: value for key, value in ON_PURPOSE.items() if key[0] == unit}

    problems = []
    for key in sorted(found.keys() | expected.keys()):
        if found.get(key) != expected.get(key):
            problems.append(
                f"[{key[1]}] {key[2]}: (systemd/, deploy/) is {found.get(key, 'the same')}, "
                f"ON_PURPOSE says {expected.get(key, 'no difference')}"
            )
    assert not problems, (
        f"{unit} differs between systemd/ and deploy/. Change both files, or update "
        "ON_PURPOSE and say why:\n  " + "\n  ".join(problems)
    )


def test_every_deploy_unit_is_compared():
    """A new unit in deploy/ must be compared too. systemd/ may hold more."""
    assert {path.name for path in DEPLOY_DIR.glob("*.service")} == set(PAIRED_UNITS)


@pytest.mark.parametrize("directory", [SYSTEMD_DIR, DEPLOY_DIR], ids=lambda path: path.name)
@pytest.mark.parametrize("unit", PAIRED_UNITS)
def test_units_do_not_need_an_optional_group(directory, unit):
    """systemd refuses to start a unit that names a group the machine lacks.

    ``bluetooth`` normally comes with the BlueZ package, so naming it here would
    stop Lynceus on a machine without Bluetooth. BlueZ's own D-Bus policy lets
    any local user call it, so the passive scan does not need the group.
    """
    assert ("Service", "SupplementaryGroups") not in _parse_unit(_read(directory, unit))


@pytest.mark.parametrize(
    ("installed", "manual", "expected"),
    [
        ("[Service]\nA=1\n", "[Service]\nA=1\n", {}),
        ("[Service]\nA=1\n", "[Service]\nA=2\n", {("u", "Service", "A"): ("1", "2")}),
        ("[Service]\nA=1\n", "[Service]\n# A=1\n", {("u", "Service", "A"): ("1", None)}),
        ("[Service]\nA=1\n", "[Unit]\nA=1\n[Service]\n", {
            ("u", "Service", "A"): ("1", None),
            ("u", "Unit", "A"): (None, "1"),
        }),
        ("[Unit]\nAfter=a b\n", "[Unit]\nAfter=b\nAfter=a\n", {}),
        ("[Unit]\nAfter=a\n", "[Unit]\nAfter=b\nAfter=\nAfter=a\n", {}),
        ("[Unit]\nDescription=x\n", "[Unit]\nDescription=y\n", {}),
    ],
    ids=["same", "value", "commented-out", "section", "order", "cleared", "description"],
)
def test_the_comparison_itself(installed, manual, expected):
    assert _differences("u", installed, manual) == expected
