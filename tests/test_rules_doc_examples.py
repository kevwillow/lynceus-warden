"""Every rule printed in docs/RULES.md has to survive ``lynceus-validate``.

⛔ The page shipped a rule named ``airtag_detected`` whose only pattern was a
Samsung UUID. It parsed, it loaded, and it could never see an AirTag. A reader
who pasted it was relying on a detector that did not exist, and nothing in the
repo compared the examples with what the engine does with them.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from lynceus.ble_classes import ALL_CLASSES, TRACKER_RULES
from lynceus.cli import validate as v

RULES_DOC = Path(__file__).resolve().parents[1] / "docs" / "RULES.md"


def _example_rules() -> list[dict]:
    """Rule entries from the page's fenced YAML blocks."""
    blocks = re.findall(r"^```yaml\n(.*?)^```", RULES_DOC.read_text("utf-8"), re.M | re.S)
    found: list[dict] = []
    for block in blocks:
        data = yaml.safe_load(block)
        entries = data.get("rules") if isinstance(data, dict) else data
        for entry in entries or ():
            if isinstance(entry, dict) and "rule_type" in entry:
                found.append(entry)
    return found


def _class_table() -> dict[str, str]:
    """``{class: the rule the page says alerts on it}`` from the class table."""
    section = RULES_DOC.read_text("utf-8").split("### `ble_device_class`", 1)[1]
    rows = re.findall(r"^\| (`.+?) \| .+ \| (.+?) \|$", section.split("\n### ", 1)[0], re.M)
    return {name: rule.strip("`") for cell, rule in rows for name in re.findall(r"`(\w+)`", cell)}


def test_the_class_table_lists_every_class_and_the_rule_that_ships_for_it():
    """The page is where an operator learns which trackers alert and which do not."""
    shipped = {p: rule.name for rule in TRACKER_RULES for p in rule.patterns}
    assert _class_table() == {label: shipped.get(label, "none") for label in ALL_CLASSES}


def test_the_page_prints_every_shipped_tracker_rule():
    """It tells whoever has the broken AirTag rule to replace it with the one below."""
    printed = {rule["name"]: rule for rule in _example_rules()}
    for shipped in TRACKER_RULES:
        (as_shipped,) = yaml.safe_load("\n".join(shipped.yaml_lines()))
        assert printed.get(shipped.name) == as_shipped


def test_the_page_never_offers_a_service_uuid_rule_as_the_airtag_detector():
    """⛔ The mistake itself. No AirTag sends ``FD5A``, and the first generation
    sends no service UUID at all, so in this section an AirTag may only come up
    as something the rule type cannot find."""
    section = RULES_DOC.read_text("utf-8").split("### `ble_uuid`", 1)[1].split("\n### ", 1)[0]
    about = [p for p in section.split("\n\n") if "AirTag" in p]
    assert about, "the section no longer warns about it"
    for paragraph in about:
        assert "wrong rule type" in paragraph or "never worked" in paragraph, paragraph


def test_the_page_still_has_rule_examples_to_check():
    """Non-vacuity: the check below passes trivially on an empty list."""
    assert len(_example_rules()) >= 8


def test_every_documented_rule_validates_without_a_warning(tmp_path):
    for i, rule in enumerate(_example_rules()):
        path = tmp_path / f"rules{i}.yaml"
        path.write_text(yaml.safe_dump({"rules": [rule]}), encoding="utf-8")
        report = v.validate_rules_yaml(path)
        assert report.issues == (), f"{rule['name']}: {[x.message for x in report.issues]}"
