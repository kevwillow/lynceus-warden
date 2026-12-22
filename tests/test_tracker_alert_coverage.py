"""A tracker that is decoded, counted, and never alerted on must say so.

⛔ **The upgrade path is the reason this file exists.** An operator's
``rules.yaml`` is theirs: an upgrade never rewrites it. So when the decoder
learns a new tracker network, an existing install starts decoding those tags
and counting them on /settings while its rules still name only the Apple
classes. The card said "ON. A ble_device_class rule is enabled", which was true
and useless: a SmartTag left in someone's car would climb a counter in silence.

``check_no_decoded_class_consumer`` covers the case where NO rule reads the
decoded class. This covers the one where a rule does, and misses some of them.
"""

from __future__ import annotations

import html as html_module
import itertools
import re
import textwrap
import time
from dataclasses import dataclass

import pytest
import yaml

from lynceus.ble_bridge_checks import (
    CHECK_NO_DECODED_CLASS_CONSUMER,
    CHECK_SEPARATED_CLASS_NOT_ALERTING,
    check_bridge_readiness,
    check_tracker_coverage,
)
from lynceus.ble_classes import (
    NEAR_OWNER_CLASSES,
    SEPARATED_CLASSES,
    TRACKER_RULES,
    UNKNOWN_STATE_CLASSES,
)
from lynceus.cli import validate as v
from lynceus.config import BleBridgeConfig, Config
from lynceus.db import Database
from lynceus.rules import load_ruleset

APPLE_ONLY = ("find_my_separated", "find_my")


@dataclass(frozen=True)
class _Rule:
    """The attributes the check reads off ``rules.Rule``, and nothing else."""

    patterns: tuple[str, ...]
    name: str = "trackers"
    rule_type: str = "ble_device_class"
    enabled: bool = True
    shadow: bool = False


APPLE_RULE = _Rule(APPLE_ONLY, name="apple_find_my")


# --- the pure check --------------------------------------------------------


def test_an_apple_only_ruleset_names_every_network_it_misses():
    """The state every existing install is in the day it upgrades."""
    found = check_tracker_coverage([APPLE_RULE])
    assert found.code == CHECK_SEPARATED_CLASS_NOT_ALERTING
    for label in SEPARATED_CLASSES:
        assert (label in found.summary) == (label not in APPLE_ONLY), label


def test_silent_when_every_separated_class_alerts():
    assert check_tracker_coverage([_Rule(SEPARATED_CLASSES)]) is None


def test_a_rule_of_another_type_is_not_coverage():
    """Only ``ble_device_class`` reads the decoded class, whatever a pattern says."""
    other = _Rule(SEPARATED_CLASSES, name="ssids", rule_type="watchlist_ssid")
    found = check_tracker_coverage([other])
    assert all(label in found.summary for label in SEPARATED_CLASSES)
    assert "ssids" not in found.remedy


def test_following_the_advice_fixes_it_and_names_the_right_tracker(tmp_path):
    """⛔ The advice must not be "add them to the patterns of an enabled rule".

    The only such rule an upgraded install has is ``apple_find_my``, and an
    alert is named after the rule that raised it. A SmartTag would be announced
    as an Apple tracker: the mistake FD5A was. So
    the check hands over whole rules, and this pastes them the way a person
    would and reads what comes out.
    """
    from lynceus.kismet import DeviceObservation
    from lynceus.rules import evaluate

    path = tmp_path / "rules.yaml"
    path.write_text(_rule(", ".join(APPLE_ONLY), name="apple_find_my"), encoding="utf-8")
    advice = check_tracker_coverage(load_ruleset(str(path)).rules)
    assert "Line each `-` up with the ones already there" in advice.remedy
    assert "rules_path" in advice.remedy, "does not say which file"
    path.write_text(path.read_text("utf-8") + advice.snippet + "\n", encoding="utf-8")

    ruleset = load_ruleset(str(path))
    assert check_tracker_coverage(ruleset.rules) is None
    for label, word in {
        "smarttag_separated": "Samsung",
        "find_hub_separated": "Google Find Hub",
        "dult_separated": "shared Apple and Google standard",
        # The operator's own rule, untouched: it has no description, so its name.
        "find_my_separated": "apple_find_my",
    }.items():
        obs = DeviceObservation(
            device_type="ble",
            mac="c2:ff:ee:7a:91:0e",
            first_seen=1,
            last_seen=2,
            rssi=-50,
            ssid=None,
            oui_vendor=None,
            is_randomized=True,
            ble_device_class=label,
        )
        (hit,) = evaluate(ruleset, obs, is_new_device=False)
        assert word in hit.message, (label, hit.message)


def test_the_rules_to_paste_need_lining_up_and_the_advice_says_so(tmp_path):
    """⛔ Pasted at the wrong indent, they stop the daemon loading ANY rule.

    The snippet is indented for a list under ``rules:`` by two. A list written at
    the left margin is just as valid, and is how the examples in docs/RULES.md
    look, so the advice has to say to line them up.
    """
    left = (
        "rules:\n- name: apple_find_my\n  rule_type: ble_device_class\n"
        "  severity: med\n  patterns: [find_my_separated, find_my]\n"
    )
    path = tmp_path / "rules.yaml"
    path.write_text(left, encoding="utf-8")
    advice = check_tracker_coverage(load_ruleset(str(path)).rules)

    path.write_text(left + advice.snippet + "\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        load_ruleset(str(path))

    path.write_text(left + textwrap.dedent(advice.snippet) + "\n", encoding="utf-8")
    assert check_tracker_coverage(load_ruleset(str(path)).rules) is None
    assert "lynceus-validate validate" in advice.remedy


def test_the_rules_to_paste_are_the_shipped_ones():
    snippet = check_tracker_coverage([_Rule(("airpods",))]).snippet
    pasted = {r["name"]: r for r in yaml.safe_load(snippet)}
    assert set(pasted) == {r.name for r in TRACKER_RULES}
    for rule in TRACKER_RULES:
        assert tuple(pasted[rule.name]["patterns"]) == rule.patterns
        assert pasted[rule.name]["description"] == rule.description


@pytest.mark.parametrize("state", [{"enabled": False}, {"shadow": True}])
def test_a_rule_that_is_there_but_cannot_alert_is_named_not_pasted_again(state):
    """⛔ Rule names must be unique, and a duplicate stops the daemon loading.

    So a switched-off rule has to be pointed at, never offered a second time.
    """
    rules = [
        APPLE_RULE,
        _Rule(("smarttag_separated",), name="samsung_smarttag", **state),
        _Rule(("find_hub_separated",), name="google_find_hub"),
        _Rule(("dult_separated",), name="shared_standard_tracker"),
    ]
    found = check_tracker_coverage(rules)
    assert "smarttag_separated" in found.summary
    assert "samsung_smarttag" in found.remedy
    assert "already there and cannot alert" in found.remedy
    assert found.snippet is None


def test_a_silenced_rule_that_matches_more_is_not_switched_back_on():
    """⛔ A census in shadow mode names AirPods and passing iPhones too.

    docs/RULES.md suggests exactly that for measuring a street. Telling its owner
    to remove ``shadow: true`` would alert on every one of them, so a rule may be
    woken only if it matches nothing the shipped rule does not.
    """
    census = _Rule(
        ("find_my_separated", "find_my", "find_my_paired", "airpods", "nearby"),
        name="apple_census",
        shadow=True,
    )
    tiles = _Rule(("tile",), name="tiles", enabled=False)
    found = check_tracker_coverage([census, tiles])
    assert "apple_census" not in found.remedy and "tiles" not in found.remedy
    assert "apple_find_my" in found.snippet


@pytest.mark.parametrize(
    ("state", "said"),
    [
        ({"enabled": False}, "`enabled: false`"),
        ({"shadow": True}, "`shadow: true`"),
        ({"enabled": False, "shadow": True}, "`enabled: false` and `shadow: true`"),
    ],
)
def test_the_switches_named_are_the_ones_the_rule_carries(state, said):
    """Removing one of two leaves it silent."""
    rules = [APPLE_RULE, _Rule(("smarttag_separated",), name="samsung_smarttag", **state)]
    assert f"Remove its {said}." in check_tracker_coverage(rules).remedy


def test_a_file_with_no_rules_is_given_the_line_they_go_under(tmp_path):
    """A list with no ``rules:`` above it is a file the daemon cannot load."""
    found = check_tracker_coverage([])
    path = tmp_path / "rules.yaml"
    path.write_text(found.snippet + "\n", encoding="utf-8")
    assert check_tracker_coverage(load_ruleset(str(path)).rules) is None
    assert "in place of any `rules:` line" in found.remedy


def _do_what_it_says(rules: list[dict], advice) -> list[dict]:
    """Follow the remedy's own words, and nothing else, on a parsed rules list."""
    rules = [dict(r, patterns=list(r["patterns"])) for r in rules]
    named = {r["name"]: r for r in rules}
    for name in re.findall(r"Give your rule '(\w+)' another name", advice.remedy):
        named[name]["name"] = f"my_{name}"
    asleep = r"Rule '(\w+)' is already there and cannot alert\. Remove its (.+?)\."
    for name, switches in re.findall(asleep, advice.remedy):
        for switch in re.findall(r"`(\w+): \w+`", switches):
            named[name].pop(switch)
    short = r"Rule '(\w+)' is already there: add (.+?) to its"
    for name, classes in re.findall(short, advice.remedy):
        named[name]["patterns"] += classes.split(", ")
    pasted = yaml.safe_load(advice.snippet) if advice.snippet else []
    return rules + (pasted["rules"] if isinstance(pasted, dict) else pasted)


def test_following_the_advice_always_ends_covered_and_quiet(tmp_path):
    """⛔ Over every state a shipped name can be in, singly and in pairs.

    Covered: the file loads and every separated class alerts. Quiet: nothing that
    was silent about a tag beside its owner has started to speak.
    """
    fd5a = "0000fd5a-0000-1000-8000-00805f9b34fb"
    base = {t.name: {"name": t.name, "rule_type": "ble_device_class", "severity": "med",
                     "patterns": list(t.patterns)} for t in TRACKER_RULES}
    broad = ["find_my_separated", "smarttag_separated", "find_hub_separated", "dult_separated",
             "airpods", "find_my_paired"]

    def states(name):
        r = base[name]
        yield from (
            None, r, {**r, "enabled": False}, {**r, "shadow": True},
            {**r, "enabled": False, "shadow": True}, {**r, "patterns": ["tile"]},
            {**r, "patterns": ["tile"], "enabled": False}, {**r, "patterns": broad, "shadow": True},
            {**r, "rule_type": "ble_uuid", "patterns": [fd5a]},
        )

    def speaks(ruleset):
        """Every class some rule can alert on."""
        able = [r for r in ruleset if r.enabled and not r.shadow]
        return {p for r in able if r.rule_type == "ble_device_class" for p in r.patterns}

    def load(rules):
        path = tmp_path / "rules.yaml"
        path.write_text(yaml.safe_dump({"rules": rules}), encoding="utf-8")
        return load_ruleset(str(path)).rules

    tried = 0
    for first, second in itertools.combinations(base, 2):
        for pair in itertools.product(states(first), states(second)):
            rules = [r for r in pair if r]
            before = load(rules)
            advice = check_tracker_coverage(before)
            after = load(_do_what_it_says(rules, advice))
            assert check_tracker_coverage(after) is None, (rules, advice.remedy)
            woken = speaks(after) - speaks(before)
            assert not woken & {*NEAR_OWNER_CLASSES, "airpods"}, (rules, advice.remedy)
            tried += 1
    assert tried == 6 * 9 * 9


def test_a_rule_with_the_name_but_not_the_class_is_pointed_at_too():
    """A typo in the pattern. Pasting a second rule of that name would fail."""
    rules = [APPLE_RULE, _Rule(("smarttag_seperated",), name="samsung_smarttag")]
    found = check_tracker_coverage(rules)
    assert "'samsung_smarttag' is already there: add smarttag_separated" in found.remedy
    assert "samsung_smarttag" not in {r["name"] for r in yaml.safe_load(found.snippet)}


def test_a_shipped_name_on_another_kind_of_rule_is_freed_not_edited(tmp_path):
    """⛔ Adding a device class to a ``ble_uuid`` rule makes the file invalid.

    Reachable by following our own advice: ``lynceus-validate`` tells whoever
    has the old AirTag rule to reword it for Samsung, and ``samsung_smarttag``
    is the obvious name to give it.
    """
    old = _Rule(
        ("0000fd5a-0000-1000-8000-00805f9b34fb",), name="samsung_smarttag", rule_type="ble_uuid"
    )
    found = check_tracker_coverage([APPLE_RULE, old])
    assert "is already there" not in found.remedy
    assert "'samsung_smarttag'" in found.remedy and "another name" in found.remedy
    offered = yaml.safe_load(found.snippet)
    assert "samsung_smarttag" in {r["name"] for r in offered}

    # And doing what it says gives a file the daemon loads.
    body = [
        {"name": "apple_find_my", "rule_type": "ble_device_class", "severity": "med",
         "patterns": list(APPLE_ONLY)},
        {"name": "samsung_uuid", "rule_type": "ble_uuid", "severity": "med",
         "patterns": list(old.patterns)},
        *offered,
    ]
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump({"rules": body}), encoding="utf-8")
    assert check_tracker_coverage(load_ruleset(str(path)).rules) is None


def test_unread_or_near_owner_classes_are_not_demanded():
    """⛔ Only the classes that SAY "away from the owner" are asked for.

    Nagging an operator into alerting on every Tile in range would build the
    bystander detector this project exists to oppose.
    """
    found = check_tracker_coverage([APPLE_RULE])
    words = set(re.findall(r"[a-z_]+", f"{found.summary} {found.snippet}"))
    assert not words & (set(UNKNOWN_STATE_CLASSES) | set(NEAR_OWNER_CLASSES))


# --- through the readiness gates -------------------------------------------


def _codes(rules, enabled_rule_types=("ble_device_class",)) -> set[str]:
    return {
        w.code
        for w in check_bridge_readiness(
            adapter="hci1",
            kismet_sources=("ble:hci1",),
            enabled_rule_types=enabled_rule_types,
            rules=rules,
        )
    }


def test_the_gate_reports_the_gap():
    assert CHECK_SEPARATED_CLASS_NOT_ALERTING in _codes([APPLE_RULE])
    assert _codes([_Rule(SEPARATED_CLASSES)]) == set()


def test_unknown_rule_state_stays_silent():
    """``None`` means the caller does not know, as in both setup wizards."""
    assert CHECK_SEPARATED_CLASS_NOT_ALERTING not in _codes(None, enabled_rule_types=None)
    # A caller that predates the argument must not start warning either.
    codes = {
        w.code
        for w in check_bridge_readiness(
            adapter="hci1",
            kismet_sources=("ble:hci1",),
            enabled_rule_types=("ble_device_class",),
        )
    }
    assert CHECK_SEPARATED_CLASS_NOT_ALERTING not in codes


def test_a_file_with_no_tracker_rule_at_all_is_handed_every_one():
    """A pip install has no config/rules.yaml to copy them from."""
    (warning,) = check_bridge_readiness(
        adapter="hci1",
        kismet_sources=("ble:hci1",),
        enabled_rule_types=("watchlist_mac",),
        rules=[_Rule((), name="argus_mac", rule_type="watchlist_mac")],
    )
    assert warning.code == CHECK_NO_DECODED_CLASS_CONSUMER
    assert [r["name"] for r in yaml.safe_load(warning.snippet)] == [r.name for r in TRACKER_RULES]


def test_no_consumer_at_all_is_reported_once_not_twice():
    """With no ble_device_class rule the existing warning already says it all."""
    codes = _codes([], enabled_rule_types=("watchlist_mac",))
    assert CHECK_NO_DECODED_CLASS_CONSUMER in codes
    assert CHECK_SEPARATED_CLASS_NOT_ALERTING not in codes


# --- the /settings card, rendered -----------------------------------------


def _settings_html(
    tmp_path, rules_body: str, *, snoozed_until: int | None = None, bridge: bool = True
) -> str:
    from fastapi.testclient import TestClient

    from lynceus.webui.app import create_app

    rules = tmp_path / "rules.yaml"
    rules.write_text(rules_body, encoding="utf-8")
    config = Config(
        db_path=str(tmp_path / "panel.db"),
        ble_bridge=BleBridgeConfig(enabled=bridge),
        rules_path=str(rules),
    )
    db = Database(config.db_path)
    try:
        if snoozed_until is not None:
            db.add_rule_type_snooze("ble_device_class", snoozed_until, int(time.time()) - 10)
        with TestClient(create_app(config, db)) as client:
            response = client.get("/settings")
        assert response.status_code == 200
        return html_module.unescape(response.text)
    finally:
        db.close()


def _rule(patterns: str, extra: str = "", *, name: str = "trackers") -> str:
    return (
        "rules:\n"
        f"  - name: {name}\n"
        "    rule_type: ble_device_class\n"
        "    severity: med\n"
        f"    patterns: [{patterns}]\n"
        f"{extra}"
    )


def test_settings_tells_an_upgraded_install_what_it_does_not_alert_on(tmp_path):
    page = _settings_html(tmp_path, _rule(", ".join(APPLE_ONLY)))
    assert "smarttag_separated" in page
    assert "find_hub_separated" in page
    # The rules to paste, with their line breaks intact.
    pasted = page.split("<pre><code>", 1)[1].split("</code></pre>", 1)[0]
    assert "samsung_smarttag" in {r["name"] for r in yaml.safe_load(pasted)}


def _alerting_row(page: str) -> str:
    """The value printed beside "tracker rules"."""
    value = page.split("tracker rules</dt>", 1)[1].split("<dd>", 1)[1].split("</dd>", 1)[0]
    return " ".join(value.split())


def test_the_row_does_not_say_complete_above_a_list_of_gaps(tmp_path):
    """⛔ One word is what an operator takes away from this card.

    It used to be answered from the rule TYPE alone, so an Apple-only ruleset
    printed ON directly above the networks it does not cover.
    """
    some = _alerting_row(_settings_html(tmp_path, _rule(", ".join(APPLE_ONLY))))
    assert "<strong>INCOMPLETE</strong>" in some
    assert "COMPLETE." not in some.replace("INCOMPLETE", "")

    full = _alerting_row(_settings_html(tmp_path, _rule(", ".join(SEPARATED_CLASSES))))
    assert full.startswith("COMPLETE.")
    assert "INCOMPLETE" not in full


def test_the_row_never_says_on_while_the_bridge_is_off(tmp_path):
    """⛔ The rules can be complete and nothing alert, because nothing listens.

    The row used to say ON with the bridge switched off. It speaks for the rules
    now, and the status row speaks for the bridge.
    """
    covered = _rule(", ".join(SEPARATED_CLASSES))
    row = _alerting_row(_settings_html(tmp_path, covered, bridge=False))
    assert row.startswith("COMPLETE.")
    # Nor does the daemon follow an edit the moment the page does.
    assert "when it restarts" in row
    assert not re.search(r"\bON\b", row)


@pytest.mark.parametrize(
    "body",
    [
        "airpods",
        "find_my_seperated",
        pytest.param((", ".join(SEPARATED_CLASSES), "    shadow: true\n"), id="shadow"),
    ],
)
def test_the_row_says_none_when_no_tracker_can_alert(tmp_path, body):
    """⛔ "Cover some trackers and not others" is false when they cover none.

    A rule of the right type exists in all three, and none of them can alert on
    a single tracker away from its owner.
    """
    rules = _rule(*body) if isinstance(body, tuple) else _rule(body)
    row = _alerting_row(_settings_html(tmp_path, rules))
    assert "<strong>NONE</strong>" in row
    assert "nothing will alert" in row
    assert "COMPLETE" not in row


def test_the_row_does_not_say_complete_while_the_rules_are_snoozed(tmp_path):
    """⛔ A snooze is keyed on the rule TYPE, and every tracker rule shares one.

    A lost SmartTag alerts again at each new address, so snoozing is the natural
    thing to reach for, and it silences AirTags too. The card has to say so.
    """
    covered = _rule(", ".join(SEPARATED_CLASSES))
    now = int(time.time())
    row = _alerting_row(_settings_html(tmp_path, covered, snoozed_until=now + 3600))
    assert row.startswith("<strong>SNOOZED</strong>")
    assert "COMPLETE" not in row
    assert "every tracker rule" in row and 'href="/rules"' in row

    # The control: one that has run out silences nothing.
    row = _alerting_row(_settings_html(tmp_path, covered, snoozed_until=now - 5))
    assert row.startswith("COMPLETE.") and "SNOOZED" not in row


def test_a_snooze_does_not_hide_that_the_rules_miss_trackers_as_well(tmp_path):
    """Two causes, two fixes. Lifting the snooze would leave the gap in place."""
    later = int(time.time()) + 3600
    row = _alerting_row(
        _settings_html(tmp_path, _rule(", ".join(APPLE_ONLY)), snoozed_until=later)
    )
    assert "<strong>SNOOZED</strong>" in row and "<strong>INCOMPLETE</strong>" in row


def test_settings_does_not_offer_a_rule_that_is_there_and_switched_off(tmp_path):
    """A second one of that name would stop the daemon loading any rule."""
    body = _rule(", ".join(APPLE_ONLY), name="apple_find_my") + (
        "  - name: samsung_smarttag\n    rule_type: ble_device_class\n    severity: med\n"
        "    patterns: [smarttag_separated]\n    enabled: false\n"
    )
    page = _settings_html(tmp_path, body)
    assert "Remove its `enabled: false`" in page
    pasted = page.split("<pre><code>", 1)[1].split("</code></pre>", 1)[0]
    assert {r["name"] for r in yaml.safe_load(pasted)} == {
        "google_find_hub", "shared_standard_tracker"
    }


def test_settings_says_the_pasted_airtag_rule_cannot_see_an_airtag(tmp_path):
    """The one page its owner is likely to open. /settings said nothing."""
    page = _settings_html(tmp_path, _DOCUMENTED_AIRTAG_RULE)
    assert "airtag_detected" in page and "belongs to Samsung" in page


def test_settings_is_quiet_when_the_rules_cover_every_network(tmp_path):
    page = _settings_html(tmp_path, _rule(", ".join(SEPARATED_CLASSES)))
    assert "smarttag_separated" not in page


@pytest.mark.parametrize("state", ["    enabled: false\n", "    shadow: true\n"])
def test_a_rule_that_cannot_alert_does_not_count_as_coverage(tmp_path, state):
    """⛔ ``shadow`` and ``enabled: false`` both sit in the file and never alert.

    Counting either as coverage would print a clean card over a silent install.
    """
    body = _rule(", ".join(APPLE_ONLY)) + (
        "  - name: others\n"
        "    rule_type: ble_device_class\n"
        "    severity: med\n"
        "    patterns: [smarttag_separated, find_hub_separated, dult_separated]\n"
        f"{state}"
    )
    assert "smarttag_separated" in _settings_html(tmp_path, body)


# --- lynceus-validate ------------------------------------------------------


def _validate(tmp_path, body: str):
    path = tmp_path / "rules.yaml"
    path.write_text(body, encoding="utf-8")
    return v.validate_rules_yaml(path)


def test_validate_flags_a_class_nothing_decodes(tmp_path):
    """A typo here loads cleanly and never fires, so nothing else would say it."""
    report = _validate(tmp_path, _rule("smarttag_seperated"))
    assert report.valid, "a warning, not an error: the daemon loads this file"
    warnings = [i for i in report.issues if i.severity == "warning"]
    assert len(warnings) == 1
    assert "smarttag_seperated" in warnings[0].message
    assert "smarttag_separated" in (warnings[0].hint or "")


def test_validate_lists_the_classes_when_nothing_is_close(tmp_path):
    report = _validate(tmp_path, _rule("bluetooth"))
    assert "find_my_separated" in (report.issues[0].hint or "")


@pytest.mark.parametrize(
    ("typed", "meant"),
    [
        # Names people reach for. The nearest class by spelling is a wrong answer:
        # "airtags" is three letters from "airpods".
        ("airtags", "find_my_separated"),
        ("AirTag", "find_my_separated"),
        ("FindMy", "find_my_separated"),
        ("apple", "find_my_separated"),
        ("SmartTag", "smarttag_separated"),
        ("smart_tag", "smarttag_separated"),
        ("samsung", "smarttag_separated"),
        ("google", "find_hub_separated"),
        ("hub_separated", "find_hub_separated"),
        ("dult", "dult_separated"),
        # Typos and other spellings of a real one.
        ("find_my_seperated", "find_my_separated"),
        ("Find-My-Separated", "find_my_separated"),
        ("smarttag_conected", "smarttag_connected"),
        ("airpod", "airpods"),
        ("tiles", "tile"),
    ],
)
def test_validate_suggests_a_class_that_does_what_was_meant(tmp_path, typed, meant):
    """⛔ Following the hint is what people do, and the result validates clean.

    "Did you mean 'airpods'?" turned an AirTag rule into one that announces every
    pair of earbuds and never an AirTag.
    """
    (issue,) = _validate(tmp_path, _rule(f'"{typed}"')).issues
    assert issue.hint.startswith(f"Did you mean {meant!r}?")


def test_both_checks_read_every_pattern_of_a_rule(tmp_path):
    """Adding a class to a rule that works is where the typo is easiest to miss."""
    (issue,) = _validate(tmp_path, _rule("find_my_separated, smarttag_seperated")).issues
    assert "smarttag_seperated" in issue.message
    two = _DOCUMENTED_AIRTAG_RULE.replace(
        "    description:", "      - 0000FEED-0000-1000-8000-00805F9B34FB\n    description:"
    )
    (issue,) = _validate(tmp_path, two).issues
    assert "FD5A" in issue.message


def test_validate_does_not_guess_when_nothing_fits(tmp_path):
    for typed in ("tag", "bike", "bluetooth", "separated"):
        (issue,) = _validate(tmp_path, _rule(typed)).issues
        assert "Did you mean" not in issue.hint
        # The four that alert on a tracker away from its owner come first.
        assert issue.hint.index("dult_separated") < issue.hint.index("airpods")


def test_validate_accepts_every_class_that_is_decoded(tmp_path):
    from lynceus.ble_classes import ALL_CLASSES

    assert _validate(tmp_path, _rule(", ".join(ALL_CLASSES))).issues == ()


#: Verbatim from docs/RULES.md as shipped through 1.6.0. Anyone who pasted it
#: believes they have an AirTag alert.
_DOCUMENTED_AIRTAG_RULE = """\
rules:
  - name: airtag_detected
    rule_type: ble_uuid
    severity: high
    patterns:
      - 0000FD5A-0000-1000-8000-00805F9B34FB   # Apple AirTag service UUID
    description: AirTag-class BLE tracker observed
"""


def test_validate_catches_the_airtag_rule_the_docs_used_to_ship(tmp_path):
    report = _validate(tmp_path, _DOCUMENTED_AIRTAG_RULE)
    warnings = [i for i in report.issues if i.severity == "warning"]
    assert len(warnings) == 1
    assert "airtag_detected" in warnings[0].message
    assert "Samsung" in warnings[0].message
    assert "apple_find_my" in (warnings[0].hint or "")
    assert "docs/RULES.md" in (warnings[0].hint or ""), "names a rule and not where to find it"


@pytest.mark.parametrize(
    ("name", "description"),
    [
        ("samsung_tags", "Samsung Find device nearby"),
        # Following our own hint and then explaining yourself must not re-trip it.
        ("samsung", "Samsung SmartTag (not an Apple AirTag)"),
        # "apple" inside another word is not Apple.
        ("pineapple_van", "seen on the van"),
    ],
)
def test_validate_leaves_a_rule_that_does_not_claim_to_be_apples_alone(
    tmp_path, name, description
):
    body = _DOCUMENTED_AIRTAG_RULE.replace("airtag_detected", name).replace(
        "AirTag-class BLE tracker observed", description
    )
    assert _validate(tmp_path, body).issues == ()


@pytest.mark.parametrize(
    "name",
    [
        "my_airtag", "find_my_alert", "Find My alert", "apple_tags", "AirTag",
        "air_tag_nearby", "Air Tag nearby", "air-tag", "findmy_alert", "FindMy tag",
        "find-my", "MyAirTag", "isAppleTag",
    ],
)
def test_validate_catches_the_same_rule_under_other_names(tmp_path, name):
    body = _DOCUMENTED_AIRTAG_RULE.replace("airtag_detected", name).replace(
        "AirTag-class BLE tracker observed", "tracker"
    )
    assert len(_validate(tmp_path, body).issues) == 1


def test_validate_still_flags_a_renamed_rule_whose_description_says_airtag(tmp_path):
    """⛔ The description is what the alert says, so renaming is only half of it."""
    body = _DOCUMENTED_AIRTAG_RULE.replace("airtag_detected", "samsung_tags")
    (issue,) = _validate(tmp_path, body).issues
    assert "description" in issue.hint
