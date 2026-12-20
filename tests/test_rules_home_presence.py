"""home_presence is configured in the web UI; rules.yaml must refuse it."""

from __future__ import annotations

import pytest

from lynceus.rules import Rule, RuleHit, load_ruleset


def test_rules_yaml_refuses_home_presence_and_points_at_the_ui(tmp_path):
    p = tmp_path / "rules.yaml"
    p.write_text("rules:\n  - name: hp\n    rule_type: home_presence\n    severity: high\n")
    with pytest.raises(Exception, match="web UI"):
        load_ruleset(str(p))


def test_rule_model_refuses_home_presence():
    with pytest.raises(ValueError, match="web UI"):
        Rule(name="hp", rule_type="home_presence", severity="high")


def test_a_home_presence_hit_validates():
    hit = RuleHit(
        rule_name="home_presence", rule_type="home_presence", severity="high",
        message="m", mac="0a:00:00:00:00:01",
    )
    assert hit.rule_type == "home_presence"
