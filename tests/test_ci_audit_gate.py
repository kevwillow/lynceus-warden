"""The two CI checks that decide what a red or green run means.

``weekly.yml``'s audit step is run here exactly as committed, against a fake
``pip-audit``, because its old form (``pip-audit ... || true``) could not fail.
``.github/codeql/drop_test_style_results.py`` edits CodeQL's results before they
are uploaded, so it is checked for dropping one rule in one folder and nothing
else.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
FILTER = ROOT / ".github" / "codeql" / "drop_test_style_results.py"

CLEAN = {"name": "goodpkg", "version": "1.0", "vulns": []}
BAD = {
    "name": "badpkg",
    "version": "2.0",
    "vulns": [{"id": "PYSEC-0000-1", "fix_versions": ["2.1"], "aliases": []}],
}

# Writes the report named in $FAKE_REPORT, or fails without one the way
# pip-audit does when its service is unreachable. Like the real tool, it exits
# 1 for a finding and also 1 for no answer.
FAKE_PIP_AUDIT = """#!{python}
import json, os, sys
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write(" ".join(sys.argv[1:]) + "\\n")
packages = json.loads(os.environ["FAKE_REPORT"])
if packages is None:
    sys.exit("ConnectionError: could not reach the service")
with open(sys.argv[sys.argv.index("-o") + 1], "w") as f:
    json.dump({{"dependencies": packages, "fixes": []}}, f)
sys.exit(1 if any(p.get("vulns") for p in packages) else 0)
"""


def _job(workflow: str, job: str) -> dict:
    return yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"][job]


@pytest.fixture
def run_audit(tmp_path):
    (step,) = [s for s in _job("weekly.yml", "audit")["steps"] if s.get("shell") == "python"]
    fake = tmp_path / "bin" / "pip-audit"
    fake.parent.mkdir()
    fake.write_text(FAKE_PIP_AUDIT.format(python=sys.executable), encoding="utf-8")
    fake.chmod(0o755)
    (tmp_path / "project/lib/python3.11/site-packages").mkdir(parents=True)
    calls = tmp_path / "calls"

    def run(packages):
        env = {
            **os.environ,
            "PATH": f"{fake.parent}{os.pathsep}{os.environ['PATH']}",
            "RUNNER_TEMP": str(tmp_path),
            "RETRY_WAIT_SECONDS": "0",
            "FAKE_REPORT": json.dumps(packages),
            "FAKE_CALLS": str(calls),
        }
        done = subprocess.run(
            [sys.executable, "-c", step["run"]], cwd=ROOT, env=env, capture_output=True, text=True
        )
        return done.returncode, done.stdout, calls.read_text(encoding="utf-8").splitlines()

    return run


def test_clean_dependencies_pass_and_every_lock_file_is_audited(run_audit):
    code, out, calls = run_audit([CLEAN])
    assert code == 0, out
    assert "::error" not in out
    locks = sorted((ROOT / ".github" / "requirements").glob("*.txt"))
    assert locks and len(calls) == len(locks) + 1
    assert "--path" in calls[0]
    for lock in locks:
        assert any(call.endswith(lock.name) for call in calls)


def test_a_known_vulnerability_fails_and_names_package_and_version(run_audit):
    code, out, _ = run_audit([CLEAN, BAD])
    assert code == 1, out
    assert "::error title=Vulnerable dependency::badpkg 2.0" in out
    assert "PYSEC-0000-1, fixed in 2.1" in out
    assert "did not finish" not in out


def test_an_unreachable_service_fails_differently_after_retrying(run_audit):
    code, out, calls = run_audit(None)
    assert code == 2, out
    assert "::error title=Audit did not finish::" in out
    assert "Vulnerable dependency" not in out
    assert sum("--path" in call for call in calls) == 3


@pytest.mark.parametrize(
    "packages", [[], [CLEAN, {"name": "otherpkg", "skip_reason": "not found on PyPI"}]]
)
def test_an_audit_that_looked_at_too_little_is_not_a_pass(run_audit, packages):
    code, out, _ = run_audit(packages)
    assert code == 2, out
    assert "Audit did not finish" in out


def test_our_own_unreleased_version_may_be_skipped(run_audit):
    own = {"name": "lynceus-warden", "skip_reason": "not found on PyPI"}
    code, out, _ = run_audit([CLEAN, own])
    assert code == 0, out


def test_pull_requests_run_the_audit_but_not_the_drift_matrix():
    workflow = yaml.safe_load((WORKFLOWS / "weekly.yml").read_text(encoding="utf-8"))
    # PyYAML reads the bare key `on` as True.
    assert "pyproject.toml" in workflow[True]["pull_request"]["paths"]
    assert workflow["jobs"]["latest-deps"]["if"] == "github.event_name != 'pull_request'"
    assert "if" not in workflow["jobs"]["audit"]


def _result(rule: str, *uris: str) -> dict:
    return {
        "ruleId": rule,
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": u}}} for u in uris],
    }


def test_only_the_style_rule_in_tests_is_dropped(tmp_path):
    keep = [
        _result("py/should-use-with", "src/lynceus/x.py"),
        _result("py/should-use-with", "src/tests/x.py"),
        _result("py/should-use-with", "tests/a.py", "src/lynceus/x.py"),
        _result("py/should-use-with"),
        _result("py/sql-injection", "tests/a.py"),
    ]
    drop = _result("py/should-use-with", "tests/a.py")
    path = tmp_path / "python.sarif"
    before = {"version": "2.1.0", "runs": [{"tool": {}, "results": [drop, *keep]}]}
    path.write_text(json.dumps(before), encoding="utf-8")
    done = subprocess.run([sys.executable, str(FILTER), str(tmp_path)], capture_output=True)
    assert done.returncode == 0, done.stderr
    before["runs"][0]["results"] = keep
    assert json.loads(path.read_text(encoding="utf-8")) == before


def test_no_results_file_is_an_error(tmp_path):
    assert subprocess.run([sys.executable, str(FILTER), str(tmp_path)]).returncode == 1


def test_codeql_filters_before_its_only_upload():
    steps = _job("codeql.yml", "analyze")["steps"]
    names = [s.get("uses", s.get("run", "")) for s in steps]
    order = [
        next(i for i, n in enumerate(names) if part in n)
        for part in ("codeql-action/analyze@", FILTER.name, "codeql-action/upload-sarif@")
    ]
    assert order == sorted(order)
    analyze, _, upload = (steps[i]["with"] if "with" in steps[i] else {} for i in order)
    assert analyze["upload"] == "failure-only"
    assert analyze["category"] == upload["category"]
