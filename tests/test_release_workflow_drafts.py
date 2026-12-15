"""The tag run makes a DRAFT release with SHA256SUMS, and only publishing uploads to PyPI.

Kev signs SHA256SUMS on his hardware key while the release is a draft:
immutable releases cannot gain files once published. So the workflow must
never publish, and the PyPI upload must wait for Kev's publish
(`release: published`). The upload job stays in packaging.yml because
PyPI's trusted publisher names that file.
"""

from __future__ import annotations

from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "packaging.yml"


def _load():
    text = WF.read_text(encoding="utf-8")
    return text, yaml.safe_load(text)


def test_publishing_the_release_triggers_this_workflow():
    _, wf = _load()
    on = wf[True]  # PyYAML reads the bare key `on` as True
    assert on["release"] == {"types": ["published"]}


def test_the_tag_run_creates_a_draft_with_sha256sums():
    _, wf = _load()
    script = "\n".join(s.get("run", "") for s in wf["jobs"]["release"]["steps"])
    create = [line for line in script.splitlines() if "gh release create" in line]
    assert len(create) == 1
    assert "--draft" in create[0]
    assert "SHA256SUMS" in script.split("gh release create", 1)[1].split("\n\n", 1)[0]
    assert "sha256sum" in script
    assert "gh release edit" not in script and "--draft=false" not in script


def test_the_release_job_does_not_run_again_on_publish():
    _, wf = _load()
    assert "github.event_name == 'push'" in wf["jobs"]["release"]["if"]
    assert wf["jobs"]["wheel-install"]["if"] == "github.event_name != 'release'"


def test_pypi_runs_only_on_publish_and_checks_the_sums():
    _, wf = _load()
    job = wf["jobs"]["pypi"]
    assert job["if"] == "github.event_name == 'release' && github.event.action == 'published'"
    assert "needs" not in job
    assert job["environment"]["name"] == "pypi"
    script = "\n".join(s.get("run", "") for s in job["steps"])
    assert "sha256sum --check" in script
    assert job["steps"][-1]["uses"].startswith("pypa/gh-action-pypi-publish@")
