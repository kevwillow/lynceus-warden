"""Web setup, reconfigure mode: Apply must write the heartbeat setting that the
review page shows.

The heartbeat question is on step 9 (ntfy). An operator who declines ntfy on
step 7 is sent straight to step 10 and is never asked. In that case the setting
already in ``lynceus.yaml`` must be kept, and the review page, the JSON preview
and the file Apply writes must all say the same thing. When the operator does
answer, the answer always wins over the old setting.

These tests go through the real routes from step 1 to Apply and run the real
``apply_config``. Nothing is put into the session by hand, because the bug was
about which answers a real run leaves out.
"""

from __future__ import annotations

import re
import time

import pytest
import yaml
from fastapi.testclient import TestClient

from lynceus.setup.core import apply_config
from lynceus.setup.web import review, steps_capture
from lynceus.setup.web.app import create_wizard_app

pytestmark = pytest.mark.webui

TOKEN = "test-setup-token-fixed-for-apply-heartbeat-1234567890"


class _Wizard:
    """A browser-like walk through the setup pages."""

    def __init__(self, client: TestClient, app, target):
        self.client = client
        self.app = app
        self.target = target

    def post(self, path: str, goes_to: str, **form) -> None:
        self.client.get(path)
        form["_csrf"] = self.client.cookies.get("lynceus_csrf")
        resp = self.client.post(path, data=form)
        assert resp.status_code == 303, (path, resp.status_code, resp.text[:500])
        assert resp.headers["location"] == goes_to

    def steps_1_to_6(self) -> None:
        # Port 1 has nothing listening, so Apply's own check of the Kismet
        # sources can never reach a real Kismet running on this machine.
        self.post("/step/1", "/step/2", kismet_url="http://127.0.0.1:1")
        self.post("/step/2", "/step/3", kismet_api_key="ABCDEF0123456789XYZ")
        self.post("/step/3", "/step/4", action="continue")
        # confirm_sources: this machine's own Kismet setup must not matter here.
        self.post("/step/4", "/step/5", manual_source="wlan0", confirm_sources="1")
        self.post("/step/5", "/step/6", probe_ssids="no")
        self.post("/step/6", "/step/7", ble_friendly_names="yes")

    def decline_ntfy(self) -> None:
        self.post("/step/7", "/step/10", ntfy_url="")

    def configure_ntfy(self) -> None:
        self.post("/step/7", "/step/8", ntfy_url="https://ntfy.example.org")
        self.post("/step/8", "/step/9", ntfy_topic="lynceus-feedface")

    def answer_heartbeat(self, on: bool) -> None:
        # An unticked box sends no field, exactly as a browser does it.
        box = {"heartbeat_enabled": "on"} if on else {}
        self.post("/step/9", "/step/10", action="continue", **box)

    def steps_10_to_12(self) -> None:
        self.post("/step/10", "/step/11", min_rssi="-70")
        self.post(
            "/step/11",
            "/step/12",
            severity_path=str(self.target.parent / "severity_overrides.yaml"),
        )
        self.post("/step/12", "/review", argus_mode="skip")

    def review_page_heartbeat(self) -> bool:
        page = self.client.get("/review")
        assert page.status_code == 200
        shown = re.search(r"<dt>heartbeat</dt>\s*<dd>\s*(ON|OFF)\b", page.text)
        assert shown, "the review page no longer shows a heartbeat row"
        return shown.group(1) == "ON"

    def preview_heartbeat(self) -> bool:
        preview = self.client.get("/apply-preview.json")
        assert preview.status_code == 200, preview.text
        return preview.json()["config"]["heartbeat_enabled"]

    def applied_heartbeat(self) -> bool:
        """Press Apply, wait for it to finish, and read the file it wrote."""
        self.post("/apply", "/apply-progress")
        session = self.app.state.session_store.get_or_create(TOKEN)
        deadline = time.monotonic() + 15
        while session.apply_state == "running" and time.monotonic() < deadline:
            time.sleep(0.02)
        assert session.apply_state == "completed", session.apply_report
        written = yaml.safe_load(self.target.read_text(encoding="utf-8"))
        # Proof that the file really was rewritten: the old one had no RSSI.
        assert written["min_rssi"] == -70
        return written["heartbeat_enabled"]


@pytest.fixture
def start(tmp_path, monkeypatch):
    """``start(old)`` opens a --reconfigure run over a file holding ``old``."""

    def no_bundled_import(config, **kwargs):
        return apply_config(config, **kwargs, run_bundled_import=False)

    monkeypatch.setattr(review, "apply_config", no_bundled_import)
    clients = []

    def _start(old: bool) -> _Wizard:
        target = tmp_path / "lynceus.yaml"
        target.write_text(
            "kismet_url: http://127.0.0.1:1\n"
            f"heartbeat_enabled: {str(old).lower()}\n",
            encoding="utf-8",
        )
        app = create_wizard_app(
            setup_token=TOKEN,
            scope="user",
            target_path=target,
            reconfigure=True,
            skip_probes=True,
        )
        client = TestClient(
            app, follow_redirects=False, cookies={"lynceus_setup_token": TOKEN}
        )
        client.__enter__()
        clients.append(client)
        return _Wizard(client, app, target)

    yield _start
    for client in clients:
        client.__exit__(None, None, None)


@pytest.mark.parametrize("old", [True, False])
def test_apply_keeps_the_old_heartbeat_when_ntfy_is_declined(start, old):
    wizard = start(old)
    wizard.steps_1_to_6()
    wizard.decline_ntfy()
    wizard.steps_10_to_12()
    assert wizard.preview_heartbeat() is old
    assert wizard.applied_heartbeat() is old


def test_apply_keeps_the_old_heartbeat_when_step_9_is_jumped_over(start):
    """ntfy is set up, but the operator opens /step/10 by its address."""
    wizard = start(True)
    wizard.steps_1_to_6()
    wizard.configure_ntfy()
    wizard.steps_10_to_12()
    assert wizard.applied_heartbeat() is True


@pytest.mark.parametrize("old", [True, False])
def test_review_page_shows_the_heartbeat_apply_will_write(start, old):
    wizard = start(old)
    wizard.steps_1_to_6()
    wizard.decline_ntfy()
    wizard.steps_10_to_12()
    assert wizard.review_page_heartbeat() is old


def test_review_page_shows_the_kept_heartbeat_while_the_config_is_invalid(start):
    """With an ntfy address and no topic yet, the review page has errors to
    show, but the heartbeat row must still not claim the old setting is off."""
    wizard = start(True)
    wizard.post("/step/7", "/step/8", ntfy_url="https://ntfy.example.org")
    assert "validation errors" in wizard.client.get("/review").text
    assert wizard.review_page_heartbeat() is True


@pytest.mark.parametrize("old", [True, False])
@pytest.mark.parametrize("answer", [True, False])
def test_the_operators_answer_beats_the_old_heartbeat(start, old, answer):
    wizard = start(old)
    wizard.steps_1_to_6()
    wizard.configure_ntfy()
    wizard.answer_heartbeat(answer)
    wizard.steps_10_to_12()
    assert wizard.review_page_heartbeat() is answer
    assert wizard.preview_heartbeat() is answer
    assert wizard.applied_heartbeat() is answer


@pytest.mark.parametrize("skip_probes", [True, False])
@pytest.mark.parametrize("old", [True, False])
def test_step_9_box_starts_from_the_old_setting(start, monkeypatch, old, skip_probes):
    """Pressing Continue without touching the box must keep the setting."""
    monkeypatch.setattr(steps_capture, "probe_ntfy", lambda url, topic: (True, None))
    wizard = start(old)
    wizard.app.state.skip_probes = skip_probes
    wizard.steps_1_to_6()
    wizard.configure_ntfy()
    box = re.search(r'<input[^>]*name="heartbeat_enabled"[^>]*>', wizard.client.get("/step/9").text)
    assert box, "step 9 no longer shows the heartbeat box"
    ticked = re.search(r"\bchecked\b", box.group(0)) is not None
    assert ticked is old
    wizard.answer_heartbeat(ticked)
    wizard.steps_10_to_12()
    assert wizard.applied_heartbeat() is old


@pytest.mark.parametrize(
    ("old_file", "ticked"),
    [
        (b"heartbeat_enabled: 'true'\n", True),
        (b"heartbeat_enabled: 1\n", True),
        (b"heartbeat_enabled: 'false'\n", False),
        (b"heartbeat_enabled: maybe\n", False),
        (b"# caf\xe9\nheartbeat_enabled: true\n", False),
        (b"heartbeat_enabled: true\nx: 2026-13-45\n", False),
        (b"- a list\n", False),
        (b"", False),
    ],
)
def test_setup_finishes_whatever_the_old_file_holds(start, old_file, ticked):
    """Setup is how an operator repairs a broken file, so it must not crash on one."""
    wizard = start(True)
    wizard.target.write_bytes(old_file)
    wizard.steps_1_to_6()
    wizard.configure_ntfy()
    page = wizard.client.get("/step/9")
    assert page.status_code == 200
    box = re.search(r'<input[^>]*name="heartbeat_enabled"[^>]*>', page.text)
    assert box and (re.search(r"\bchecked\b", box.group(0)) is not None) is ticked
    wizard.answer_heartbeat(ticked)
    wizard.steps_10_to_12()
    assert wizard.applied_heartbeat() is ticked


def test_step_9_box_shows_the_answer_given_this_time(start):
    """Going back to step 9 shows the new answer, not the old file's."""
    wizard = start(True)
    wizard.steps_1_to_6()
    wizard.configure_ntfy()
    wizard.answer_heartbeat(False)
    page = wizard.client.get("/step/9").text
    box = re.search(r'<input[^>]*name="heartbeat_enabled"[^>]*>', page)
    assert box and not re.search(r"\bchecked\b", box.group(0))
