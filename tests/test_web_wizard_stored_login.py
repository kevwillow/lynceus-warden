"""The web wizard's two address pages never show a stored or typed password."""

from __future__ import annotations

import contextlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lynceus.setup.web.app import create_wizard_app

pytestmark = pytest.mark.webui

TOKEN = "made-up-setup-token-for-this-test-1234567890"
PASSWORD = "hunter2-made-up"
STORED = f"http://watcher:{PASSWORD}@pi.invalid:2501"
SHOWN = "http://pi.invalid:2501"

#: (step, form field, where a good address leads)
PAGES = {"kismet": (1, "kismet_url", "/step/2"), "ntfy": (7, "ntfy_url", "/step/8")}


@contextlib.contextmanager
def _page(name):
    step, field, onward = PAGES[name]
    app = create_wizard_app(setup_token=TOKEN, scope="user", target_path=Path("unused.yaml"))
    with TestClient(app, follow_redirects=False, cookies={"lynceus_setup_token": TOKEN}) as web:
        web.get(f"/step/{step}?token={TOKEN}")
        csrf = web.cookies.get("lynceus_csrf")

        class Page:
            def post(self, url, **extra):
                data = {field: url, "_csrf": csrf, **extra}
                return web.post(f"/step/{step}?token={TOKEN}", data=data)

            def get(self):
                return web.get(f"/step/{step}").text

            def stored(self):
                return app.state.session_store.get(TOKEN).answers[field]

            def accepts(self, url, **extra):
                resp = self.post(url, **extra)
                assert resp.status_code == 303, resp.text
                assert resp.headers["location"].startswith(onward)
                return self.stored()

        yield Page()


@pytest.mark.parametrize("name", PAGES)
def test_reopening_shows_no_password_and_resubmitting_keeps_it(name):
    with _page(name) as page:
        page.accepts(STORED)
        for _ in range(2):
            shown = page.get()
            assert PASSWORD not in shown and f'value="{SHOWN}"' in shown
            assert page.accepts(SHOWN) == STORED


@pytest.mark.parametrize("name", PAGES)
def test_the_error_page_shows_no_password(name):
    with _page(name) as page:
        resp = page.post(f"ftp://watcher:{PASSWORD}@pi.invalid")
        assert resp.status_code == 200 and PASSWORD not in resp.text
        assert 'value="ftp://pi.invalid"' in resp.text


NOTE = (
    "A login is stored and not shown. Leave the address as it is to keep it, "
    "or type the full address to change it."
)
RETYPE = "The login you typed must be typed again."
BOX = 'name="remove_login"'


def _text(html: str) -> str:
    return " ".join(html.split())


@pytest.mark.parametrize("name", PAGES)
def test_no_login_means_no_note_and_no_checkbox(name):
    with _page(name) as page:
        page.accepts(SHOWN)
        shown = _text(page.get())
        assert NOTE not in shown and BOX not in shown
        bad = _text(page.post("ftp://pi.invalid").text)
        assert NOTE not in bad and BOX not in bad and RETYPE not in bad


@pytest.mark.parametrize("name", PAGES)
def test_a_stored_login_is_mentioned_and_can_be_removed(name):
    with _page(name) as page:
        page.accepts(STORED)
        shown = _text(page.get())
        assert NOTE in shown and BOX in shown and RETYPE not in shown
        # Submitting the address shown keeps the login, unless the box is ticked.
        assert page.accepts(SHOWN) == STORED
        assert page.accepts(SHOWN, remove_login="on") == SHOWN
        assert NOTE not in _text(page.get())


@pytest.mark.parametrize("name", PAGES)
def test_the_checkbox_drops_a_typed_login_too(name):
    with _page(name) as page:
        page.accepts(STORED)
        assert page.accepts(STORED, remove_login="on") == SHOWN


@pytest.mark.parametrize("name", PAGES)
@pytest.mark.parametrize(
    "typed",
    ["http://pi.invalid:2502", SHOWN + "/", "http://watcher@pi.invalid:2501"],
    ids=["other-port", "trailing-slash", "user-only"],
)
def test_a_changed_address_is_stored_as_typed(name, typed):
    with _page(name) as page:
        page.accepts(STORED)
        assert page.accepts(typed) == typed


@pytest.mark.parametrize("name", PAGES)
def test_a_typed_login_on_the_error_page_is_asked_for_again(name):
    with _page(name) as page:
        resp = page.post(f"ftp://watcher:{PASSWORD}@pi.invalid:2501")
        shown = _text(resp.text)
        assert NOTE in shown and RETYPE in shown and BOX not in shown
        # Fixing only the scheme stores what was submitted, with no login.
        assert page.accepts(SHOWN) == SHOWN


@pytest.mark.parametrize("name", PAGES)
def test_the_error_page_over_a_stored_login_keeps_the_checkbox(name):
    with _page(name) as page:
        page.accepts(STORED)
        shown = _text(page.post("ftp://pi.invalid").text)
        assert NOTE in shown and BOX in shown and RETYPE not in shown
        assert page.stored() == STORED


def test_a_cleared_kismet_box_keeps_the_stored_address():
    with _page("kismet") as page:
        page.accepts(STORED)
        resp = page.post("")
        assert resp.status_code == 200 and "URL is required." in resp.text
        assert NOTE in _text(resp.text) and BOX in resp.text
        assert page.stored() == STORED


def test_a_cleared_ntfy_box_skips_ntfy():
    with _page("ntfy") as page:
        page.accepts(STORED)
        resp = page.post("")
        assert resp.headers["location"].startswith("/step/10")
        assert page.stored() == ""
