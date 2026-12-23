"""The web wizard's two address pages never show a stored or typed password."""

from __future__ import annotations

import contextlib
import re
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

            def shown_field(self):
                """What a browser sends back for the hidden field of the page as it is now."""
                return re.search(r'name="shown_url" value="([^"]*)"', self.get())[1]

            def get(self):
                return web.get(f"/step/{step}").text

            def answers(self):
                return app.state.session_store.get(TOKEN).answers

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
TICKED = 'name="remove_login" checked'
AFTER_HOST = "http://watcher:12/made-up-word@pi.invalid:2501"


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
def test_the_checkbox_keeps_a_login_typed_with_it(name):
    other = "http://other:made-up-word@pi.invalid:2502"
    with _page(name) as page:
        page.accepts(STORED)
        assert page.accepts(other, remove_login="on") == other


@pytest.mark.parametrize("name", PAGES)
@pytest.mark.parametrize("typed", ["ftp://pi.invalid", AFTER_HOST], ids=["scheme", "at-sign"])
def test_a_ticked_checkbox_is_still_ticked_on_the_error_page(name, typed):
    with _page(name) as page:
        page.accepts(STORED)
        shown = _text(page.post(typed, remove_login="on").text)
        # Leaving the box as it is would not keep the login now.
        assert TICKED in shown and NOTE not in shown
        assert page.stored() == STORED
        assert TICKED not in _text(page.get())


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
        assert NOTE not in shown and RETYPE in shown and BOX not in shown
        # Fixing only the scheme stores what was submitted, with no login.
        assert page.accepts(SHOWN) == SHOWN


@pytest.mark.parametrize("name", PAGES)
def test_the_error_page_over_a_stored_login_keeps_the_checkbox(name):
    with _page(name) as page:
        page.accepts(STORED)
        shown = _text(page.post("ftp://pi.invalid").text)
        # The box holds the refused address, so leaving it keeps nothing.
        assert NOTE not in shown and BOX in shown and RETYPE not in shown
        assert page.stored() == STORED


def test_a_cleared_kismet_box_keeps_the_stored_address():
    with _page("kismet") as page:
        page.accepts(STORED)
        resp = page.post("")
        assert resp.status_code == 200 and "URL is required." in resp.text
        assert NOTE not in _text(resp.text) and BOX in resp.text
        assert page.stored() == STORED


def test_a_cleared_ntfy_box_skips_ntfy():
    with _page("ntfy") as page:
        page.accepts(STORED)
        resp = page.post("")
        assert resp.headers["location"].startswith("/step/10")
        assert page.stored() == ""


@pytest.mark.parametrize("name", PAGES)
@pytest.mark.parametrize("stored", [STORED, SHOWN], ids=["with-login", "without"])
def test_after_an_at_sign_after_the_host_next_keeps_what_is_stored(name, stored):
    with _page(name) as page:
        page.accepts(stored)
        resp = page.post(AFTER_HOST)
        shown = _text(resp.text)
        assert resp.status_code == 200 and f'value="{SHOWN}"' in shown
        assert "made-up-word" not in shown
        assert (NOTE in shown) is (stored == STORED)
        assert page.accepts(SHOWN) == stored


@pytest.mark.parametrize("name", PAGES)
def test_after_that_refusal_with_nothing_stored_the_box_is_empty(name):
    with _page(name) as page:
        resp = page.post(AFTER_HOST)
        assert 'value=""' in resp.text and NOTE not in _text(resp.text)


def test_that_refusal_keeps_the_stored_ntfy_topic():
    with _page("ntfy") as page:
        page.accepts(STORED)
        page.answers()["ntfy_topic"] = "lynceus-made-up-topic"
        page.post(AFTER_HOST)
        assert page.accepts(SHOWN) == STORED
        assert page.answers()["ntfy_topic"] == "lynceus-made-up-topic"


CHANGED = "The address has changed since this page was opened."


def _box(html: str, field: str) -> str:
    """What the visible address box holds."""
    return re.search(rf'name="{field}"\s+value="([^"]*)"', html)[1]


@pytest.mark.parametrize("name", PAGES)
@pytest.mark.parametrize("first", [STORED, SHOWN, None], ids=["login", "no-login", "nothing"])
@pytest.mark.parametrize("submit", ["unchanged", "typed", "remove", "empty"])
def test_a_form_showing_an_old_address_stores_nothing(name, first, submit):
    newer = f"http://watcher:{PASSWORD}@other.invalid:2501"
    with _page(name) as page:
        if first:
            page.accepts(first)
        old = page.shown_field()
        assert old == (SHOWN if first else "")
        page.accepts(newer)  # as from a second tab
        url = {"unchanged": SHOWN, "typed": "http://third.invalid", "empty": ""}.get(submit, SHOWN)
        extra = {"remove_login": "on"} if submit == "remove" else {}
        resp = page.post(url, shown_url=old, **extra)
        assert resp.status_code == 200 and CHANGED in resp.text
        assert _box(resp.text, PAGES[name][1]) == "http://other.invalid:2501"
        assert PASSWORD not in resp.text
        assert page.stored() == newer
        # The page just shown is up to date, so it can be submitted.
        assert page.accepts("http://other.invalid:2501", shown_url=page.shown_field()) == newer


@pytest.mark.parametrize("name", PAGES)
def test_a_form_showing_the_stored_address_is_accepted(name):
    with _page(name) as page:
        page.accepts(STORED)
        assert page.accepts(SHOWN, shown_url=page.shown_field()) == STORED


@pytest.mark.parametrize("name", PAGES)
def test_the_error_page_carries_the_stored_address_too(name):
    with _page(name) as page:
        page.accepts(STORED)
        bad = page.post("ftp://pi.invalid", shown_url=SHOWN)
        assert f'name="shown_url" value="{SHOWN}"' in bad.text
