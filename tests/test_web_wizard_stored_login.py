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
