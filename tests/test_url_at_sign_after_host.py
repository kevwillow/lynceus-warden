"""An address with an ``@`` after the host part is refused, and not quoted."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from lynceus.config import Config
from lynceus.setup import prompts
from tests.test_web_wizard_stored_login import PAGES, _page

ADVICE = "has an @ after the host. In a name or password write / as %2F and @ as %40."
SECRET = "made-up-rest"
REFUSED = [
    f"http://127.0.0.1:12/{SECRET}@h",
    f"http://u:12#{SECRET}@h",
    f"http://u:12?{SECRET}@h",
    f"http://h/a@{SECRET}",
]


def _config(key, url):
    extra = {"ntfy_topic": "lynceus-made-up-topic"} if key == "ntfy_url" else {}
    return Config(**{key: url}, **extra)


@pytest.mark.parametrize("key", ["kismet_url", "ntfy_url"])
@pytest.mark.parametrize("url", REFUSED)
def test_config_refuses_it_naming_the_key_and_not_the_value(key, url):
    with pytest.raises(ValidationError) as refused:
        _config(key, url)
    said = str(refused.value)
    assert f"{key} {ADVICE}" in said
    assert SECRET not in said


@pytest.mark.parametrize("key", ["kismet_url", "ntfy_url"])
@pytest.mark.parametrize("url", ["http://u:p%2Fq%40r@h:1/x", "http://u:p@ss@h", "http://h/a%40b"])
def test_config_accepts_an_at_sign_in_the_login_or_encoded(key, url):
    assert getattr(_config(key, url), key).rstrip() == url


@pytest.mark.parametrize("key", ["kismet_url", "ntfy_url"])
@pytest.mark.parametrize("url", [f"http://u:{SECRET}\uff1ax@h", "http://[bad"])
def test_an_address_urlsplit_rejects_gets_the_usual_message(key, url):
    with pytest.raises(ValidationError) as refused:
        _config(key, url)
    said = str(refused.value)
    assert f"{key} must include scheme" in said
    assert SECRET not in said
    assert "IPv6" not in said and "NFKC" not in said


@pytest.mark.parametrize("url", [*REFUSED, f"http://u:{SECRET}\uff1ax@h"])
def test_the_cli_prompt_refuses_it_without_quoting_the_rest(url, capsys):
    typed = iter([url, "http://h"])
    assert prompts.prompt_url("URL", default=None, required=True, input_fn=lambda _: next(typed))
    out = capsys.readouterr().out
    assert SECRET not in out
    assert (ADVICE in out) is (url in REFUSED)


@pytest.mark.parametrize("name", PAGES)
def test_the_web_wizard_refuses_it_and_shows_none_of_it(name):
    with _page(name) as page:
        resp = page.post(REFUSED[0])
        assert resp.status_code == 200
        assert ADVICE in resp.text and SECRET not in resp.text
