"""An address holding a tab or a line break, or starting with ``//``."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from lynceus.config import Config
from lynceus.setup import prompts
from tests.test_web_wizard_stored_login import PAGES, SHOWN, STORED, _page

WORD = "made-up-word"
ADVICE = "holds a tab or a line break."
BROKEN = [
    f"http://u:{WORD}\t@h",
    f"http://u:{WORD}@h\r/x",
    f"http:\n//h/{WORD}@x",
    f"ht\ttp://u:{WORD}@h",
    f"http://u:{WORD}@h\n",
]


def _config(key, url):
    extra = {"ntfy_topic": "lynceus-made-up-topic"} if key == "ntfy_url" else {}
    return Config(**{key: url}, **extra)


@pytest.mark.parametrize("key", ["kismet_url", "ntfy_url"])
@pytest.mark.parametrize("url", BROKEN)
def test_config_refuses_it_without_showing_it(key, url):
    with pytest.raises(ValidationError) as refused:
        _config(key, url)
    assert f"{key} {ADVICE}" in str(refused.value)
    assert WORD not in str(refused.value)


@pytest.mark.parametrize("url", BROKEN[:4])
def test_the_cli_prompt_refuses_it_without_showing_it(url, capsys):
    typed = iter([url, "http://h"])
    assert prompts.prompt_url("URL", default=None, required=True, input_fn=lambda _: next(typed))
    out = capsys.readouterr().out
    assert ADVICE in out and WORD not in out


@pytest.mark.parametrize("name", PAGES)
def test_the_web_wizard_refuses_it_and_keeps_the_stored_address(name):
    with _page(name) as page:
        page.accepts(STORED)
        resp = page.post(BROKEN[0])
        assert resp.status_code == 200 and ADVICE in resp.text
        assert WORD not in resp.text and f'value="{SHOWN}"' in resp.text
        assert page.accepts(SHOWN) == STORED


@pytest.mark.parametrize("key", ["kismet_url", "ntfy_url"])
def test_an_address_without_its_scheme_is_refused_without_showing_it(key, capsys):
    url = f"//u:12/{WORD}@h"
    with pytest.raises(ValidationError) as refused:
        _config(key, url)
    assert WORD not in str(refused.value)
    assert not prompts._is_valid_url(url)
    typed = iter([url, "http://h"])
    prompts.prompt_url("URL", default=None, required=True, input_fn=lambda _: next(typed))
    assert WORD not in capsys.readouterr().out


@pytest.mark.parametrize("url", ["http:\t//h/a@b", "http://h", "http://u:p@h"])
def test_printing_never_calls_itself_without_end(url):
    from lynceus.redact import HidesPassword

    value = HidesPassword(url)
    for shown in (str(value), repr(value), f"{value}"):
        assert "u:p" not in shown
