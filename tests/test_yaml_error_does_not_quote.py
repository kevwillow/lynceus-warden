"""A YAML error in lynceus.yaml says where and what, without quoting the line."""

from __future__ import annotations

import logging
import traceback

import pytest
import yaml

from lynceus import poller
from lynceus.cli import quickstart, ui_passwd, validate
from lynceus.config import load_config
from lynceus.setup import core
from lynceus.webui import server

SECRET = "Made0Up9Word"
URL = f"http://u:{SECRET}@pi.invalid:1"

#: (the broken line, part of what the error must still say)
LINES = {
    "unclosed-quote": (f'kismet_url: "{URL}', "found unexpected end of stream"),
    "second-colon": (f"kismet_url: {URL}: y", "mapping values are not allowed here"),
    "after-quote": (f"kismet_url: '{URL}' x", "expected <block end>"),
    "bad-escape": (f'ntfy_url: "{URL}\\q"', "found unknown escape character"),
    "alias": (f"kismet_url: *{SECRET}", "found undefined alias"),
    "tag": (f"kismet_url: !{SECRET} x", "could not determine a constructor"),
    "tag-handle": (f"kismet_url: !{SECRET}!x y", "found undefined tag handle"),
    "int-tag": (f"kismet_url: !!int {URL}", "not valid for its YAML type"),
    "bool-tag": (f"kismet_url: !!bool {SECRET}", "not valid for its YAML type"),
}


def _load(path, capsys):
    try:
        load_config(str(path))
    except Exception:
        return traceback.format_exc()


def _validate(path, capsys):
    report, _ = validate.validate_lynceus_yaml(path)
    return str(report.issues)


def _daemon(path, capsys):
    assert poller.main(["--config", str(path)]) == 1
    return ""


def _web_ui(path, capsys):
    try:
        server.main(["--config", str(path)])
    except Exception:
        return traceback.format_exc()


def _passwd(path, capsys):
    assert ui_passwd.main(["--config", str(path)]) != 0


def _wizard(path, capsys):
    return core._existing_mapping(path)[1]


def _quickstart(path, capsys):
    try:
        quickstart._read_ui_port_from_config(str(path))
    except Exception:
        return traceback.format_exc()


READERS = [_load, _validate, _daemon, _web_ui, _passwd, _wizard, _quickstart]


@pytest.mark.parametrize("reader", READERS, ids=lambda f: f.__name__.strip("_"))
@pytest.mark.parametrize("case", LINES)
def test_the_error_names_the_place_and_not_the_line(case, reader, tmp_path, capsys, caplog):
    line, what = LINES[case]
    path = tmp_path / "lynceus.yaml"
    path.write_text(f"# first\n{line}\n", encoding="utf-8")
    caplog.set_level(logging.DEBUG)
    returned = reader(path, capsys)
    out = capsys.readouterr()
    said = f"{returned}\n{out.out}\n{out.err}\n{caplog.text}"
    assert SECRET not in said
    assert what in said
    if "YAML type" not in what:
        assert "line 2, column" in said or "line 3, column" in said


def test_a_good_file_still_loads(tmp_path):
    path = tmp_path / "lynceus.yaml"
    path.write_text(f'kismet_url: "{URL}"\n', encoding="utf-8")
    assert load_config(str(path)).kismet_url.rstrip() == URL


def test_the_error_is_still_a_yaml_error(tmp_path):
    path = tmp_path / "lynceus.yaml"
    path.write_text(f"kismet_url: *{SECRET}\n", encoding="utf-8")
    with pytest.raises(yaml.composer.ComposerError) as raised:
        load_config(str(path))
    assert raised.value.problem_mark.line == 0
