"""A YAML error in lynceus.yaml says where and what, without quoting the line."""

from __future__ import annotations

import logging
import re
import traceback
from pathlib import Path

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
    "int-tag": (f"kismet_url: !!int {URL}", "not a valid int"),
    "bool-tag": (f"kismet_url: !!bool {SECRET}", "not a valid bool"),
    "time-tag": (f"kismet_url: !!timestamp {SECRET}", "not a valid timestamp"),
    "bad-date": ("since: 2026-13-01", "not a valid timestamp: month must be in 1..12"),
    "tag-with-apostrophe": (f"kismet_api_key: !{SECRET}'x y", "could not determine a constructor"),
    "tab": ("kismet_url:\n\tx", r"found character '\t' that cannot start any token"),
    "no-bracket": ("kismet_sources: [wlan0, wlan1", "expected ',' or ']', but got"),
}


def _load(path, capsys):
    try:
        load_config(str(path))
    except Exception:
        return traceback.format_exc()
    return ""


def _validate(path, capsys):
    report, _ = validate.validate_lynceus_yaml(path)
    return "\n".join(f"{i.message} line={i.line}" for i in report.issues)


def _daemon(path, capsys):
    assert poller.main(["--config", str(path)]) == 1
    return ""


def _web_ui(path, capsys):
    try:
        server.main(["--config", str(path)])
    except Exception:
        return traceback.format_exc()
    return ""


def _passwd(path, capsys):
    assert ui_passwd.main(["--config", str(path)]) != 0
    return ""


def _wizard(path, capsys):
    return core._existing_mapping(path)[1]


def _quickstart(path, capsys):
    try:
        quickstart._read_ui_port_from_config(str(path))
    except Exception:
        return traceback.format_exc()
    return ""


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
    assert re.search(r"line [2-4], column|:[2-4] |line=[2-4]\b", said)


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


#: Text a plain ``yaml.safe_load`` reads, with the things a loader could change.
GOOD = """\
a: 1
a: 2
base: &base {x: 1, y: [2, three]}
other: {<<: *base, y: 4}
when: 2026-01-02 03:04:05+01:00
flags: [yes, no, null, 0x1f, 1.5, !!str 7]
"""


def test_a_good_file_loads_as_safe_load_does():
    from lynceus.redact import load_yaml

    root = Path(__file__).resolve().parents[1]
    texts = [GOOD] + [p.read_text(encoding="utf-8") for p in root.glob("**/*.y*ml")
                      if ".git" not in p.parts and "venv" not in p.parts]
    assert len(texts) > 3
    for text in texts:
        try:
            yaml.safe_load(text)
        except yaml.YAMLError:
            continue  # not a single document
        assert repr(load_yaml(text)) == repr(yaml.safe_load(text))


def test_a_quoted_part_with_escaped_quotes_is_dropped_whole():
    from lynceus.redact import _unquoted

    text = f"tag {'!a' + chr(39) + 'b' + chr(34) + SECRET!r}, got ':'"
    assert _unquoted(text) == "tag '...', got ':'"


def test_a_name_in_the_first_line_of_an_error_is_dropped(tmp_path):
    path = tmp_path / "lynceus.yaml"
    path.write_text(f"a: &{SECRET} 1\nb: &{SECRET} 2\n", encoding="utf-8")
    with pytest.raises(yaml.composer.ComposerError) as raised:
        load_config(str(path))
    said = str(raised.value)
    assert "found duplicate anchor '...'; first occurrence" in said
    assert SECRET not in said


def test_a_file_that_is_not_utf_8_keeps_the_byte_and_place(tmp_path):
    path = tmp_path / "lynceus.yaml"
    path.write_bytes(b"a: 1\nb: \xff\n")
    with pytest.raises(UnicodeDecodeError) as raised:
        load_config(str(path))
    assert "byte 0xff in position 8" in str(raised.value)
