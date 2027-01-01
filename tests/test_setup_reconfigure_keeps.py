"""``lynceus-setup --reconfigure`` with Enter (or Next) at every step changes nothing."""

from __future__ import annotations

import argparse
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from fastapi.testclient import TestClient

from lynceus import paths
from lynceus.cli import setup as wiz
from lynceus.config import Config, load_config
from lynceus.setup import core
from lynceus.setup.web import review, steps_capture, steps_kismet, steps_severity_rules
from lynceus.setup.web.app import create_wizard_app

TOKEN = "t" * 40
KISMET = "http://kuser:kpass@10.0.0.9:2501"
NTFY = "http://nuser:npass@10.0.0.8:8099"
KEY = "0123456789abcdef0123456789abcdef"
TOPIC = "lynceus-madeup-topic"


def _settings(tmp_path: Path, **changes) -> dict:
    settings = {
        "kismet_url": KISMET,
        "kismet_api_key": KEY,
        "kismet_sources": ["my_wifi", "my_bt"],
        "capture": {"probe_ssids": True, "ble_friendly_names": False},
        "ble_bridge": {"enabled": True, "adapter": "hci3", "flush_interval": 7},
        "ntfy_url": NTFY,
        "ntfy_topic": TOPIC,
        "ntfy_auth_token": "tk_madeup",
        "heartbeat_enabled": True,
        "min_rssi": -83,
        "severity_overrides_path": str(tmp_path / "mine.yaml"),
        "allowlist_path": str(paths.default_allowlist_path("user")),
        "db_path": str(paths.default_db_path("user")),
        "rules_path": str(tmp_path / "rules-of-mine.yaml"),
    }
    settings.update(changes)
    return {k: v for k, v in settings.items() if v is not ...}


@pytest.fixture
def home(tmp_path, monkeypatch):
    for name in ("HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"):
        monkeypatch.setenv(name, str(tmp_path / name.lower()))
    monkeypatch.setattr(wiz, "import_bundled_watchlist", lambda *a, **k: (True, "stubbed"))
    monkeypatch.setattr(core, "_make_verify_kismet_client", _no_kismet)
    return tmp_path


def _no_kismet(config):
    raise RuntimeError("no Kismet in tests")


@pytest.fixture
def kismet(monkeypatch):
    """A Kismet that lists these sources, and a record of who was sent what."""
    seen = {"names": ["my_wifi", "my_bt"], "kismet": [], "ntfy": []}

    def probe(url, key, **kwargs):
        seen["kismet"].append((str.__str__(url), key))
        return True, "v1", None

    def sources(url, key, **kwargs):
        drivers = {"my_wifi": "linuxwifi", "my_bt": "linuxbluetooth"}
        return [
            {
                "name": n,
                "interface": seen.get("interface"),
                "driver": drivers.get(n, "linuxwifi"),
            }
            for n in seen["names"]
        ]

    def ntfy(url, topic, **kwargs):
        seen["ntfy"].append((str.__str__(url), topic))
        return True, None

    for module in (wiz, steps_kismet):
        monkeypatch.setattr(module, "probe_kismet", probe)
        monkeypatch.setattr(module, "probe_kismet_sources", sources)
        monkeypatch.setattr(module, "_locate_kismet_api_key", lambda *a, **k: None)
    for module in (wiz, steps_capture):
        monkeypatch.setattr(module, "probe_ntfy", ntfy)
    monkeypatch.setattr(steps_kismet, "enumerate_capture_adapters", lambda: [])
    monkeypatch.setattr(steps_kismet, "_read_kismet_site_conf_sources", set)
    return seen


def _write(tmp_path: Path, settings: dict) -> Path:
    target = tmp_path / "lynceus.yaml"
    target.write_text(yaml.safe_dump(settings), encoding="utf-8")
    return target


def _config(target: Path) -> dict:
    return load_config(str(target)).model_dump()


def _cli(target: Path, typed: dict[str, str] | None = None, reconfigure: bool = True):
    """Run the terminal wizard. ``typed`` maps a part of a prompt to the answer
    given there (a list answers it once each); every other prompt gets Enter."""
    typed = {k: list(v) if isinstance(v, list) else [v] for k, v in (typed or {}).items()}
    asked: list[str] = []

    def answer(prompt: str = "") -> str:
        asked.append(prompt)
        assert len(asked) < 60, asked[-3:]
        for part, answers in typed.items():
            if part in prompt and answers:
                return answers.pop(0)
        return ""

    args = argparse.Namespace(
        user=True, system=False, reconfigure=reconfigure, output=str(target), skip_probes=False
    )
    rc = wiz.run_wizard(args, input_fn=answer, getpass_fn=answer)
    return rc, asked


# ---- terminal wizard -------------------------------------------------------


def test_cli_enter_everywhere_keeps_every_setting(home, kismet, capsys):
    target = _write(home, _settings(home))
    before = _config(target)
    rc, asked = _cli(target)
    assert rc == 0
    assert _config(target) == before
    assert kismet["kismet"] == [(KISMET, KEY)]
    assert kismet["ntfy"] == [(NTFY, TOPIC)]
    shown = capsys.readouterr().out + "".join(asked)
    for secret in ("kpass", "npass", KEY, TOPIC, "tk_madeup"):
        assert secret not in shown


@pytest.mark.parametrize(
    "changes",
    [
        {"kismet_sources": ...},
        {"min_rssi": ...},
        {"ntfy_url": "", "ntfy_topic": "", "ntfy_auth_token": ...},
        {"heartbeat_enabled": ...},
        {"ble_bridge": ..., "capture": ...},
    ],
    ids=["every-source", "no-rssi-floor", "no-ntfy", "no-heartbeat", "defaults"],
)
def test_cli_enter_keeps_what_is_not_set(home, kismet, changes):
    target = _write(home, _settings(home, **changes))
    before = _config(target)
    rc, _ = _cli(target)
    assert rc == 0
    assert _config(target) == before


def test_cli_off_turns_ntfy_off(home, kismet):
    target = _write(home, _settings(home))
    rc, _ = _cli(target, {"ntfy broker URL": "off"})
    assert rc == 0
    config = load_config(str(target))
    assert not config.ntfy_url and not config.ntfy_topic
    assert kismet["ntfy"] == []


def test_cli_new_addresses_get_no_stored_login_or_key(home, kismet, capsys):
    target = _write(home, _settings(home))
    new_key = "f" * 32
    rc, _ = _cli(
        target,
        {
            "Kismet API URL": "http://10.0.0.77:2501",
            "Kismet API token": new_key,
            "ntfy broker URL": "http://10.0.0.78:8099",
        },
    )
    assert rc == 0
    assert kismet["kismet"] == [("http://10.0.0.77:2501", new_key)]
    config = load_config(str(target))
    assert str.__str__(config.kismet_url) == "http://10.0.0.77:2501"
    assert config.kismet_api_key == new_key
    assert str.__str__(config.ntfy_url) == "http://10.0.0.78:8099"
    assert config.ntfy_topic and config.ntfy_topic != TOPIC
    assert kismet["ntfy"] == [("http://10.0.0.78:8099", config.ntfy_topic)]
    assert config.ntfy_auth_token is None
    out = capsys.readouterr().out
    assert "ntfy_auth_token" in out and "topic was set for another ntfy server" in out


def test_cli_same_address_typed_without_login_keeps_login_and_key(home, kismet):
    target = _write(home, _settings(home))
    before = _config(target)
    typed = {"Kismet API URL": "http://10.0.0.9:2501", "ntfy broker URL": "http://10.0.0.8:8099"}
    rc, _ = _cli(target, typed)
    assert rc == 0
    assert _config(target) == before


def test_cli_replaces_a_stored_ntfy_address_that_does_not_parse(home, kismet):
    target = _write(home, _settings(home, ntfy_url="http://[bad"))
    rc, _ = _cli(target, {"ntfy broker URL": "http://10.0.0.78:8099"})
    assert rc == 0
    config = load_config(str(target))
    assert str.__str__(config.ntfy_url) == "http://10.0.0.78:8099"
    assert config.ntfy_auth_token is None and config.ntfy_topic != TOPIC


def test_cli_does_not_pick_a_source_kismet_no_longer_lists(home, kismet, capsys):
    target = _write(home, _settings(home))
    kismet["names"] = ["other_wifi", "my_bt"]
    # Enter at "keep?" says no; the pick has no default, so it has to be typed.
    rc, _ = _cli(target, {"Pick a number": ["", "1", "1"]})
    assert rc == 0
    assert load_config(str(target)).kismet_sources == ["other_wifi", "my_bt"]
    assert "no longer lists: my_wifi" in capsys.readouterr().out


BRIDGE_SOURCES = ["my_wifi", "my_bt", "ble:hci3"]


def test_cli_keeps_the_source_of_the_bluetooth_bridge(home, kismet, capsys):
    # Kismet never lists it, which does not make it gone.
    target = _write(home, _settings(home, kismet_sources=BRIDGE_SOURCES))
    rc, _ = _cli(target)
    assert rc == 0
    assert load_config(str(target)).kismet_sources == BRIDGE_SOURCES
    assert "no longer lists" not in capsys.readouterr().out


def test_cli_keeps_the_bridge_when_another_source_is_picked_again(home, kismet):
    target = _write(home, _settings(home, kismet_sources=BRIDGE_SOURCES))
    kismet["names"] = ["other_wifi", "my_bt"]
    rc, _ = _cli(target, {"Pick a number": ["1", "1"]})
    assert rc == 0
    assert load_config(str(target)).kismet_sources == ["other_wifi", "my_bt", "ble:hci3"]


@pytest.mark.parametrize(
    "stored, status",
    [
        (["my_wifi", "ble:hci3"], "ok"),
        (["wlan1", "my_bt"], "ok"),
        (["my_wifi", "ble:hci9"], "warning"),
        (["my_wifi", "wlan1mon"], "warning"),
    ],
)
def test_apply_warns_only_about_sources_that_match_nothing(home, monkeypatch, stored, status):
    listed = [
        {"name": "my_wifi", "interface": "wlan1", "capture_interface": "wlan1mon"},
        {"name": "my_bt", "interface": "hci0", "capture_interface": "hci0"},
    ]
    client = SimpleNamespace(list_sources=lambda **k: listed)
    monkeypatch.setattr(core, "_make_verify_kismet_client", lambda config: client)
    target = _write(home, _settings(home, kismet_sources=stored))
    report = core.apply_config(
        load_config(str(target)),
        scope="user",
        target_path=target,
        severity_overrides_path=home / "mine.yaml",
        allowlist_path=home / "allow.yaml",
        enabled_rule_types=None,
        run_bundled_import=False,
    )
    [step] = [s for s in report.steps if s.name == "verify_kismet_sources"]
    assert step.status == status, step.message


def test_cli_keeps_a_source_stored_by_its_interface(home, kismet, capsys):
    target = _write(home, _settings(home, kismet_sources=["wlan1"]))
    kismet["interface"] = "wlan1"
    rc, _ = _cli(target)
    assert rc == 0
    assert load_config(str(target)).kismet_sources == ["wlan1"]
    assert "no longer lists" not in capsys.readouterr().out


def test_cli_does_not_call_an_unset_ntfy_wrong(home, kismet, capsys):
    # The wizard itself writes these two empty when ntfy is off.
    target = _write(home, _settings(home, ntfy_url="", ntfy_topic="", ntfy_auth_token=...))
    rc, _ = _cli(target)
    assert rc == 0
    assert "not valid" not in capsys.readouterr().out


def test_cli_says_when_the_config_cannot_be_read(home, kismet, capsys):
    target = home / "lynceus.yaml"
    target.write_text("kismet_url: [\n", encoding="utf-8")
    rc, _ = _cli(
        target, {"Kismet API token": KEY, "Pick a number": ["1", "1"], "Overwrite": "n"}
    )
    assert rc == 0
    assert "built-in defaults are offered" in capsys.readouterr().out


def test_cli_names_a_stored_value_it_cannot_use(home, kismet, capsys):
    target = _write(home, _settings(home, min_rssi="loud"))
    rc, _ = _cli(target)
    assert rc == 0
    assert "min_rssi" in capsys.readouterr().out
    assert load_config(str(target)).min_rssi == -70


# ---- web wizard ------------------------------------------------------------


class _Form(HTMLParser):
    """What a browser sends when Next is pressed on the page as it is."""

    def __init__(self):
        super().__init__()
        self.data: dict[str, list[str]] = {}
        self.action = None
        self._inside = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.action, self._inside = attrs.get("action"), True
        if tag != "input" or not self._inside or not attrs.get("name"):
            return
        kind = attrs.get("type", "text")
        if kind in ("checkbox", "radio") and "checked" not in attrs:
            return
        # A browser sends "on" for a ticked box with no value.
        default = "on" if kind == "checkbox" else ""
        self.data.setdefault(attrs["name"], []).append(attrs.get("value", default) or "")

    def handle_endtag(self, tag):
        if tag == "form":
            self._inside = False


class _Web:
    def __init__(self, target: Path):
        self.app = create_wizard_app(
            setup_token=TOKEN, scope="user", target_path=target, reconfigure=True
        )
        self.client = TestClient(
            self.app, follow_redirects=False, cookies={"lynceus_setup_token": TOKEN}
        )
        self.client.get(f"/?token={TOKEN}")
        self.pages: list[str] = []
        self.target = target

    def next(self, step: int, **typed) -> str:
        """Open a step, change ``typed``, press Next; return where it leads."""
        page = self.client.get(f"/step/{step}")
        if page.status_code == 303:
            return page.headers["location"]
        self.pages.append(page.text)
        form = _Form()
        form.feed(page.text)
        data = {**form.data, **typed, "_csrf": self.client.cookies.get("lynceus_csrf")}
        answer = self.client.post(form.action or f"/step/{step}", data=data)
        assert answer.status_code == 303, answer.text
        return answer.headers["location"]

    def apply(self):
        session = self.app.state.session_store.get(TOKEN)
        config, severity, allowlist, rules, argus = review._resolve_apply_args(
            session,
            scope="user",
            target_path=self.target,
            previous_heartbeat=core._previous_heartbeat_enabled(self.target),
        )
        self.pages.append(self.client.get("/review").text)
        return core.apply_config(
            config,
            scope="user",
            target_path=self.target,
            severity_overrides_path=severity,
            allowlist_path=allowlist,
            enabled_rule_types=rules,
            run_bundled_import=False,
            argus_choice=argus,
        )


def _walk(web: _Web, typed: dict[int, dict] | None = None):
    step = 1
    while step <= 12:
        where = web.next(step, **(typed or {}).get(step, {}))
        assert where.startswith(("/step/", "/review")), where
        step = int(where.rsplit("/", 1)[1]) if where.startswith("/step/") else 99
    return web.apply()


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"kismet_sources": ...},
        {"min_rssi": ...},
        {"ntfy_url": "", "ntfy_topic": "", "ntfy_auth_token": ...},
        {"ntfy_topic": "abc"},
        {"kismet_sources": BRIDGE_SOURCES},
    ],
    ids=["full", "every-source", "no-rssi-floor", "no-ntfy", "short-topic", "bridge"],
)
def test_web_next_everywhere_keeps_every_setting(home, kismet, changes):
    target = _write(home, _settings(home, **changes))
    before = _config(target)
    web = _Web(target)
    _walk(web)
    assert _config(target) == before
    shown = web.client.get(f"/?token={TOKEN}").text + "".join(web.pages)
    assert "Begin" in shown
    for secret in ("kpass", "npass", KEY, TOPIC, "tk_madeup", '"abc"'):
        assert secret not in shown
    for claim in ("no longer lists", "not valid", "isn't capturing from"):
        assert claim not in shown.replace("&#39;", "'")


def test_web_new_kismet_address_does_not_get_the_stored_key(home, kismet):
    target = _write(home, _settings(home))
    web = _Web(target)
    web.next(1, kismet_url="http://10.0.0.77:2501")
    session = web.app.state.session_store.get(TOKEN)
    assert not session.answers.get("kismet_api_key")
    assert "Keep the stored key" not in web.client.get("/step/2").text
    # Posting the choice anyway, as an old tab would, gets nothing either.
    web.client.post(
        "/step/2",
        data={"key_source": "stored", "_csrf": web.client.cookies.get("lynceus_csrf")},
    )
    assert not session.answers.get("kismet_api_key")
    web.next(1, kismet_url="http://10.0.0.9:2501")
    assert session.answers["kismet_api_key"] == KEY


def test_web_does_not_pick_a_source_kismet_no_longer_lists(home, kismet):
    target = _write(home, _settings(home, kismet_sources=["my_wifi"]))
    kismet["names"] = ["other_wifi"]
    web = _Web(target)
    for step in (1, 2, 3):
        web.next(step)
    page = web.client.get("/step/4").text
    form = _Form()
    form.feed(page)
    assert "my_wifi" in page
    assert "kismet_sources" not in form.data
    answer = web.client.post(
        "/step/4", data={**form.data, "_csrf": web.client.cookies.get("lynceus_csrf")}
    )
    assert answer.status_code == 200
    assert "Pick at least one" in answer.text
    form = _Form()
    form.feed(answer.text)
    assert "kismet_sources" not in form.data


def test_web_new_ntfy_server_does_not_get_the_stored_topic(home, kismet):
    target = _write(home, _settings(home))
    web = _Web(target)
    web.next(7, ntfy_url="http://10.0.0.78:8099")
    session = web.app.state.session_store.get(TOKEN)
    assert not session.answers.get("ntfy_topic")
    assert "Current topic" not in web.client.get("/step/8").text
    # Posting the choice anyway, as an old tab would, gets a new topic.
    csrf = web.client.cookies.get("lynceus_csrf")
    web.client.post("/step/8", data={"keep": "1", "_csrf": csrf})
    assert session.answers["ntfy_topic"] not in ("", TOPIC)
    session.answers["ntfy_topic"] = ""
    web.next(7, ntfy_url="http://10.0.0.8:8099")
    assert session.answers["ntfy_topic"] == TOPIC


def test_web_review_says_when_there_is_no_rssi_floor(home, kismet):
    web = _Web(_write(home, _settings(home, min_rssi=...)))
    page = " ".join(web.client.get("/review").text.split())
    assert "<dt>min_rssi</dt><dd><code>no floor</code></dd>" in page


def test_web_says_when_the_config_cannot_be_read(home, kismet):
    target = home / "lynceus.yaml"
    target.write_text("kismet_url: [\n", encoding="utf-8")
    web = _Web(target)
    assert "built-in defaults are offered" in web.client.get(f"/?token={TOKEN}").text


def test_first_time_setup_reads_nothing(home):
    target = _write(home, _settings(home))
    app = create_wizard_app(setup_token=TOKEN, scope="user", target_path=target)
    assert app.state.session_store.get_or_create(TOKEN).answers == {}


def test_defaults_are_the_models(home):
    """A config with nothing set is offered as what the daemon reads from it."""
    stored, problem, rejected = core.stored_answers(_write(home, {"location_id": "home"}))
    assert (problem, rejected) == (None, [])
    assert stored["kismet_url"] == Config().kismet_url
    assert stored["min_rssi"] is None and stored["kismet_sources"] is None


# ---- the paths the operator already has ------------------------------------

ALLOWED = "- pattern: aa:bb:cc:dd:ee:ff\n  pattern_type: mac\n"


@pytest.fixture
def imports(monkeypatch):
    """The database each bundled import was pointed at."""
    seen: list[str] = []

    def fake(db_path, override_file):
        seen.append(db_path)
        return True, "stubbed"

    monkeypatch.setattr(wiz, "import_bundled_watchlist", fake)
    return seen


@pytest.fixture
def counted(monkeypatch):
    """The database each row count for the alerting questions read."""
    seen: list[str] = []

    def fake(db_path):
        seen.append(db_path)
        return {}

    monkeypatch.setattr(wiz, "count_watchlist_by_pattern_type", fake)
    monkeypatch.setattr(steps_severity_rules, "count_watchlist_by_pattern_type", fake)
    return seen


def _moved(tmp_path: Path) -> tuple[Path, Path]:
    """A database and an allowlist the operator has moved."""
    (tmp_path / "moved").mkdir()
    db, allow = tmp_path / "moved" / "mine.db", tmp_path / "moved" / "allow.yaml"
    allow.write_text(ALLOWED, encoding="utf-8")
    return db, allow


def _written(target: Path) -> dict:
    return yaml.safe_load(target.read_text(encoding="utf-8"))


def _web_apply(target: Path, argus: str = "bundled"):
    web = _Web(target)
    web.app.state.session_store.get_or_create(TOKEN)
    return web, _walk(web, {12: {"argus_mode": argus}})


def _step(report, name: str):
    [step] = [s for s in report.steps if s.name == name]
    return step


def test_cli_keeps_the_moved_database_and_allowlist(home, kismet, imports, counted):
    db, allow = _moved(home)
    target = _write(home, _settings(home, db_path=str(db), allowlist_path=str(allow)))
    rc, _ = _cli(target, {"Enable Argus-backed alerting": "y"})
    assert rc == 0
    assert _written(target)["db_path"] == str(db)
    assert _written(target)["allowlist_path"] == str(allow)
    assert imports == [str(db)]
    assert counted == [str(db)]
    assert allow.read_text(encoding="utf-8") == ALLOWED
    assert not paths.default_allowlist_path("user").exists()


def test_web_keeps_the_moved_database_and_allowlist(home, kismet, imports, counted):
    db, allow = _moved(home)
    target = _write(home, _settings(home, db_path=str(db), allowlist_path=str(allow)))
    _, report = _web_apply(target)
    assert _written(target)["db_path"] == str(db)
    assert _written(target)["allowlist_path"] == str(allow)
    assert imports == [str(db)]
    assert counted and set(counted) == {str(db)}
    assert allow.read_text(encoding="utf-8") == ALLOWED
    assert not paths.default_allowlist_path("user").exists()
    assert "relative" not in _step(report, "write_config").message
    assert "relative_path_note" not in _step(report, "write_config").detail


@pytest.mark.parametrize(
    "text",
    [
        None,
        "location_id: home\n",
        "db_path:\n",
        'db_path: ""\n',
        'db_path: "  "\n',
        "db_path: 7\n",
        "db_path: [a]\n",
        'db_path: "a\\0b"\n',
        "db_path: /x\nbroken: [\n",
        "- db_path\n",
    ],
    ids=["no-file", "no-key", "null", "empty", "blank", "int", "list", "nul", "broken", "list-doc"],
)
def test_an_unusable_stored_path_gives_the_default(tmp_path, text):
    target = tmp_path / "lynceus.yaml"
    if text is not None:
        target.write_text(text, encoding="utf-8")
    assert core.stored_path(target, "db_path", tmp_path / "default.db") == tmp_path / "default.db"


RELATIVE = {"db_path": "./mine.db", "allowlist_path": "lists/allow.yaml"}


def _relative(home: Path, monkeypatch) -> Path:
    (home / "run" / "lists").mkdir(parents=True)
    monkeypatch.chdir(home / "run")
    return _write(home, _settings(home, **RELATIVE))


def test_cli_keeps_relative_paths_and_says_so(home, kismet, imports, monkeypatch, capsys):
    target = _relative(home, monkeypatch)
    rc, _ = _cli(target)
    assert rc == 0
    assert {k: _written(target)[k] for k in RELATIVE} == RELATIVE
    [line] = [ln for ln in capsys.readouterr().out.splitlines() if "relative path" in ln]
    assert "db_path" in line and "allowlist_path" in line and "full path" in line


def test_web_keeps_relative_paths_and_says_so(home, kismet, imports, monkeypatch):
    target = _relative(home, monkeypatch)
    _, report = _web_apply(target)
    assert {k: _written(target)[k] for k in RELATIVE} == RELATIVE
    step = _step(report, "write_config")
    assert step.status == "warning"
    assert step.detail["relative_path_note"] in step.message
    assert "db_path and allowlist_path are relative paths" in step.message


def test_cli_says_nothing_about_absolute_paths(home, kismet, capsys):
    rc, _ = _cli(_write(home, _settings(home)))
    assert rc == 0
    assert "relative path" not in capsys.readouterr().out


def _unmounted(home: Path) -> tuple[Path, Path]:
    folder = home / "unmounted" / "lynceus"
    return folder / "mine.db", folder / "allow.yaml"


def test_cli_makes_no_folder_for_a_missing_disk(home, kismet, imports, capsys):
    db, allow = _unmounted(home)
    target = _write(home, _settings(home, db_path=str(db), allowlist_path=str(allow)))
    rc, _ = _cli(target)
    assert rc == 0
    assert not (home / "unmounted").exists()
    assert imports == []
    assert _written(target)["db_path"] == str(db)
    assert _written(target)["allowlist_path"] == str(allow)
    out = capsys.readouterr().out
    assert "Bundled threat-data import failed" in out and str(db.parent) in out
    assert str(allow) in out and "did not create it" in out


@pytest.mark.parametrize("argus", ["bundled", "github"])
def test_web_makes_no_folder_for_a_missing_disk(home, kismet, imports, monkeypatch, argus):
    monkeypatch.setattr(core, "_run_import_argus_subprocess", lambda *a, **k: pytest.fail("ran"))
    db, allow = _unmounted(home)
    target = _write(home, _settings(home, db_path=str(db), allowlist_path=str(allow)))
    _, report = _web_apply(target, argus)
    assert not (home / "unmounted").exists()
    assert imports == []
    assert _written(target)["db_path"] == str(db)
    assert _step(report, "import_bundled_watchlist").status == "failed"
    assert str(db.parent) in _step(report, "import_bundled_watchlist").message
    step = _step(report, "scaffold_allowlist")
    assert step.status == "warning" and str(allow) in step.message


def test_a_severity_file_on_the_missing_disk_does_not_hide_that(home, kismet, imports):
    """Setup makes the folder of the severity file. Looking for the database
    folder after that would find it."""
    db, allow = _unmounted(home)
    severity = db.parent / "severity.yaml"
    settings = _settings(
        home, db_path=str(db), allowlist_path=str(allow), severity_overrides_path=str(severity)
    )
    rc, _ = _cli(_write(home, settings))
    assert rc == 0
    assert imports == []


def test_refresh_commands_name_a_moved_database(home, kismet, imports, capsys):
    db, allow = _moved(home)
    db = db.with_name("my data.db")
    rc, _ = _cli(_write(home, _settings(home, db_path=str(db), allowlist_path=str(allow))))
    assert rc == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if "lynceus-import-argus --" in ln]
    assert len(lines) == 2
    assert all(f"--db '{db}'" in ln for ln in lines)


def test_refresh_commands_stay_short_for_the_default_database(home, kismet, imports, capsys):
    rc, _ = _cli(_write(home, _settings(home)))
    assert rc == 0
    assert "--db" not in capsys.readouterr().out


@pytest.mark.parametrize("name", ["a\nb.db", "a\tb.db", "a\x85b.db", 'a"b\\c.db', "é 🛰.db"])
def test_a_path_is_written_as_the_same_path(home, kismet, imports, name):
    db, allow = _moved(home)
    db = db.with_name(name)
    target = _write(home, _settings(home, db_path=str(db), allowlist_path=str(allow)))
    assert _cli(target)[0] == 0
    assert _written(target)["db_path"] == str(db)
    assert imports == [str(db)]


def test_web_preview_shows_the_paths_apply_keeps(home, kismet):
    db, allow = _moved(home)
    web = _Web(_write(home, _settings(home, db_path=str(db), allowlist_path=str(allow))))
    web.app.state.session_store.get_or_create(TOKEN)
    config = web.client.get(f"/apply-preview.json?token={TOKEN}").json()["config"]
    assert (config["db_path"], config["allowlist_path"]) == (str(db), str(allow))


def _apply_moved(home: Path, allow: Path, scope: str = "user"):
    """``apply_config`` as the wizards call it for a config that names ``allow``."""
    target = _write(home, _settings(home, allowlist_path=str(allow)))
    return core.apply_config(
        load_config(str(target)),
        scope=scope,
        target_path=target,
        severity_overrides_path=home / "mine.yaml",
        allowlist_path=core.stored_path(
            target, "allowlist_path", paths.default_allowlist_path(scope)
        ),
        enabled_rule_types=None,
        run_bundled_import=False,
    )


@pytest.mark.parametrize("there", ["nothing", "a folder"])
def test_a_moved_allowlist_is_never_created(home, there):
    allow = home / "moved-allow.yaml"
    if there == "a folder":
        allow.mkdir()
    step = _step(_apply_moved(home, allow), "scaffold_allowlist")
    assert not allow.is_file()
    assert step.status == "warning"
    assert step.message == (
        f"Allowlist {allow} is not there. Setup did not create it, and the path "
        "stays in the config. Lynceus will not start while the file is missing."
    )


@pytest.fixture
def system(home, monkeypatch):
    """``--system`` with every default path in the temporary folder.

    Returns the files handed to ``_apply_system_perms_to_file``. The stand-in
    changes the mode the way the real one does, following a link.
    """
    root = home / "system"
    (root / "etc").mkdir(parents=True)
    for name, place in (
        ("default_allowlist_path", root / "etc" / "allowlist.yaml"),
        ("default_db_path", root / "lib" / "lynceus.db"),
        ("default_data_dir", root / "lib"),
        ("default_log_dir", root / "log"),
    ):
        monkeypatch.setattr(paths, name, lambda scope, place=place: place)
    changed: list[Path] = []

    def perms(path, **kwargs):
        changed.append(Path(path))
        Path(path).chmod(0o640)

    monkeypatch.setattr(core, "_apply_system_perms_to_file", perms)
    monkeypatch.setattr(core, "_apply_system_perms_to_dir", lambda *a, **k: None)
    return changed


@pytest.mark.parametrize("kind", ["file", "link", "missing"])
def test_system_setup_does_not_change_a_moved_allowlist(home, system, kind):
    victim = home / "victim"
    victim.write_text("secret", encoding="utf-8")
    victim.chmod(0o604)
    allow = home / "moved-allow.yaml"
    if kind == "file":
        allow = victim
    elif kind == "link":
        allow.symlink_to(victim)
    step = _step(_apply_moved(home, allow, "system"), "scaffold_allowlist")
    assert allow not in system and system, "only the moved allowlist is left alone"
    assert victim.read_text(encoding="utf-8") == "secret"
    assert victim.stat().st_mode & 0o777 == 0o604
    assert step.status == ("warning" if kind == "missing" else "ok")
    if kind != "missing":
        assert step.message == f"Kept existing {allow}"
    else:
        assert not allow.exists()


def test_system_setup_still_owns_the_default_allowlist(home, system):
    allow = paths.default_allowlist_path("system")
    step = _step(_apply_moved(home, allow, "system"), "scaffold_allowlist")
    assert allow in system
    assert step.message == f"Scaffolded {allow}"
