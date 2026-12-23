"""A password written into kismet_url or ntfy_url is never printed."""

from __future__ import annotations

import base64
import contextlib
import logging
import socket
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from pydantic import ValidationError
from urllib3.util.retry import Retry

from lynceus.config import Config
from lynceus.kismet import KismetClient
from lynceus.notify import NtfyNotifier, build_notifier
from lynceus.redact import redact_topic_in_url, url_without_password

# Taken at import, before conftest's autouse fixture turns retries off.
_REAL_INCREMENT = Retry.increment

PASSWORD = "hunter2-made-up"
TOPIC = "lynceus-made-up-topic"


@pytest.fixture(autouse=True)
def _real_retries(monkeypatch):
    monkeypatch.setattr(Retry, "increment", _REAL_INCREMENT)


@contextlib.contextmanager
def _server(status: int):
    """Yields (``user:password@host:port``, the Authorization headers received)."""
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            body = b"[]"
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"watcher:{PASSWORD}@127.0.0.1:{server.server_address[1]}", seen
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def _refused():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))  # bound, never listening
        yield f"watcher:{PASSWORD}@127.0.0.1:{s.getsockname()[1]}", []


def _everything_said(client, caplog) -> str:
    said = [str(client.health_check()), client.base_url]
    for call in (client.list_sources, lambda: client.get_devices_since(0)):
        try:
            call()
        except Exception:
            said.append(traceback.format_exc())
    return "\n".join([*said, caplog.text])


@pytest.mark.parametrize("server", [lambda: _server(500), _refused], ids=["500", "refused"])
def test_kismet_errors_and_logs_leave_the_password_out(server, caplog):
    caplog.set_level(logging.DEBUG)
    with server() as (address, _):
        config = Config(kismet_url=f"http://{address}")
        client = KismetClient(config.kismet_url, timeout=2.0)
        said = _everything_said(client, caplog)
    assert PASSWORD not in said
    assert "127.0.0.1" in said


def test_the_login_is_still_sent():
    with _server(200) as (address, seen):
        config = Config(kismet_url=f"http://{address}")
        KismetClient(config.kismet_url, timeout=2.0).list_sources()
    assert seen == ["Basic " + base64.b64encode(f"watcher:{PASSWORD}".encode()).decode()]


@pytest.mark.parametrize(
    "url",
    [
        f"http://watcher:{PASSWORD}/x@127.0.0.1:2501",
        f"http://watcher:{PASSWORD}#x@127.0.0.1:2501",
        f"watcher:{PASSWORD}@127.0.0.1:2501",
    ],
)
def test_an_address_requests_cannot_split_keeps_the_password_out(url, caplog):
    caplog.set_level(logging.DEBUG)
    client = KismetClient(url, timeout=2.0)
    assert client.health_check()["reachable"] is False
    said = str(client.health_check())
    for call in (client.list_sources, lambda: client.get_devices_since(0)):
        try:
            call()
        except Exception:
            said += traceback.format_exc()
    assert PASSWORD not in said + caplog.text


@pytest.mark.parametrize("field", ["kismet_url", "ntfy_url"])
def test_printing_the_configured_address_leaves_the_password_out(field):
    url = f"http://watcher:{PASSWORD}@pi.invalid:2501"
    extra = {"ntfy_topic": TOPIC} if field == "ntfy_url" else {}
    config = Config(**{field: url}, **extra)
    value = getattr(config, field)
    shown = [f"{value}", "%s" % value, "%r" % value, str(value), repr(config)]  # noqa: UP031
    assert not [text for text in shown if PASSWORD in text]
    assert "pi.invalid:2501" in f"{value}"
    assert value.rstrip("/") == url


def test_the_settings_template_shows_no_password():
    import jinja2

    config = Config(kismet_url=f"http://watcher:{PASSWORD}@pi.invalid:2501")
    page = jinja2.Environment(autoescape=True).from_string("{{ url }}")
    assert page.render(url=config.kismet_url) == "http://pi.invalid:2501"


def test_the_written_config_file_keeps_the_password():
    from lynceus.setup.core import _yaml_str

    url = f"http://watcher:{PASSWORD}@pi.invalid:2501"
    assert _yaml_str(Config(kismet_url=url).kismet_url) == f'"{url}"'


@pytest.mark.parametrize(
    "kwargs",
    [
        {"kismet_url": f"ftp://watcher:{PASSWORD}@pi.invalid"},
        {"ntfy_url": f"ftp://watcher:{PASSWORD}@pi.invalid", "ntfy_topic": TOPIC},
        {"kismet_url": f"http://watcher:{PASSWORD}@[bad"},
        {"ntfy_url": f"http://watcher:{PASSWORD}@pi.invalid"},
    ],
)
def test_a_refused_config_does_not_quote_the_password(kwargs):
    with pytest.raises(ValidationError) as refused:
        Config(**kwargs)
    assert PASSWORD not in str(refused.value)
    assert PASSWORD not in str([error["msg"] for error in refused.value.errors()])


def test_config_loading_refuses_an_unclosed_bracket():
    with pytest.raises(ValidationError):
        Config(ntfy_url="http://[bad", ntfy_topic=TOPIC)


@pytest.mark.parametrize(
    "base",
    [
        "http://[bad",
        f"http://watcher:{PASSWORD}@[bad",
        f"http://watcher:{PASSWORD}/x@pi.invalid",
        f"watcher:{PASSWORD}@pi.invalid",
    ],
)
def test_a_malformed_ntfy_url_logs_neither_topic_nor_password(base, caplog):
    caplog.set_level(logging.DEBUG)
    ok, detail = NtfyNotifier(base, TOPIC, timeout=2.0).send_with_detail("low", "t", "m")
    assert ok is False
    said = f"{detail}\n{caplog.text}"
    assert TOPIC not in said
    assert PASSWORD not in said


def test_a_topic_in_a_query_base_url_is_not_logged(caplog):
    with _refused() as (address, _):
        NtfyNotifier(f"http://{address}/?x=1", TOPIC, timeout=2.0).send("low", "t", "m")
    warnings = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert warnings and TOPIC not in str(warnings) and PASSWORD not in str(warnings)


def test_a_notifier_built_from_config_logs_no_password(caplog):
    with _refused() as (address, _):
        config = Config(ntfy_url=f"http://{address}", ntfy_topic=TOPIC)
        build_notifier(config).send("low", "t", "m")
    assert "ntfy POST to http://127.0.0.1" in caplog.text
    assert PASSWORD not in caplog.text


@pytest.mark.parametrize(
    "url",
    [f"http://[bad/{TOPIC}", f"http://watcher:{PASSWORD}@pi.invalid/{TOPIC}"],
)
def test_redact_topic_in_url_hides_both(url):
    out = redact_topic_in_url(url)
    assert TOPIC not in out
    assert PASSWORD not in out


@pytest.mark.parametrize(
    "password", [PASSWORD, f"p@{PASSWORD}", f"{PASSWORD}/a", f"{PASSWORD}#a", f"a b{PASSWORD}"]
)
def test_url_without_password(password):
    assert url_without_password(f"https://watcher:{password}@pi.invalid/k") == (
        "https://pi.invalid/k"
    )
    assert url_without_password("http://pi.invalid:2501") == "http://pi.invalid:2501"
