"""Refuse requests addressed to a hostname this UI was not told about.

With no password, the only thing keeping other people out is that the UI listens
on this machine alone. A web page can get around that: it points its own domain
name at 127.0.0.1 (DNS rebinding), and the operator's browser then treats
Lynceus as part of that site and lets the page read it. Checking the ``Host``
header stops this, because the browser still sends the page's own domain.

IP addresses are always accepted: rebinding needs a name.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable

from starlette.responses import PlainTextResponse

from lynceus.config import LOOPBACK_HOSTS

logger = logging.getLogger(__name__)

_REFUSAL = (
    "lynceus-ui does not answer to this hostname.\n\n"
    "Open it as http://localhost or http://127.0.0.1 with its port. If you reach\n"
    "it by another name, through Tailscale or a reverse proxy, add that name to\n"
    "ui_allowed_hosts in lynceus.yaml, or set a password with lynceus-ui-passwd,\n"
    "then restart lynceus-ui.\n"
)


def _hostname(header: str) -> str:
    """The Host header without its port, brackets, case or trailing dot."""
    if header.startswith("["):  # [::1]:8765
        return header[1:].partition("]")[0]
    return header.partition(":")[0].lower().removesuffix(".")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


class HostCheckMiddleware:
    """Answer 400 unless the Host header is an IP address or an allowed name."""

    def __init__(self, app, allowed_hosts: Iterable[str] = ()) -> None:
        self.app = app
        self.allowed = {h.lower() for h in (*LOOPBACK_HOSTS, *allowed_hosts)}

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return
        # Every Host header must pass, so a second one cannot slip by.
        hosts = [
            _hostname(value.decode("latin-1"))
            for name, value in scope["headers"]
            if name == b"host"
        ]
        if hosts and all(h in self.allowed or _is_ip(h) for h in hosts):
            await self.app(scope, receive, send)
            return
        # %r, so nothing in the header can start a new log line.
        logger.warning("refused a request for unknown host %r", hosts)
        await PlainTextResponse(_REFUSAL, status_code=400)(scope, receive, send)
