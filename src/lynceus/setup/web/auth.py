"""Setup-token gate for the lynceus-setup web wizard.

The wizard is bound to loopback by default but still requires a
per-run secret, in an ``X-Setup-Token`` header, the ``lynceus_setup_token``
cookie, or ``?token=<token>``. Bare requests get 403. This stops drive-by
access from any other process or browser tab that happens to know the
loopback port.

The query string is only the way in: the printed URL carries the token
once, and the first GET that presents it is answered with a 303 to the
same URL without it, setting the cookie. A token left in the URL would sit
in browser history (cold review 2026-12-12). Every page and refusal also sends
``Referrer-Policy: no-referrer``. The wizard is plain HTTP, so on a
``--bind`` to a non-loopback address the cookie still crosses the network
unencrypted; use an SSH tunnel there.

Comparison is constant-time via ``secrets.compare_digest``; equal
lengths matter, so we early-return False on length mismatch instead of
letting ``compare_digest`` raise.

Exempt paths skip the check entirely. ``/healthz`` is exempt for
liveness probes; ``/static/`` is exempt so the operator's browser can
fetch CSS without re-attaching the token to every asset URL. Exempt
paths are matched by exact-equal OR child-of (``path == p`` or
``path.startswith(p + "/")``) so ``/static`` covers ``/static/x.css``
without accidentally exempting ``/staticthing``.
"""

from __future__ import annotations

from collections.abc import Iterable
from secrets import compare_digest
from urllib.parse import parse_qs, quote, urlencode

COOKIE_NAME = "lynceus_setup_token"
_REFERRER_POLICY = (b"referrer-policy", b"no-referrer")


class SetupTokenMiddleware:
    """ASGI middleware enforcing the setup token on every non-exempt route."""

    def __init__(
        self,
        app,
        *,
        setup_token: str,
        exempt_paths: Iterable[str] = (),
    ) -> None:
        self.app = app
        self.setup_token = setup_token
        self.exempt_paths = tuple(exempt_paths)

    def _is_exempt(self, path: str) -> bool:
        for exempt in self.exempt_paths:
            if path == exempt or path.startswith(exempt + "/"):
                return True
        return False

    def _extract_token(self, scope) -> tuple[str | None, bool]:
        """Return ``(token, came_from_query)``."""
        headers = scope.get("headers") or []
        for name, value in headers:
            if name.decode("latin-1").lower() == "x-setup-token":
                return value.decode("latin-1"), False
        for name, value in headers:
            if name.decode("latin-1").lower() == "cookie":
                for part in value.decode("latin-1").split(";"):
                    key, _, val = part.strip().partition("=")
                    if key == COOKIE_NAME and val:
                        return val, False
        values = _query_params(scope).get("token")
        if not values:
            return None, False
        return values[0], True

    def _token_valid(self, provided: str | None) -> bool:
        if not provided:
            return False
        # Bytes: compare_digest raises TypeError on non-ASCII str.
        provided_bytes = provided.encode("utf-8")
        expected = self.setup_token.encode("utf-8")
        if len(provided_bytes) != len(expected):
            return False
        return compare_digest(provided_bytes, expected)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_policy(message):
            if message["type"] == "http.response.start":
                # Replace, not append: the shared CSP middleware sets a laxer
                # same-origin policy for the main UI.
                kept = [
                    (n, v)
                    for n, v in message.get("headers", [])
                    if n.decode("latin-1").lower() != "referrer-policy"
                ]
                message = {**message, "headers": [*kept, _REFERRER_POLICY]}
            await send(message)

        path = scope.get("path", "")
        if self._is_exempt(path):
            await self.app(scope, receive, send_with_policy)
            return
        provided, from_query = self._extract_token(scope)
        if not self._token_valid(provided):
            await _send_403(send_with_policy)
            return
        if from_query and scope.get("method") in ("GET", "HEAD"):
            await _send_swap_redirect(send_with_policy, scope, provided)
            return
        await self.app(scope, receive, send_with_policy)


def _query_params(scope) -> dict[str, list[str]]:
    qs = scope.get("query_string") or b""
    if not qs:
        return {}
    try:
        return parse_qs(qs.decode("latin-1"), keep_blank_values=True)
    except UnicodeDecodeError:
        return {}


async def _send_swap_redirect(send, scope, token: str) -> None:
    """303 to the same URL minus ``token``, setting the cookie that replaces it."""
    rest = {k: v for k, v in _query_params(scope).items() if k != "token"}
    location = quote(scope.get("path", "/"))
    if rest:
        location += "?" + urlencode(rest, doseq=True)
    cookie = f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict"
    await send(
        {
            "type": "http.response.start",
            "status": 303,
            "headers": [
                (b"location", location.encode("latin-1")),
                (b"set-cookie", cookie.encode("latin-1")),
                (b"content-length", b"0"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": b"", "more_body": False})


async def _send_403(send) -> None:
    body = b"setup token required"
    await send(
        {
            "type": "http.response.start",
            "status": 403,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(body)).encode("latin-1")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})
