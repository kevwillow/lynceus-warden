"""CSRF protection via the double-submit cookie pattern.

Lightweight ASGI middleware. State-changing requests (POST/PUT/PATCH/DELETE)
must present a CSRF token in either an X-CSRF-Token header or a `_csrf` form
field; the value is compared in constant time to the lynceus_csrf cookie.

Even when the UI is bound to localhost only, CSRF still matters: any other
browser tab the user has open can fire requests at `http://127.0.0.1:...`,
so binding to loopback is not by itself a defence. The cookie+token check is.
"""

from __future__ import annotations

import secrets
from urllib.parse import parse_qs

from starlette.requests import ClientDisconnect

from lynceus.webui.auth import EXEMPT_PATHS, _is_exempt

CSRF_COOKIE_NAME = "lynceus_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
CSRF_FORM_FIELD = "_csrf"
CSRF_COOKIE_MAX_AGE = 60 * 60 * 8

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def constant_time_compare(a: str, b: str) -> bool:
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    # Bytes, not str: compare_digest raises TypeError on non-ASCII str, which
    # turned a junk token into a 500 instead of a 403.
    a_bytes, b_bytes = a.encode("utf-8"), b.encode("utf-8")
    if len(a_bytes) != len(b_bytes):
        return False
    return secrets.compare_digest(a_bytes, b_bytes)


def get_csrf_token(request) -> str:
    return request.cookies.get(CSRF_COOKIE_NAME, "")


def _parse_cookie_header(header: str) -> dict[str, str]:
    """Parse a Cookie header, DROPPING any name that arrives ambiguously.

    ⛔ **Conflicting duplicates are dropped, not resolved by picking one.** This
    used to be a plain ``out[k] = v``, i.e. last-one-wins, while
    ``auth.session_token_from_scope`` refuses the same situation and says why:
    cookie shadowing is how an attacker who can write a cookie on a sibling
    origin gets to choose which parser wins. A sibling under the same
    registrable domain can set ``lynceus_csrf`` for the parent domain;
    ``SameSite=Strict`` does not withhold it, because sibling origins are
    cross-origin but same-site. Last-one-wins then let the attacker supply BOTH
    halves of the double-submit pair and satisfy the check.

    ⚠️ Two cookies with the SAME value are kept. That is a duplicate, not an
    ambiguity — the same distinction the session reader draws.

    Dropping the name (rather than returning a sentinel) is deliberate: both
    call sites already treat a missing CSRF cookie correctly. A safe method
    issues a fresh token, and an unsafe one answers 403. Ambiguity therefore
    fails closed without either site needing to learn a new case.
    """
    out: dict[str, str] = {}
    conflicting: set[str] = set()
    for part in header.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k in out and out[k] != v:
            conflicting.add(k)
        out[k] = v
    for k in conflicting:
        del out[k]
    return out


def _parse_form_token(body: bytes) -> str | None:
    try:
        decoded = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    parsed = parse_qs(decoded, keep_blank_values=True)
    values = parsed.get(CSRF_FORM_FIELD)
    if not values:
        return None
    return values[0]


#: Ceiling on a body this middleware will buffer, in bytes.
#:
#: ⭐ **Derived from the app's own cap, not invented.** The largest legitimate
#: POST is ``/alerts/bulk-ack``, which refuses more than 1000 ``alert_ids``
#: (``app.py``) — about 17 KB on the wire — plus a free-text note. 1 MiB is
#: roughly 60x that, so this cannot refuse a real form, while still bounding
#: what the process allocates. No route accepts an upload; every POST here is
#: ``application/x-www-form-urlencoded``.
MAX_CSRF_BODY_BYTES = 1024 * 1024

#: Smaller ceiling for the paths that need no sign-in. It fits the sign-in form
#: with a 2048-character ASCII ``next`` and the longest password.
MAX_EXEMPT_BODY_BYTES = 16 * 1024


# --- Body read-and-replay -----------------------------------------------------
# The request body can only be read once: the ASGI `receive` callable hands out
# each chunk a single time and then it's gone. To validate the CSRF token from
# the form body AND still let the route handler read the same body via
# FastAPI's `Form()` / Starlette's `request.form()`, we read the body once
# here, then hand the route a fresh `receive` callable that replays the bytes
# we captured.
#
# Do not remove the replay wrapper. Without it, the route's form parser will
# wait forever on a stream that's already been drained — the failure shows up
# as a hang, not an exception, so a regression test would just time out and
# get killed by CI rather than fail loudly. Verified empirically; do not
# "simplify" without re-validating with a manual hang test.
async def _read_body(receive, *, limit: int = MAX_CSRF_BODY_BYTES) -> bytes | None:
    """Read the request body, or return ``None`` if it exceeds ``limit``.

    Raises ``ClientDisconnect`` when the client leaves before the body is
    complete: part of a form must not reach a route.

    ⛔ **Bounded, because this runs BEFORE authentication on ``/login``.**
    ``/login`` is auth-exempt, so an unauthenticated caller who can reach the
    port reaches this line by sending any CSRF cookie at all — no session, no
    password, not even a matching token pair, because the comparison happens
    after the read. An unbounded accumulate then let a single
    ``Content-Length: 2147483648`` (or an endless chunked stream) drive a Pi
    into memory pressure. The rate limiter does not help: it is consulted in
    the route, which this never reaches.

    ⚠️ Counted as it arrives rather than trusted from ``Content-Length``, which
    a chunked request does not send and a hostile one may lie about.

    Returning ``None`` rather than raising keeps the caller's shape: it already
    distinguishes "no usable body" from "token mismatch", and the two answer
    with different status codes.
    """
    chunks: list[bytes] = []
    total = 0
    while True:
        msg = await receive()
        msg_type = msg.get("type")
        if msg_type == "http.request":
            chunk = msg.get("body", b"") or b""
            total += len(chunk)
            if total > limit:
                # Stop reading AND stop buffering. Draining the rest would keep
                # the connection and the CPU busy for exactly as long as the
                # attacker likes, which is most of what they wanted.
                return None
            chunks.append(chunk)
            if not msg.get("more_body", False):
                break
        elif msg_type == "http.disconnect":
            raise ClientDisconnect
    return b"".join(chunks)


def _replay_receive(body: bytes):
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    return receive


async def _send_413(send) -> None:
    """Refuse an over-large body by its actual reason.

    Not 403: answering "CSRF token mismatch" would name a control the caller was
    never going to satisfy and send whoever reads the log hunting a token bug —
    the same reasoning that puts AuthMiddleware outside this one.
    """
    body = b"request body too large"
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"text/plain; charset=utf-8"),
                (b"content-length", str(len(body)).encode("latin-1")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


async def _send_403(send) -> None:
    body = b"CSRF token mismatch"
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


def build_csrf_cookie(token: str, *, secure: bool) -> str:
    """Build the Set-Cookie value. ``secure`` describes the TRANSPORT.

    ⭐ Module-level so the login handler can ROTATE the token on a successful
    sign-in without duplicating the attribute list. A double-submit token that
    survives authentication is one an attacker who could set a cookie before
    login still knows afterwards, and two copies of this attribute list is how
    one of them quietly loses ``SameSite``.

    ⛔ ``Secure`` used to be derived from ``ui_allow_remote``, which describes
    the BIND ADDRESS, not the transport. Nothing in lynceus serves TLS, so that
    combination set a flag no plain-HTTP client may return: the browser stored
    the cookie and then withheld it from every subsequent request, the POST
    arrived with no cookie at all, and the operator got ``403 CSRF token
    mismatch`` on every form. Turning on the one documented way to reach the UI
    off-host broke the whole UI, and the 403 named a mismatch when there was
    nothing to mismatch.

    Deriving it from the request scheme is the honest mapping, and it keeps the
    flag where it is real: uvicorn reports ``https`` both when it terminates TLS
    itself and, via its proxy-header handling, when a trusted local proxy such
    as ``tailscale serve`` did.
    """
    parts = [
        f"{CSRF_COOKIE_NAME}={token}",
        f"Max-Age={CSRF_COOKIE_MAX_AGE}",
        "Path=/",
        "SameSite=Strict",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


class CSRFMiddleware:
    """ASGI middleware enforcing CSRF on state-changing requests."""

    def __init__(self, app) -> None:
        self.app = app

    def _build_cookie_value(self, token: str, *, secure: bool) -> str:
        """Build the Set-Cookie value. ``secure`` describes the TRANSPORT.

        ⭐ ``Secure`` used to be derived from ``ui_allow_remote``, which
        describes the BIND ADDRESS, not the transport. Nothing in lynceus
        serves TLS, so that combination set a flag no plain-HTTP client may
        return: the browser stored the cookie and then withheld it from every
        subsequent request, the POST arrived with no cookie at all, and the
        operator got ``403 CSRF token mismatch`` on every form. Turning on the
        one documented way to reach the UI off-host broke the whole UI, and
        the 403 named a mismatch when there was nothing to mismatch.

        Deriving it from the request scheme is the honest mapping, and it
        keeps the flag where it is real: uvicorn reports ``https`` both when
        it terminates TLS itself and, via its proxy-header handling, when a
        trusted local proxy such as ``tailscale serve`` did.

        ⚠️ Kept as a method delegating to ``build_csrf_cookie`` rather than
        deleted: it is named by ``webui/app.py``'s middleware-ordering comment
        and by ``webui/auth.build_session_cookie``'s docstring, both of which
        point here for the measurement. The indirection costs nothing.
        """
        return build_csrf_cookie(token, secure=secure)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        headers = scope.get("headers") or []
        cookie_header = ""
        content_type = ""
        header_token = ""
        for name, value in headers:
            lname = name.decode("latin-1").lower()
            if lname == "cookie":
                cookie_header += (";" if cookie_header else "") + value.decode("latin-1")
            elif lname == "content-type":
                content_type = value.decode("latin-1").lower()
            elif lname == "x-csrf-token":
                header_token = value.decode("latin-1")

        cookies = _parse_cookie_header(cookie_header)
        cookie_value = cookies.get(CSRF_COOKIE_NAME)

        if method in _SAFE_METHODS:
            if cookie_value is None:
                token_to_set = generate_token()
                cookie_str = self._build_cookie_value(
                    token_to_set, secure=scope.get("scheme") == "https"
                ).encode("latin-1")
                injected_headers: list[tuple[bytes, bytes]] = []
                cookie_seen = False
                for name, value in headers:
                    if name.decode("latin-1").lower() == "cookie":
                        merged = value.decode("latin-1") + f"; {CSRF_COOKIE_NAME}={token_to_set}"
                        injected_headers.append((name, merged.encode("latin-1")))
                        cookie_seen = True
                    else:
                        injected_headers.append((name, value))
                if not cookie_seen:
                    injected_headers.append(
                        (b"cookie", f"{CSRF_COOKIE_NAME}={token_to_set}".encode("latin-1"))
                    )
                new_scope = {**scope, "headers": injected_headers}

                async def send_wrapper(message):
                    if message.get("type") == "http.response.start":
                        new_headers = list(message.get("headers") or [])
                        new_headers.append((b"set-cookie", cookie_str))
                        message = {**message, "headers": new_headers}
                    await send(message)

                await self.app(new_scope, receive, send_wrapper)
            else:
                await self.app(scope, receive, send)
            return

        if cookie_value is None:
            await _send_403(send)
            return

        limit = (
            MAX_EXEMPT_BODY_BYTES
            if _is_exempt(scope.get("path", ""), EXEMPT_PATHS)
            else MAX_CSRF_BODY_BYTES
        )

        header_ok = bool(header_token) and constant_time_compare(cookie_value, header_token)
        if not header_ok and not content_type.startswith("application/x-www-form-urlencoded"):
            await _send_403(send)
            return

        # The body ceiling applies to a header match too. The token is
        # self-issued, so a match proves nothing about the caller, and passing
        # the request straight through let Form(...) buffer a body of any size
        # on the auth-exempt POST /login.
        try:
            body = await _read_body(receive, limit=limit)
        except ClientDisconnect:
            return  # nobody left to answer, and nothing is run
        if body is None:
            await _send_413(send)
            return
        if not header_ok:
            form_token = _parse_form_token(body)
            if not form_token or not constant_time_compare(cookie_value, form_token):
                await _send_403(send)
                return
        await self.app(scope, _replay_receive(body), send)
