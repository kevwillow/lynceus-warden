"""Notification dispatch: deliver rule-triggered alerts via configured channels."""

from __future__ import annotations

import base64
import logging
import threading
import uuid
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Literal

import requests

from .redact import redact_ntfy_topic, url_without_password

if TYPE_CHECKING:
    from .config import Config

logger = logging.getLogger(__name__)

SEVERITY_TO_PRIORITY: dict[str, int] = {"low": 2, "med": 3, "high": 5}
SEVERITY_TO_TAGS: dict[str, str] = {
    "low": "information_source",
    "med": "warning",
    "high": "rotating_light",
}
DEFAULT_TIMEOUT = 10.0

# ⛔ The POST runs on its own thread so the caller can stop waiting at a TOTAL
# deadline. ``requests``' timeout bounds the connect and each wait between
# bytes, so a server trickling its reply held a send, and the poll loop that
# called it, indefinitely (codex cold review, 2026-12-13).
#
# A send abandoned at the deadline keeps its thread until the server lets go,
# and may still arrive. At most MAX_SENDS_IN_FLIGHT run at once: past that a
# send fails at once rather than queueing behind stuck ones (a pool queued them,
# timed them out unstarted, then ran them late). Daemon threads, so a stuck send
# cannot hold the process open at exit.
# kiss: delivery still runs on the poll path; move it off if one tick must
# never wait on ntfy at all.
MAX_SENDS_IN_FLIGHT = 4
_IN_FLIGHT = threading.BoundedSemaphore(MAX_SENDS_IN_FLIGHT)


class _SendsStuck(Exception):
    """Every send slot is held by a send still waiting on the server."""


class _ThreadNotStarted(Exception):
    """The process could not start a thread for the send."""


def _post_with_deadline(deadline: float, *args, **kwargs):
    """``requests.post(*args, **kwargs)``, but return or raise by ``deadline``.

    Raises ``TimeoutError`` at the deadline, ``_SendsStuck`` when no slot is
    free and ``_ThreadNotStarted`` when no thread can start; otherwise returns
    the response or re-raises the POST's exception.
    """
    if not _IN_FLIGHT.acquire(blocking=False):
        raise _SendsStuck
    outcome: dict = {}
    done = threading.Event()

    def _run():
        try:
            outcome["response"] = requests.post(*args, **kwargs)
        except BaseException as exc:  # handed to the caller below
            outcome["error"] = exc
        finally:
            _IN_FLIGHT.release()
            done.set()

    try:
        threading.Thread(target=_run, name="ntfy-post", daemon=True).start()
    except RuntimeError:
        # Out of threads: _run never runs, so its release never happens.
        _IN_FLIGHT.release()
        raise _ThreadNotStarted from None
    if not done.wait(deadline):
        raise TimeoutError
    if "error" in outcome:
        raise outcome["error"]
    return outcome["response"]


def _header_value(text: str) -> str:
    """Make ``text`` safe to send as an HTTP header value.

    http.client encodes header values as latin-1 and rejects CR/LF, so a title
    with an em-dash raised out of ``send`` and a title with a newline was
    refused. Plain printable ASCII goes through unchanged; anything else is
    sent as RFC 2047 encoded-words, which ntfy decodes back to the original.
    RFC 2047 caps a word at 75 characters, so the text is cut into chunks of
    at most 45 UTF-8 bytes (60 base64 chars plus 12 of wrapper), never
    splitting a character; decoders join adjacent words and drop the spaces
    between them.
    """
    if all(" " <= ch <= "~" for ch in text):
        return text
    chunks: list[bytes] = [b""]
    for ch in text:
        encoded = ch.encode("utf-8")
        if len(chunks[-1]) + len(encoded) > 45:
            chunks.append(b"")
        chunks[-1] += encoded
    return " ".join(
        "=?UTF-8?B?" + base64.b64encode(chunk).decode("ascii") + "?=" for chunk in chunks
    )


class Notifier(ABC):
    @abstractmethod
    def send(
        self,
        severity: Literal["low", "med", "high"],
        title: str,
        message: str,
        priority_override: int | None = None,
    ) -> bool: ...


class NullNotifier(Notifier):
    def send(
        self,
        severity: Literal["low", "med", "high"],
        title: str,
        message: str,
        priority_override: int | None = None,
    ) -> bool:
        logger.debug("NullNotifier dropped %s: %s", severity, title)
        return True


class RecordingNotifier(Notifier):
    """Test double that records every call.

    ``.calls`` preserves the historical 3-tuple shape
    ``(severity, title, message)`` -- existing tests unpack it
    positionally. ``.priority_overrides`` is a parallel list of
    the per-call ``priority_override`` arg (None when the caller
    used the severity-mapped default). Indexed alignment:
    ``priority_overrides[i]`` belongs to ``calls[i]``.
    """

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, str]] = []
        self.priority_overrides: list[int | None] = []

    def send(
        self,
        severity: Literal["low", "med", "high"],
        title: str,
        message: str,
        priority_override: int | None = None,
    ) -> bool:
        self.calls.append((severity, title, message))
        self.priority_overrides.append(priority_override)
        return True


class NtfyNotifier(Notifier):
    def __init__(
        self,
        base_url: str,
        topic: str,
        auth_token: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if not topic.strip():
            raise ValueError("ntfy topic must be a non-empty string")
        self.base_url = base_url.rstrip("/")
        self.topic = topic
        self.auth_token = auth_token
        self.timeout = timeout

    def send(
        self,
        severity: Literal["low", "med", "high"],
        title: str,
        message: str,
        priority_override: int | None = None,
    ) -> bool:
        ok, _detail = self.send_with_detail(
            severity, title, message, priority_override=priority_override
        )
        return ok

    def send_with_detail(
        self,
        severity: Literal["low", "med", "high"],
        title: str,
        message: str,
        priority_override: int | None = None,
    ) -> tuple[bool, str | None]:
        """Publish via the real ntfy POST path, returning ``(ok, detail)``.

        ``detail`` is ``None`` on success, else a SAFE, topic-redacted
        one-line reason: ``"HTTP <code>"`` for a non-2xx response, or
        ``"<ExcType> (<redacted-url>)"`` for a transport error. The raw
        topic never appears in ``detail`` (it is a shared secret).

        ``send`` delegates here, so the daemon path is unchanged. The
        setup wizard's test-publish (``cli.setup.probe_ntfy``) calls this
        directly so its probe exercises the exact headers/format the
        daemon sends — a 200 at setup validates the production request
        shape — while still surfacing an operator-actionable failure
        reason that ``send``'s bare ``bool`` return discards.
        """
        url = f"{self.base_url}/{self.topic}"
        # ntfy topics are shared secrets; never let them reach log surfaces.
        # The exception's __str__() typically embeds the full URL+topic too,
        # so we log only the exception type name and reserve the full
        # traceback for explicit DEBUG operation (mirrors H-7).
        # Built from the parts, so no spelling of the base URL can leave the
        # topic where a URL parser would not look for it.
        safe_url = f"{url_without_password(self.base_url)}/{redact_ntfy_topic(self.topic)}"
        # priority_override decouples ntfy notification prominence
        # from the severity literal: the watchful escalation emit
        # site passes severity="high" + priority_override=4 by
        # design (severity stays high so /alerts and /rules render
        # consistently with the operator's "this matters" intent,
        # but priority drops below the urgent-5 reserved for
        # watchlist hits the operator opted into). When None, the
        # severity-mapped default holds and existing call sites
        # see no behavior change. Tag follows severity in both
        # cases -- visual tone matches severity, prominence
        # follows priority.
        priority = (
            priority_override
            if priority_override is not None
            else SEVERITY_TO_PRIORITY[severity]
        )
        headers = {
            "Title": _header_value(title),
            "Priority": str(priority),
            "Tags": SEVERITY_TO_TAGS[severity],
            # Unique id per alert so each detection lands as its own ntfy
            # message. With no id set, alerts were observed collapsing to a
            # single entry in the operator's ntfy view; a fresh id per send
            # keeps them distinct. This is defensive, not a claim about ntfy
            # internals: per ntfy's docs a shared sequence id only REPLACES
            # scheduled/delayed messages before delivery — delivered messages
            # are kept regardless — and which layer (server vs client app) was
            # collapsing ours is not documented.
            "X-Sequence-ID": uuid.uuid4().hex,
        }
        if self.auth_token:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        try:
            response = _post_with_deadline(
                self.timeout,
                url,
                data=message.encode("utf-8"),
                headers=headers,
                timeout=self.timeout,
                # A redirect is a failed send, not one to follow: requests
                # turns a redirected POST into a GET elsewhere and reported it
                # delivered (audit 2026-12-12). Only a 2xx counts, below.
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as e:
            logger.warning("ntfy POST to %s failed: %s", safe_url, type(e).__name__)
            # The detail quotes the address. For one that requests refused, that
            # is the whole URL, topic and all, so it is left out.
            if logger.isEnabledFor(logging.DEBUG) and not isinstance(e, ValueError):
                logger.debug("ntfy POST exception detail", exc_info=True)
            return False, f"{type(e).__name__} ({safe_url})"
        except TimeoutError:
            logger.warning(
                "ntfy POST to %s passed its %gs total deadline", safe_url, self.timeout
            )
            return False, f"total deadline of {self.timeout:g}s passed ({safe_url})"
        except _ThreadNotStarted:
            logger.warning("ntfy POST to %s not attempted: could not start a thread", safe_url)
            return False, f"could not start a send thread ({safe_url})"
        except _SendsStuck:
            logger.warning(
                "ntfy POST to %s not attempted: %d earlier sends still running",
                safe_url,
                MAX_SENDS_IN_FLIGHT,
            )
            return False, f"{MAX_SENDS_IN_FLIGHT} earlier sends still running ({safe_url})"
        if 200 <= response.status_code <= 299:
            return True, None
        logger.warning(
            "ntfy POST to %s returned non-2xx status %s",
            safe_url,
            response.status_code,
        )
        return False, f"HTTP {response.status_code}"


def build_metadata_suffix(metadata: dict | None, oui_vendor: str | None = None) -> str:
    """Return the ntfy body suffix for a watchlist_metadata row.

    Format: " | vendor: <vendor>" + " | confidence: <n>" when each is non-NULL,
    in that order. Empty string when metadata is None or both fields are NULL,
    so the v0.2 body is preserved by string concatenation.

    A watchlist match attributes the device to ``vendor`` (the Argus/watchlist
    label), while Kismet's OUI lookup may say something else. When the two
    disagree, the OUI vendor is appended in parentheses so the divergence is
    legible at a glance: " | vendor: Flock Safety (OUI: Liteon Technology)".
    Agreement (compared case-insensitively, trimmed) or a missing ``oui_vendor``
    shows the matched vendor alone -- there is nothing to reconcile. An
    ``oui_vendor`` with no matched ``vendor`` is never surfaced: the
    notification fires on a watchlist match, so the matched label is the anchor."""
    if not metadata:
        return ""
    parts: list[str] = []
    vendor = metadata.get("vendor")
    if vendor:
        if oui_vendor and oui_vendor.strip().casefold() != vendor.strip().casefold():
            parts.append(f" | vendor: {vendor} (OUI: {oui_vendor})")
        else:
            parts.append(f" | vendor: {vendor}")
    confidence = metadata.get("confidence")
    if confidence is not None:
        parts.append(f" | confidence: {confidence}")
    return "".join(parts)


def build_type_suffix(device_type: str | None, device_category: str | None) -> str:
    """Return the ntfy body suffix carrying device type at a glance.

    Format: " | radio: <device_type> | category: <device_category>". Unlike
    build_metadata_suffix (which omits absent fields), this line is always
    emitted so the operator gets a consistent at-a-glance type read on every
    alert. Display-only: ``device_type`` is the Kismet radio-layer category
    straight off the observation (wifi/ble/bt_classic/remote_id) and
    ``device_category`` is the matched ``watchlist_metadata.device_category``
    (Argus classification) — neither is inferred. An em-dash placeholder fills
    an absent field; for ``device_category`` it deliberately distinguishes "no
    Argus category" from a literal Argus category of "unknown"."""
    radio = device_type if device_type else "—"
    category = device_category if device_category else "—"
    return f" | radio: {radio} | category: {category}"


def build_notifier(config: Config) -> Notifier:
    if config.ntfy_url and config.ntfy_topic:
        return NtfyNotifier(
            base_url=config.ntfy_url,
            topic=config.ntfy_topic,
            auth_token=config.ntfy_auth_token,
        )
    return NullNotifier()
