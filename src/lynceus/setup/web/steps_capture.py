"""Capture + ntfy section route handlers (F6 Phase 2a, Touch 5).

Implements steps 5-10 of the wizard:

    5. probe_ssids              (privacy boolean)
    6. ble_friendly_names       (BLE name capture boolean)
    7. ntfy URL                 (empty = skip ntfy entirely)
    8. ntfy topic               (validated via _looks_like_ntfy_topic)
    9. ntfy probe               (probe_ntfy synchronous)
   10. RSSI threshold           (integer, signed)

Mirrors the CLI flow in ``cli/setup.py:run_wizard`` lines ~900-1000.
The notable branch is ntfy: an empty URL skips topic + probe (steps
8 and 9 redirect forward to /step/10). Defensive redirects send the
operator back to /step/7 if they deep-link into 8 or 9 with no URL
in session.
"""

from __future__ import annotations

import asyncio
import secrets
from typing import TYPE_CHECKING

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse

from lynceus.ble_bridge_checks import collect_bridge_warnings
from lynceus.cli.setup import (
    DEFAULT_NTFY_BROKER,
    DEFAULT_RSSI_THRESHOLD,
    probe_ntfy,
)
from lynceus.redact import (
    ADDRESS_CHANGED,
    address_problem,
    form_is_old,
    login_notes,
    redact_ntfy_topic,
    redact_topic_in_url,
    submitted_url,
    url_without_password,
)
from lynceus.setup.core import (
    _DEFAULT_BLE_ADAPTER,
    _previous_heartbeat_enabled,
    same_address,
)
from lynceus.setup.prompts import _is_valid_url, _looks_like_ntfy_topic

if TYPE_CHECKING:
    from fastapi import FastAPI


def _session(request: Request):
    state = request.app.state
    return state.session_store.get_or_create(state.setup_token)


def _redirect(request: Request, path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def _render(request: Request, name: str, **context) -> HTMLResponse:
    from lynceus import __version__
    from lynceus.setup.web.app import STEP_TITLES, TOTAL_STEPS

    base = {
        "version": __version__,
        "step_titles": STEP_TITLES,
        "total_steps": TOTAL_STEPS,
    }
    base.update(context)
    return request.app.state.templates.TemplateResponse(
        request=request,
        name=name,
        context=base,
    )


# ---- Step 5: probe_ssids ---------------------------------------------------


async def probe_ssids_get(request: Request) -> HTMLResponse:
    session = _session(request)
    return _render(
        request,
        "probe_ssids.html",
        step_index=5,
        probe_ssids=bool(session.answers.get("probe_ssids", False)),
    )


async def probe_ssids_post(request: Request) -> HTMLResponse:
    session = _session(request)
    form = await request.form()
    session.answers["probe_ssids"] = form.get("probe_ssids") == "yes"
    return _redirect(request, "/step/6")


# ---- Step 6: ble_friendly_names -------------------------------------------


async def ble_names_get(request: Request) -> HTMLResponse:
    session = _session(request)
    # Rule types are chosen in a later step, so only the config-derivable
    # gates can be evaluated here — same limitation as the CLI wizard.
    adapter = session.answers.get("ble_bridge_adapter") or _DEFAULT_BLE_ADAPTER
    bridge_warnings = collect_bridge_warnings(
        adapter=adapter,
        kismet_sources=session.answers.get("kismet_sources"),
        # ⛔ None, not () -- see the CLI wizard's copy of this call. Rule types
        # are chosen in a later step, so this caller does not know them; () now
        # asserts "looked, found none enabled" and over-reports here.
        enabled_rule_types=None,
    )
    return _render(
        request,
        "ble_friendly_names.html",
        step_index=6,
        ble_friendly_names=bool(session.answers.get("ble_friendly_names", True)),
        ble_bridge_enabled=bool(session.answers.get("ble_bridge_enabled", False)),
        ble_bridge_adapter=adapter,
        bridge_warnings=bridge_warnings,
    )


async def ble_names_post(request: Request) -> HTMLResponse:
    session = _session(request)
    form = await request.form()
    session.answers["ble_friendly_names"] = form.get("ble_friendly_names") == "yes"
    session.answers["ble_bridge_enabled"] = form.get("ble_bridge_enabled") == "yes"
    session.answers.setdefault("ble_bridge_adapter", _DEFAULT_BLE_ADAPTER)
    return _redirect(request, "/step/7")


# ---- Step 7: ntfy URL ------------------------------------------------------


async def ntfy_url_get(request: Request) -> HTMLResponse:
    session = _session(request)
    return _render(
        request,
        "ntfy_url.html",
        step_index=7,
        ntfy_url=url_without_password(session.answers.get("ntfy_url", "")),
        **login_notes(session.answers.get("ntfy_url", "")),
        default_broker=DEFAULT_NTFY_BROKER,
        error=None,
    )


async def ntfy_url_post(request: Request) -> HTMLResponse:
    session = _session(request)
    form = await request.form()
    ntfy_url = (form.get("ntfy_url") or "").strip()
    stored = session.answers.get("ntfy_url", "")
    if form_is_old(form.get("shown_url"), stored):
        return _render(
            request,
            "ntfy_url.html",
            step_index=7,
            ntfy_url=url_without_password(stored),
            **login_notes(stored),
            default_broker=DEFAULT_NTFY_BROKER,
            error=ADDRESS_CHANGED,
        )
    ticked = "remove_login" in form
    ntfy_url = submitted_url(ntfy_url, stored, remove_login=ticked)
    if not ntfy_url:
        # Skip ntfy entirely. Clear topic too so a stale value from a
        # prior visit doesn't sneak into the final Config.
        session.answers["ntfy_url"] = ""
        session.answers["ntfy_topic"] = ""
        return _redirect(request, "/step/10")
    if not _is_valid_url(ntfy_url):
        error = "URL must include scheme (http:// or https://) and a host."
        box = url_without_password(ntfy_url)
        problem = address_problem(ntfy_url)
        if problem:
            # Show none of it: the box goes back to the stored address.
            error, box = f"URL {problem}", url_without_password(stored)
        return _render(
            request,
            "ntfy_url.html",
            step_index=7,
            ntfy_url=box,
            **login_notes(stored, ntfy_url, box=box, ticked=ticked),
            default_broker=DEFAULT_NTFY_BROKER,
            error=error,
        )
    session.answers["ntfy_url"] = ntfy_url
    # The stored topic goes to the stored server only.
    kept = request.app.state.stored
    if kept and kept["ntfy_topic"]:
        topic = session.answers.get("ntfy_topic")
        if same_address(ntfy_url, kept["ntfy_url"]):
            session.answers["ntfy_topic"] = topic or kept["ntfy_topic"]
        elif topic == kept["ntfy_topic"]:
            session.answers["ntfy_topic"] = ""
    return _redirect(request, "/step/8")


# ---- Step 8: ntfy topic ----------------------------------------------------


def _suggest_topic() -> str:
    return f"lynceus-{secrets.token_hex(4)}"


def _stored_topic(request: Request, session) -> str:
    """The stored topic, when the server is still the one it is stored for."""
    kept = request.app.state.stored
    if not kept or not same_address(session.answers.get("ntfy_url", ""), kept["ntfy_url"]):
        return ""
    return kept["ntfy_topic"]


async def ntfy_topic_get(request: Request) -> HTMLResponse:
    session = _session(request)
    if not session.answers.get("ntfy_url"):
        # Defensive: deep-linked here without an ntfy URL. Send back.
        return _redirect(request, "/step/7")
    # Suggest a fresh topic only if the operator hasn't already picked
    # one. A re-visit must show their prior choice so they don't
    # accidentally overwrite a topic they're already subscribed to.
    existing = session.answers.get("ntfy_topic", "")
    suggested = existing or _suggest_topic()
    kept = ""
    if existing and existing == _stored_topic(request, session):
        # The stored topic is shown masked only, and blank keeps it.
        kept, existing, suggested = redact_ntfy_topic(existing), "", ""
    return _render(
        request,
        "ntfy_topic.html",
        step_index=8,
        ntfy_topic=existing,
        suggested=suggested,
        kept=kept,
        error=None,
    )


async def ntfy_topic_post(request: Request) -> HTMLResponse:
    session = _session(request)
    if not session.answers.get("ntfy_url"):
        return _redirect(request, "/step/7")
    form = await request.form()
    keep = _stored_topic(request, session) if "keep" in form else ""
    suggested = "" if keep else (form.get("suggested") or _suggest_topic()).strip()
    entered = (form.get("ntfy_topic") or "").strip()
    if keep and not entered:
        session.answers["ntfy_topic"] = keep
        return _redirect(request, "/step/9")
    chosen = entered or suggested
    if not _looks_like_ntfy_topic(chosen):
        return _render(
            request,
            "ntfy_topic.html",
            step_index=8,
            ntfy_topic=entered,
            suggested=suggested,
            kept=redact_ntfy_topic(keep),
            error="Topic must be 6-64 chars, letters/digits/underscore/hyphen only.",
        )
    session.answers["ntfy_topic"] = chosen
    return _redirect(request, "/step/9")


# ---- Step 9: ntfy probe ---------------------------------------------------


async def ntfy_probe_get(request: Request) -> HTMLResponse:
    state = request.app.state
    session = _session(request)
    if not session.answers.get("ntfy_url") or not session.answers.get("ntfy_topic"):
        return _redirect(request, "/step/7")
    # Start the box from the operator's current setting. Unticked, it would
    # make Continue switch off a heartbeat they had turned on.
    heartbeat_enabled = bool(
        session.answers.get(
            "heartbeat_enabled", _previous_heartbeat_enabled(state.target_path)
        )
    )
    # The resolved POST target, topic-redacted so the operator can eyeball a
    # doubled topic (<url>/<topic>/<topic>) without the shared-secret topic
    # reaching a rendered surface. redact masks only the final path segment,
    # so a topic mistakenly left in the URL field stays visible.
    resolved_target = redact_topic_in_url(
        f"{session.answers['ntfy_url'].rstrip('/')}/{session.answers['ntfy_topic']}"
    )
    if state.skip_probes:
        return _render(
            request,
            "ntfy_probe.html",
            step_index=9,
            heartbeat_enabled=heartbeat_enabled,
            skipped=True,
            probe_ok=None,
            probe_error=None,
            resolved_target=resolved_target,
        )
    # Finding 3.6 (PRESHIP): probe_ntfy is synchronous (requests.post
    # with PROBE_TIMEOUT_SECONDS=5). Dispatch via asyncio.to_thread so
    # the event loop stays responsive during the probe — same shape
    # as the Kismet probe handler.
    ok, error = await asyncio.to_thread(
        probe_ntfy,
        session.answers["ntfy_url"],
        session.answers["ntfy_topic"],
    )
    session.answers["ntfy_probe_ok"] = ok
    session.answers["ntfy_probe_error"] = error
    return _render(
        request,
        "ntfy_probe.html",
        step_index=9,
        heartbeat_enabled=heartbeat_enabled,
        skipped=False,
        probe_ok=ok,
        probe_error=error,
        resolved_target=resolved_target,
    )


async def ntfy_probe_post(request: Request) -> HTMLResponse:
    form = await request.form()
    action = form.get("action") or "continue"
    if action == "cancel":
        return _redirect(request, "/cancel")
    session = _session(request)
    # The heartbeat rides here rather than on a step of its own -- see
    # templates/_heartbeat_field.html for why. An unchecked box sends no field
    # at all, the same shape every other checkbox in this wizard has.
    #
    # ⛔ Reaching this handler at all means ntfy IS configured: step 7 redirects
    # an empty ntfy URL straight to /step/10, and this step's own GET bounces
    # back to /step/7 without both a url and a topic. An operator who skipped
    # ntfy therefore never sets this key, and review.py keeps the setting
    # already in their config file, or off if there is none.
    session.answers["heartbeat_enabled"] = form.get("heartbeat_enabled") == "on"
    return _redirect(request, "/step/10")


# ---- Step 10: RSSI threshold ----------------------------------------------


def _no_floor_stored(request: Request) -> bool:
    kept = request.app.state.stored
    return bool(kept) and "min_rssi" in kept and kept["min_rssi"] is None


async def rssi_get(request: Request) -> HTMLResponse:
    session = _session(request)
    min_rssi = session.answers.get("min_rssi", DEFAULT_RSSI_THRESHOLD)
    return _render(
        request,
        "rssi.html",
        step_index=10,
        offer_no_floor=_no_floor_stored(request),
        no_floor=min_rssi is None,
        min_rssi=DEFAULT_RSSI_THRESHOLD if min_rssi is None else min_rssi,
        default_rssi=DEFAULT_RSSI_THRESHOLD,
        error=None,
    )


async def rssi_post(request: Request) -> HTMLResponse:
    session = _session(request)
    form = await request.form()
    raw = (form.get("min_rssi") or "").strip()
    if "no_floor" in form and _no_floor_stored(request):
        session.answers["min_rssi"] = None
        return _redirect(request, "/step/11")
    try:
        min_rssi = int(raw)
    except ValueError:
        return _render(
            request,
            "rssi.html",
            step_index=10,
            offer_no_floor=_no_floor_stored(request),
            min_rssi=raw,
            default_rssi=DEFAULT_RSSI_THRESHOLD,
            error=f"RSSI must be an integer (got {raw!r}).",
        )
    # Sanity range — RSSI in dBm is always negative for received
    # signals; positive values point at operator confusion.
    if min_rssi > 0 or min_rssi < -120:
        return _render(
            request,
            "rssi.html",
            step_index=10,
            offer_no_floor=_no_floor_stored(request),
            min_rssi=raw,
            default_rssi=DEFAULT_RSSI_THRESHOLD,
            error="RSSI must be between -120 and 0 dBm.",
        )
    session.answers["min_rssi"] = min_rssi
    return _redirect(request, "/step/11")


# ---- registration ----------------------------------------------------------


def register_capture_steps(app: FastAPI) -> None:
    """Mount the six capture/ntfy/RSSI steps onto the wizard app."""
    app.add_api_route("/step/5", probe_ssids_get, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/step/5", probe_ssids_post, methods=["POST"], response_class=HTMLResponse)
    app.add_api_route("/step/6", ble_names_get, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/step/6", ble_names_post, methods=["POST"], response_class=HTMLResponse)
    app.add_api_route("/step/7", ntfy_url_get, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/step/7", ntfy_url_post, methods=["POST"], response_class=HTMLResponse)
    app.add_api_route("/step/8", ntfy_topic_get, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/step/8", ntfy_topic_post, methods=["POST"], response_class=HTMLResponse)
    app.add_api_route("/step/9", ntfy_probe_get, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/step/9", ntfy_probe_post, methods=["POST"], response_class=HTMLResponse)
    app.add_api_route("/step/10", rssi_get, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/step/10", rssi_post, methods=["POST"], response_class=HTMLResponse)
