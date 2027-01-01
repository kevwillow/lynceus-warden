"""Review page + real apply pipeline + SSE progress (F6 Phase 2a/2b).

The review page is the wizard's final ceremony before the apply.
Phase 2a captured the operator's intent as a validated ``Config``
and showed a noop apply placeholder; Phase 2b replaces that
placeholder with the real ``apply_config`` invocation, streamed
back to the operator's browser via SSE while it runs.

Surfaces:
* ``GET /review`` — human-readable HTML, secrets redacted, with
  "Edit step X" links per section so the operator can jump back
  to fix anything. The Apply button is disabled when the Config
  fails validation.
* ``GET /apply-preview.json`` — the validated ``Config`` as JSON,
  same redactions, kept post-Phase-2b for operators / scripts
  that want to diff the wizard's output against an existing
  lynceus.yaml.
* ``POST /apply`` — kicks off the real apply pipeline.
  ``apply_config`` runs in a worker thread via
  ``asyncio.to_thread``; each step is streamed to the operator's
  browser via an ``SSEProgressSink`` that bridges to an
  ``asyncio.Queue``. Returns 303 to ``/apply-progress`` so the
  browser loads the progress page; 409 if a prior apply is still
  running; 303 to ``/review`` if the Config can't be built.
* ``GET /apply-progress`` — renders ``apply_progress.html`` which
  opens an ``EventSource("/apply-stream")`` and updates the DOM
  per record. On stream-end, navigates to ``/apply-complete``.
  State-aware: bounces idle sessions back to ``/review`` and
  terminal sessions forward to ``/apply-complete``.
* ``GET /apply-stream`` — SSE endpoint. Drains
  ``session.apply_queue`` and yields ``data: <json>`` events,
  with a final ``event: end`` before close.

The Config built here uses the daemon's own ``Config(...)``
constructor — there is no parallel validation surface.
"""

from __future__ import annotations

import asyncio
import json
import logging
import traceback
from pathlib import Path
from typing import TYPE_CHECKING, Any

from fastapi import Request
from fastapi.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from pydantic import ValidationError

from lynceus import paths
from lynceus.cli.setup import _redact_kismet_api_key
from lynceus.config import BleBridgeConfig, CaptureConfig, Config
from lynceus.redact import redact_ntfy_topic, url_without_password
from lynceus.setup.core import _previous_heartbeat_enabled, apply_config, stored_path
from lynceus.setup.models import ApplyReport, ApplyStep, ArgusChoice
from lynceus.setup.web.session import WizardSession
from lynceus.setup.web.sse_sink import SSEProgressSink, serialize_step

if TYPE_CHECKING:
    from fastapi import FastAPI

logger = logging.getLogger(__name__)

# Touch 3 teardown constants. APPLY_GRACE_SECONDS is the
# "operator walked away" safety net per the dynamic choice (Done +
# Ctrl-C + 10-min auto-exit): if the apply finishes and Done never
# fires, the server self-exits after this many seconds so the
# wizard doesn't leak as an orphan process. DONE_SHUTDOWN_DELAY_SECONDS
# gives the "Server shutting down" response time to flush before the
# socket closes. Tests monkeypatch both to short values so the test
# suite doesn't stall.
APPLY_GRACE_SECONDS: float = 600.0
DONE_SHUTDOWN_DELAY_SECONDS: float = 0.5

# Map of Config field path (Pydantic loc tuple joined with ".") to
# the wizard step ordinal that owns it. Drives the "Edit step X"
# links the review page surfaces when validation fails on a
# specific field. Keys cover the fields the wizard captures; fields
# Config defaults silently aren't expected to fail and aren't
# represented here (a failure on one of those is surfaced generically
# with a link back to the review page itself).
FIELD_STEP_INDEX: dict[str, int] = {
    "kismet_url": 1,
    "kismet_api_key": 2,
    "kismet_sources": 4,
    "capture.probe_ssids": 5,
    "capture.ble_friendly_names": 6,
    "ntfy_url": 7,
    "ntfy_topic": 8,
    # Asked on step 9 alongside the ntfy probe, not on a step of its own:
    # it is delivered over ntfy and step 7 already skips 8 and 9 when the
    # operator declines ntfy.
    "heartbeat_enabled": 9,
    "min_rssi": 10,
    "severity_overrides_path": 11,
}


def _session(request: Request) -> WizardSession:
    state = request.app.state
    return state.session_store.get_or_create(state.setup_token)


def _redirect(request: Request, path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


def _render(
    request: Request,
    name: str,
    *,
    status_code: int = 200,
    **context,
) -> HTMLResponse:
    from lynceus import __version__
    from lynceus.setup.web.app import STEP_TITLES, TOTAL_STEPS

    base = {
        "version": __version__,
        "step_titles": STEP_TITLES,
        "total_steps": TOTAL_STEPS,
        "step_index": 0,  # Review/apply pages sit outside the numbered flow.
    }
    base.update(context)
    return request.app.state.templates.TemplateResponse(
        request=request,
        name=name,
        context=base,
        status_code=status_code,
    )


def _build_config_from_session(
    answers: dict[str, Any], *, previous_heartbeat: bool = False
) -> Config:
    """Construct a ``Config`` from the wizard's per-step answers.

    Empty strings for optional secrets (ntfy_url, ntfy_topic) map
    to ``None`` so the daemon treats them as "ntfy disabled" rather
    than "empty topic" (which would 404 the publish). ``min_rssi``
    is preserved as-typed; missing means default.

    Raises ``ValidationError`` on any Config-level validation
    failure (URL scheme, range, etc.).
    """
    return Config(
        kismet_url=answers.get("kismet_url") or "",
        kismet_api_key=answers.get("kismet_api_key") or None,
        kismet_sources=answers.get("kismet_sources") or None,
        capture=CaptureConfig(
            probe_ssids=bool(answers.get("probe_ssids", False)),
            ble_friendly_names=bool(answers.get("ble_friendly_names", True)),
        ),
        # Must be threaded through: apply_config renders the file from this
        # Config, so omitting it would silently discard the operator's answer
        # and always emit enabled: false.
        ble_bridge=BleBridgeConfig(
            enabled=bool(answers.get("ble_bridge_enabled", False)),
            adapter=answers.get("ble_bridge_adapter") or BleBridgeConfig().adapter,
        ),
        ntfy_url=answers.get("ntfy_url") or None,
        ntfy_topic=answers.get("ntfy_topic") or None,
        min_rssi=answers.get("min_rssi"),
        # ⛔ Seeded from the operator's EXISTING file when the wizard never
        # asked. The heartbeat question lives on step 9, and step 7 skips
        # straight to step 10 when ntfy is declined -- so an operator who
        # declined ntfy answers nothing here. The renderer emits this key
        # unconditionally, which takes it out of `carry_forward_settings`'
        # protection, so defaulting to False would switch off a hand-edited
        # `heartbeat_enabled: true` on every such --reconfigure.
        heartbeat_enabled=bool(
            answers.get("heartbeat_enabled", previous_heartbeat)
        ),
    )


def _resolve_apply_args(
    session: WizardSession,
    scope: str,
    *,
    target_path: Path,
    previous_heartbeat: bool,
) -> tuple[Config, Path, Path, set[str] | None, ArgusChoice]:
    """Build the apply_config arg tuple from session.answers.

    Returns ``(config_with_rules_path, severity_path, allowlist_path,
    enabled_rule_types, argus_choice)``. The Config is mutated to carry
    ``rules_path`` when alerting is on + at least one rule type is
    selected; that single-render path mirrors ``apply_config``'s
    built-in rules-step contract (see the "Single-render path" branch
    in core.py).

    ``argus_choice`` is built from ``session.answers["argus_choice"]``
    (captured by the Argus loading step). Operators who never visit the
    Argus step land on the operator-safe default (``skip``) so the
    apply pipeline doesn't auto-import behind their back.

    ``target_path`` is the operator's config, whose allowlist path is kept.

    ``previous_heartbeat`` is the setting in the operator's existing file,
    kept when the wizard never asked. It has no default on purpose: leaving
    it out made Apply switch off a heartbeat the operator had turned on.
    """
    answers = session.answers
    config = _build_config_from_session(
        answers, previous_heartbeat=previous_heartbeat
    )
    severity_str = answers.get("severity_overrides_path")
    if severity_str:
        severity_path = Path(severity_str)
    else:
        # The per-scope default, as the CLI offers it.
        severity_path = paths.default_config_dir(scope) / "severity_overrides.yaml"
    # No prompt for the allowlist: the file the config already names, else the
    # per-scope default (scaffolded empty so /allowlist surfaces cleanly).
    allowlist_path = stored_path(
        target_path, "allowlist_path", paths.default_allowlist_path(scope)
    )
    enabled_list = answers.get("enabled_rule_types") or []
    enable_alerting = bool(answers.get("enable_alerting", False))
    if enable_alerting and enabled_list:
        enabled_rule_types: set[str] | None = set(enabled_list)
        # Set Config.rules_path so apply_config's single-render path
        # writes the comment block inline. apply_config's write_rules
        # step gates on Config.rules_path AND enabled_rule_types non-
        # empty.
        config = config.model_copy(
            update={"rules_path": str(paths.default_config_dir(scope) / "rules.yaml")}
        )
    else:
        enabled_rule_types = None
    argus_choice = _argus_choice_from_session(answers)
    return config, severity_path, allowlist_path, enabled_rule_types, argus_choice


def _argus_choice_from_session(answers: dict[str, Any]) -> ArgusChoice:
    """Translate the wizard's session answers into an ``ArgusChoice``.

    Missing / malformed answers fall through to ``mode="skip"`` so the
    operator-safe default applies even for operators who skipped the
    Argus step entirely (e.g. by deep-linking to /review).
    """
    raw = answers.get("argus_choice") or {}
    if not isinstance(raw, dict):
        return ArgusChoice(mode="skip")
    mode = raw.get("mode")
    if mode not in ("skip", "bundled", "github", "file"):
        return ArgusChoice(mode="skip")
    return ArgusChoice(
        mode=mode,
        file_path=raw.get("file_path") or None,
        github_repo=raw.get("github_repo") or "kevwillow/argus-db",
        github_ref=raw.get("github_ref") or None,
    )


def _format_validation_errors(exc: ValidationError) -> list[dict[str, Any]]:
    """Turn a Pydantic ValidationError into review-page rows."""
    rows = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        rows.append({
            "field": loc,
            "message": err.get("msg", "invalid"),
            "step_index": FIELD_STEP_INDEX.get(loc),
        })
    return rows


def _redact_config_dict(data: dict[str, Any]) -> dict[str, Any]:
    """Apply per-field redactions to a dumped Config dict.

    Mutates ``data`` and returns it. Redacts the two shared-secret
    fields the wizard collects: ``kismet_api_key`` (head/tail
    preview) and ``ntfy_topic`` (head + bullets + tail).
    """
    for key in ("kismet_url", "ntfy_url"):
        if data.get(key):
            data[key] = url_without_password(data[key])
    if data.get("kismet_api_key"):
        data["kismet_api_key"] = _redact_kismet_api_key(data["kismet_api_key"])
    if data.get("ntfy_topic"):
        data["ntfy_topic"] = redact_ntfy_topic(data["ntfy_topic"])
    if data.get("ntfy_auth_token"):
        data["ntfy_auth_token"] = "•••"
    return data


def _summarize(
    answers: dict[str, Any],
    config: Config | None,
    *,
    previous_heartbeat: bool = False,
) -> dict[str, Any]:
    """Build the section-by-section summary the HTML template renders.

    ``previous_heartbeat`` must be the value Apply uses, so the page shows
    what Apply will write.
    """
    argus_raw = answers.get("argus_choice") or {}
    argus_mode = argus_raw.get("mode") if isinstance(argus_raw, dict) else None
    if argus_mode not in ("skip", "bundled", "github", "file"):
        argus_mode = "skip"
    rssi = answers.get("min_rssi", "(default)")
    return {
        "kismet_url": url_without_password(answers.get("kismet_url", "")) or "(not set)",
        "kismet_api_key_preview": (
            _redact_kismet_api_key(answers.get("kismet_api_key", ""))
            if answers.get("kismet_api_key") else "(not set)"
        ),
        "kismet_sources": answers.get("kismet_sources") or [],
        "probe_ssids": bool(answers.get("probe_ssids", False)),
        "ble_friendly_names": bool(answers.get("ble_friendly_names", True)),
        "ble_bridge_enabled": bool(answers.get("ble_bridge_enabled", False)),
        "ble_bridge_adapter": answers.get("ble_bridge_adapter") or BleBridgeConfig().adapter,
        "ntfy_url": url_without_password(answers.get("ntfy_url", "")) or "(ntfy skipped)",
        "ntfy_topic_preview": (
            redact_ntfy_topic(answers.get("ntfy_topic", ""))
            if answers.get("ntfy_topic") else "(ntfy skipped)"
        ),
        "heartbeat_enabled": bool(
            answers.get("heartbeat_enabled", previous_heartbeat)
        ),
        "min_rssi": "no floor" if rssi is None else rssi,
        "severity_overrides_path": (
            answers.get("severity_overrides_path") or "(default)"
        ),
        "enable_alerting": bool(answers.get("enable_alerting", False)),
        "enabled_rule_types": answers.get("enabled_rule_types") or [],
        "argus_mode": argus_mode,
        "argus_file_path": (
            argus_raw.get("file_path") if isinstance(argus_raw, dict) else None
        ) or "",
        "argus_github_repo": (
            argus_raw.get("github_repo") if isinstance(argus_raw, dict) else None
        ) or "kevwillow/argus-db",
        "argus_github_ref": (
            argus_raw.get("github_ref") if isinstance(argus_raw, dict) else None
        ) or "",
    }


# ---- review + preview ------------------------------------------------------


async def review_get(request: Request) -> HTMLResponse:
    state = request.app.state
    session = _session(request)
    config: Config | None = None
    errors: list[dict[str, Any]] = []
    previous_heartbeat = _previous_heartbeat_enabled(state.target_path)
    try:
        config = _build_config_from_session(
            session.answers, previous_heartbeat=previous_heartbeat
        )
    except ValidationError as exc:
        errors = _format_validation_errors(exc)
    return _render(
        request,
        "review.html",
        config=config,
        errors=errors,
        summary=_summarize(
            session.answers, config, previous_heartbeat=previous_heartbeat
        ),
        scope=state.scope,
        target_path=str(state.target_path),
        reconfigure=state.reconfigure,
    )


async def apply_preview_json(request: Request) -> JSONResponse:
    """Validated Config as JSON, secrets redacted. Kept post-Phase-2b
    for scripts that want to diff the wizard's output against an
    existing lynceus.yaml; the real apply at ``POST /apply`` is the
    primary path."""
    state = request.app.state
    session = _session(request)
    try:
        config = _build_config_from_session(
            session.answers,
            previous_heartbeat=_previous_heartbeat_enabled(state.target_path),
        )
    except ValidationError as exc:
        return JSONResponse(
            {"valid": False, "errors": _format_validation_errors(exc)},
            status_code=400,
        )
    # Not asked, so not in the session: what Apply will write.
    config.db_path = str(
        stored_path(state.target_path, "db_path", paths.default_db_path(state.scope))
    )
    config.allowlist_path = str(
        stored_path(state.target_path, "allowlist_path", paths.default_allowlist_path(state.scope))
    )
    data = config.model_dump(mode="json")
    _redact_config_dict(data)
    argus_choice = _argus_choice_from_session(session.answers)
    return JSONResponse({
        "valid": True,
        "config": data,
        "extras": {
            "severity_overrides_path": session.answers.get("severity_overrides_path"),
            "enable_alerting": bool(session.answers.get("enable_alerting", False)),
            "enabled_rule_types": session.answers.get("enabled_rule_types") or [],
            "argus_choice": {
                "mode": argus_choice.mode,
                "file_path": argus_choice.file_path,
                "github_repo": argus_choice.github_repo,
                "github_ref": argus_choice.github_ref,
            },
            "scope": state.scope,
            "target_path": str(state.target_path),
            "reconfigure": bool(state.reconfigure),
            "skip_probes": bool(state.skip_probes),
        },
    })


# ---- apply pipeline -------------------------------------------------------


async def _run_apply_task(
    *,
    app_state,
    session: WizardSession,
    config: Config,
    severity_path: Path,
    allowlist_path: Path,
    enabled_rule_types: set[str] | None,
    queue: asyncio.Queue,
    loop: asyncio.AbstractEventLoop,
    argus_choice: ArgusChoice | None = None,
) -> None:
    """Background task that runs ``apply_config`` in a worker thread.

    On completion: stores the ``ApplyReport`` on ``session.apply_report``
    and transitions ``session.apply_state`` to ``completed`` / ``failed``
    based on the report's overall_status.

    On exception (``SetupError`` mid-chain): synthesizes a failed
    ``ApplyStep`` capturing the exception, pushes it to the SSE
    queue so the live stream sees the failure, builds a partial
    ``ApplyReport`` from whatever the sink had captured pre-exception
    plus the synthetic step, and transitions to ``failed``.

    Always pushes ``None`` (the sentinel) to the queue at the end so
    the SSE generator can terminate the stream cleanly.

    Touch 3 grace window: schedules a 10-minute timer to auto-exit
    the server if Done never fires. The timer is stashed on the
    session so /done can cancel it.
    """
    # Capture the new terminal state separately from session.apply_state
    # so the finally block can arm the grace timer BEFORE flipping state
    # (Finding 4.1). The default "running" means CancelledError mid-
    # to_thread leaves state at "running" — Finding 7.2 in finally
    # converts that to a terminal "failed".
    new_state: str = "running"
    # Finding 2.2: keep sink construction INSIDE the try so a raising
    # __init__ doesn't skip the finally and leave the SSE consumer
    # blocked on the never-posted sentinel. Sink is None on the
    # construction-failure path; the except / finally branches that
    # read sink.records guard against it.
    sink: SSEProgressSink | None = None
    # Operator-safe default for callers that don't supply a choice
    # (today's only such caller is one existing cancellation-path test;
    # the production /apply route always passes the operator's choice).
    effective_argus_choice = argus_choice or ArgusChoice(mode="skip")
    try:
        sink = SSEProgressSink(queue, loop)
        report = await asyncio.to_thread(
            apply_config,
            config,
            scope=app_state.scope,
            target_path=app_state.target_path,
            severity_overrides_path=severity_path,
            allowlist_path=allowlist_path,
            enabled_rule_types=enabled_rule_types,
            argus_choice=effective_argus_choice,
            progress=sink,
        )
        session.apply_report = report
        new_state = "completed" if report.overall_status == "ok" else "failed"
    except Exception as exc:
        logger.exception("apply_config raised in wizard background task")
        tb = traceback.format_exc()
        # Finding 2.2: guard the synthetic message build against a
        # broken __str__ on the underlying exception — letting it
        # propagate here would skip the partial-report write and
        # strand apply_state at "running".
        try:
            exc_str = str(exc)
        except Exception:
            exc_str = "<unprintable>"
        synthetic = ApplyStep(
            name="apply_config",
            status="failed",
            message=f"{type(exc).__name__}: {exc_str}",
            detail={"traceback": tb},
        )
        # Push to the queue so the live stream surfaces the failure
        # before the operator hits the completion page.
        await queue.put(serialize_step(synthetic))
        prior_records = tuple(sink.records) if sink is not None else ()
        session.apply_report = ApplyReport(steps=(*prior_records, synthetic))
        new_state = "failed"
    finally:
        # Finding 7.2: asyncio.CancelledError is a BaseException, not
        # an Exception, so the `except Exception` branch above does
        # not catch it. If the task was cancelled mid-to_thread
        # (uvicorn shutdown / future cancel path) new_state stays at
        # its initial "running" value and the finally would assign
        # that back to session.apply_state — leaving the session
        # stranded so /apply-complete bounces to /apply-progress
        # which hangs on the empty SSE queue. Synthesize a failed
        # step here so the session reaches a terminal state and the
        # operator's completion page can render.
        if new_state == "running":
            cancel_step = ApplyStep(
                name="apply_config",
                status="failed",
                message="apply task cancelled before completion",
                detail=None,
            )
            if session.apply_report is None:
                prior_records = tuple(sink.records) if sink is not None else ()
                session.apply_report = ApplyReport(
                    steps=(*prior_records, cancel_step),
                )
            # ⛔ The step must reach the QUEUE as well as the report, and
            # this is the only terminal path that used to skip it. The
            # success path emits its records through the sink and the
            # `except Exception` path above pushes its synthetic step at
            # line ~454; a cancel pushed nothing, so an operator watching
            # /apply-progress saw the stream open, emit `event: end` and
            # close, with no record that anything had happened at all.
            # Measured before this line existed: the whole payload was
            # `event: end\ndata: {}\n\n`.
            #
            # 🪤 Finding 7.2 fixed the STATE on this path and stopped
            # there, so the completion page rendered while the live view
            # stayed silent. The two surfaces disagreed about the same
            # apply -- ⇒ [[audit-a-fix-against-its-own-principle]].
            #
            # put_nowait for the same reason as the sentinel below: this
            # runs during a CancelledError unwind, where an await can be
            # re-cancelled before it completes.
            # Deferred for the same ordering reason as the sentinel below: a
            # direct put here would jump ahead of step records still pending as
            # scheduled callbacks, and the generator would emit them out of
            # order or, if this were the last item before the sentinel, not at
            # all.
            loop.call_soon_threadsafe(queue.put_nowait, serialize_step(cancel_step))
            new_state = "failed"
        # Finding 1.5: put_nowait (not await put) so a CancelledError
        # landing right at the sentinel-push point cannot skip the
        # sentinel and leave SSE consumers blocked on the never-
        # arriving None. The queue is unbounded so QueueFull cannot
        # fire.
        # ⛔ The sentinel must be scheduled through the loop's ready queue, NOT
        # put directly, or it can overtake step records that are still pending.
        #
        # Measured on Python 3.13 (2026-08-24), ~50% of isolated runs:
        # `SSEProgressSink.record()` enqueues via
        # `loop.call_soon_threadsafe(queue.put_nowait, ...)` from the worker
        # thread, which SCHEDULES the put. A bare `queue.put_nowait(None)` here
        # executes IMMEDIATELY, because this `finally` already runs on the loop.
        # So the sentinel could land while record callbacks were still sitting
        # in the ready queue; the SSE generator then drained the sentinel first,
        # emitted `event: end` and stopped. The whole payload was
        # `event: end\ndata: {}` and every step record was lost.
        #
        # `call_soon_threadsafe` from ON the loop appends to the SAME ready
        # queue, so the sentinel is now guaranteed to run AFTER every record
        # already scheduled. The ordering is FIFO, which is the property the
        # generator depends on.
        #
        # 🪤 This is what the weekly `latest-deps (3.13)` job was catching. It
        # is NOT the cancelled-apply defect fixed in #222; that fix was real but
        # addressed a different route to the same empty-stream symptom.
        loop.call_soon_threadsafe(queue.put_nowait, None)
        # Schedule the walked-away grace timer (Touch 3). If Done
        # POSTs first, it cancels this task. The scheduling lives in
        # a module-local helper so Touch 3 can import + override it
        # in tests without weaving fixtures through every apply path.
        # Arm BEFORE the terminal state flip so a re-apply POST's
        # cancel-prior-grace block sees the task and can cancel it
        # cleanly — otherwise the new POST runs while the prior
        # task is mid-finally with apply_grace_task still None, and
        # the grace timer ends up armed against the NEW apply run
        # (Finding 4.1).
        _schedule_apply_grace_shutdown(app_state, session)
        session.apply_state = new_state  # type: ignore[assignment]


def _schedule_apply_grace_shutdown(app_state, session: WizardSession) -> None:
    """Schedule the post-apply 10-minute walked-away timer.

    Per the dynamic teardown decision (Done click + Ctrl-C + 10-min
    grace window): apply completion arms a timer that triggers a
    clean ``server.should_exit = True`` after
    ``APPLY_GRACE_SECONDS``. The /done handler cancels this timer
    when the operator clicks Done — Done is the primary signal, the
    timer is just the safety net for an operator who walks away.

    Stored on ``session.apply_grace_task`` so /done can cancel it.
    No-op (with a debug log) if no server instance is exposed on
    app.state (test-only path where uvicorn was mocked away).
    """
    server = getattr(app_state, "server", None)
    if server is None:
        logger.debug("grace shutdown skipped: no app.state.server (test path?)")
        return
    session.apply_grace_task = asyncio.create_task(
        _grace_shutdown(server, APPLY_GRACE_SECONDS)
    )


async def _grace_shutdown(server, delay: float) -> None:
    """Sleep then signal shutdown. CancelledError means /done took
    over and we should stand down silently."""
    try:
        await asyncio.sleep(delay)
    except asyncio.CancelledError:
        # /done cancelled us — this is the normal path, not an error.
        raise
    logger.info(
        "apply grace window (%.0fs) elapsed without /done click; signaling shutdown",
        delay,
    )
    server.should_exit = True


async def _shutdown_after_delay(server, delay: float) -> None:
    """Wait briefly so the calling response can flush, then signal
    shutdown. Used by the /done handler."""
    await asyncio.sleep(delay)
    if server is not None:
        server.should_exit = True


async def done_post(request: Request) -> Response:
    """Operator clicked Done on the completion page.

    Refuses with 409 if an apply is still mid-pipeline (Finding 3.1):
    /done schedules ``server.should_exit = True`` and uvicorn tears
    the loop down — but the worker thread running apply_config
    continues against a closing executor with brittle results
    (partial file writes mitigated only by _atomic_write, abandoned
    bundled-import subprocess). The completion page redirects
    "running" sessions back to /apply-progress, so a careful operator
    won't hit this — but an operator with a stale /apply-complete
    tab from a prior failed run can race the buttons.

    On non-running states: cancels any pending grace-window timer
    (Done is the explicit signal that supersedes it), schedules a
    brief-delay shutdown via ``server.should_exit = True``, and
    returns a "Setup complete — server shutting down" page so the
    operator's browser sees a confirmation before the socket closes.

    The shutdown task is stored on ``session.shutdown_task`` to
    prevent the asyncio loop from weakly GC'ing it before it fires
    (Finding 3.4).

    No-op on the shutdown if ``app.state.server`` isn't exposed
    (test-only path where uvicorn was mocked). The page still
    renders so behavioral tests can assert it without booting
    uvicorn.
    """
    state = request.app.state
    session = _session(request)

    # Finding 3.1: refuse Done mid-apply. Render a styled HTML page
    # rather than the bare text/plain default — Finding 1.3 (PRESHIP):
    # the only realistic path here is the operator with a stale
    # /apply-complete tab from a prior run, who DOES see this in their
    # browser; unstyled text with no link forward is a worse UX than
    # the rest of the wizard's state-aware redirects. Status stays 409.
    if session.apply_state == "running":
        return _render(
            request,
            "done_busy.html",
            status_code=409,
            scope=state.scope,
            target_path=str(state.target_path),
        )

    # Cancel the grace timer. CancelledError on the awaiting
    # _grace_shutdown is the documented "Done won the race" path.
    if session.apply_grace_task is not None and not session.apply_grace_task.done():
        session.apply_grace_task.cancel()
        session.apply_grace_task = None

    server = getattr(state, "server", None)
    if server is not None:
        # Schedule the shutdown; don't await it here or we'd block
        # the response. The brief delay gives the HTML below time to
        # land in the operator's browser before uvicorn tears the
        # socket down. Hold a strong ref on the session so the loop
        # doesn't GC the task before it fires (Finding 3.4).
        session.shutdown_task = asyncio.create_task(
            _shutdown_after_delay(server, DONE_SHUTDOWN_DELAY_SECONDS)
        )

    return _render(
        request,
        "done.html",
        scope=state.scope,
        target_path=str(state.target_path),
    )


async def apply_post(request: Request) -> Response:
    """Kick off the real apply pipeline.

    State machine:
      * idle → running (start apply, redirect to /apply-progress)
      * running → 409 (already in flight; defense in depth — the
        review-page Apply button is also disabled on click)
      * completed | failed → running (re-run, start fresh apply)

    Returns 303 → /review on ValidationError so the operator can
    fix the offending field. Returns 409 on double-Apply.
    """
    state = request.app.state
    session = _session(request)

    try:
        (
            config,
            severity_path,
            allowlist_path,
            enabled_rule_types,
            argus_choice,
        ) = _resolve_apply_args(
            session,
            scope=state.scope,
            target_path=state.target_path,
            previous_heartbeat=_previous_heartbeat_enabled(state.target_path),
        )
    except ValidationError:
        # Validation re-renders the review page; we don't surface
        # the errors via a flash message — /review reads
        # session.answers + rebuilds Config + shows the errors
        # inline, so the redirect is idempotent.
        return _redirect(request, "/review")

    # Finding 1.1: hold the session-scoped lock across the
    # check-then-set so the invariant "at most one apply task per
    # session" survives any future await inserted between the check
    # and the state flip. Today no awaits sit between them so the
    # pair is event-loop-atomic without the lock; adding the lock
    # makes the invariant explicit rather than implicit-and-fragile.
    async with session.apply_lock:
        if session.apply_state == "running":
            return Response("apply already in progress", status_code=409)

        # Fresh queue per apply. Re-runs land here and overwrite the
        # prior queue; the old SSE generator will have already drained
        # to its sentinel and closed.
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue = asyncio.Queue()
        # Cancel any prior grace timer from a previous apply.
        if session.apply_grace_task is not None and not session.apply_grace_task.done():
            session.apply_grace_task.cancel()
            session.apply_grace_task = None
        # Finding 7.1: create the task BEFORE flipping state to
        # "running" so a create_task failure (closed loop, system
        # resource limits) cannot strand the session at "running"
        # with no task to advance it through the state machine —
        # which would also wedge the 409 guard on a subsequent
        # /apply attempt. asyncio.create_task only schedules; the
        # task body runs after this handler returns and yields
        # control, so the state-flip below still lands before the
        # task can observe it.
        try:
            task = asyncio.create_task(
                _run_apply_task(
                    app_state=state,
                    session=session,
                    config=config,
                    severity_path=severity_path,
                    allowlist_path=allowlist_path,
                    enabled_rule_types=enabled_rule_types,
                    argus_choice=argus_choice,
                    queue=queue,
                    loop=loop,
                )
            )
        except RuntimeError:
            logger.exception("could not schedule apply task")
            return Response(
                "apply could not be scheduled (event loop unavailable)",
                status_code=503,
            )
        session.apply_queue = queue
        session.apply_state = "running"
        session.apply_report = None
        # Reset the consumed flag so /apply-stream serves the new
        # run's events rather than 410-ing on the prior run's drained
        # state. Reset the active flag too — Finding 1.1 (PRESHIP): if
        # a prior generator was garbage-collected unstarted (client
        # disconnect between handler return and Starlette's first
        # await), the generator's finally never fired and the flag
        # stayed True; without this reset every future SSE consumer on
        # the session 409s and the operator is wedged until restart.
        session.apply_stream_consumed = False
        session.apply_stream_active = False
        session.apply_task = task
    return _redirect(request, "/apply-progress")


async def apply_progress_get(request: Request) -> Response:
    """Render the progress page that opens the SSE connection.

    State-aware so the operator can refresh, deep-link, or
    bookmark without breaking:
      * idle → /review (no apply ever started)
      * running → render progress page
      * completed | failed → /apply-complete (already done)
    """
    session = _session(request)
    if session.apply_state == "idle":
        return _redirect(request, "/review")
    if session.apply_state in ("completed", "failed"):
        return _redirect(request, "/apply-complete")
    # Render with target/scope so the page can show what's being
    # written without re-loading session.answers in JS.
    state = request.app.state
    return _render(
        request,
        "apply_progress.html",
        scope=state.scope,
        target_path=str(state.target_path),
    )


async def apply_complete_get(request: Request) -> Response:
    """Render the completion summary from session.apply_report.

    State-aware: idle → /review (no apply ran), running →
    /apply-progress (browser may have raced ahead of the SSE end
    event), terminal (completed/failed) → render the template.

    The completion summary shows one row per ApplyStep with status
    icon + message + collapsible detail. On the failed path,
    surfaces the first failed step prominently and offers a Re-run
    button (which POSTs to /apply); the Done button POSTs to /done
    on every path (Touch 3 wires the actual shutdown).
    """
    state = request.app.state
    session = _session(request)
    if session.apply_state == "idle":
        return _redirect(request, "/review")
    if session.apply_state == "running":
        return _redirect(request, "/apply-progress")
    # Terminal state.
    report = session.apply_report
    failed_step = None
    if report is not None:
        for s in report.steps:
            if s.status == "failed":
                failed_step = s
                break
    overall_ok = session.apply_state == "completed"
    return _render(
        request,
        "apply_complete.html",
        report=report,
        failed_step=failed_step,
        overall_ok=overall_ok,
        scope=state.scope,
        target_path=str(state.target_path),
    )


async def apply_stream_get(request: Request) -> Response:
    """SSE endpoint. Drains session.apply_queue.

    Yields one ``data: <json>`` event per ``ApplyStep`` record;
    ends with ``event: end`` so the client can navigate without
    relying on connection-error handling.

    State-aware so an EventSource reconnect after the apply finished
    doesn't hang forever on the empty drained queue (Findings 2.3, 5.1):

      * idle              → 404 (no apply ever started on this session)
      * running           → stream the queue as today
      * terminal + drained → 410 (a prior generator already consumed
                              the queue to its sentinel; nothing more
                              will be enqueued)
      * terminal + queue  → stream the tail (operator's first connection
        not yet drained     after a fast apply; they still see the
                            transcript and the closing event: end)
    """
    session = _session(request)
    queue = session.apply_queue
    if session.apply_state == "idle" or queue is None:
        # No apply ever started on this session. JSON close so the
        # client's EventSource sees a definitive failure.
        return JSONResponse(
            {"error": "no apply in progress"},
            status_code=404,
        )
    if (
        session.apply_state in ("completed", "failed")
        and session.apply_stream_consumed
    ):
        # The apply finished AND a prior generator already drained
        # the queue to its sentinel. A new EventSource reconnect
        # here would block forever on queue.get() because nothing
        # else will be enqueued. 410 Gone tells the client the
        # stream is permanently unavailable; the operator can
        # navigate to /apply-complete to see the transcript.
        return JSONResponse(
            {"error": "apply stream already drained"},
            status_code=410,
        )
    if session.apply_stream_active:
        # Finding 1.4: a generator is already draining the queue.
        # Two concurrent consumers would steal each other's records
        # via queue.get() (each item goes to exactly one consumer),
        # leaving one tab with a corrupt transcript and the other
        # possibly hung on the sentinel side of the split. Reject
        # the second connection rather than fan-out.
        return JSONResponse(
            {"error": "apply stream already has an active consumer"},
            status_code=409,
        )
    # Set the active flag synchronously here, BEFORE returning the
    # StreamingResponse. The generator body only runs when Starlette
    # starts iterating it, so a check-set inside the generator would
    # leave a TOCTOU window between two near-simultaneous GETs.
    # Single-process uvicorn with no await between check (above) and
    # this set keeps the pair event-loop-atomic.
    session.apply_stream_active = True

    async def event_stream():
        try:
            while True:
                item = await queue.get()
                if item is None:
                    # Sentinel — emit a closing event so JS can navigate
                    # cleanly rather than relying on onerror.
                    yield "event: end\ndata: {}\n\n"
                    break
                # Finding 2.5: defend against an item that bypasses
                # _json_safe (a future caller enqueues a raw object).
                # Without this guard, json.dumps would raise mid-
                # generator, the stream would die without the closing
                # event, and the client's onerror path would fire
                # without a definitive reason. Emit an error event +
                # the closing end so the client gets a clean close.
                try:
                    payload = json.dumps(item)
                except (TypeError, ValueError) as exc:
                    logger.exception(
                        "SSE generator failed to serialize queue item; "
                        "emitting event: error and closing the stream"
                    )
                    try:
                        err_payload = json.dumps({"error": str(exc)})
                    except Exception:
                        err_payload = '{"error": "unserializable"}'
                    yield f"event: error\ndata: {err_payload}\n\n"
                    yield "event: end\ndata: {}\n\n"
                    break
                yield f"data: {payload}\n\n"
        finally:
            # Mark drained so a subsequent reconnect 410s rather
            # than hanging on the now-empty queue. Cleanup runs on
            # both the normal sentinel exit and the GeneratorExit
            # path (client disconnect mid-stream).
            session.apply_stream_consumed = True
            session.apply_stream_active = False

    return StreamingResponse(
        event_stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            # Defensive: some reverse proxies (nginx) buffer
            # text/event-stream by default and break SSE. The
            # wizard runs on loopback in practice, but the header
            # is cheap insurance for an operator who tunnels via
            # an unusual setup.
            "X-Accel-Buffering": "no",
        },
    )


# ---- registration ---------------------------------------------------------


def register_review_routes(app: FastAPI) -> None:
    app.add_api_route("/review", review_get, methods=["GET"], response_class=HTMLResponse)
    app.add_api_route("/apply", apply_post, methods=["POST"])
    app.add_api_route(
        "/apply-preview.json",
        apply_preview_json,
        methods=["GET"],
        response_class=JSONResponse,
    )
    app.add_api_route(
        "/apply-progress",
        apply_progress_get,
        methods=["GET"],
    )
    app.add_api_route(
        "/apply-complete",
        apply_complete_get,
        methods=["GET"],
    )
    app.add_api_route(
        "/apply-stream",
        apply_stream_get,
        methods=["GET"],
    )
    app.add_api_route(
        "/done",
        done_post,
        methods=["POST"],
        response_class=HTMLResponse,
    )
