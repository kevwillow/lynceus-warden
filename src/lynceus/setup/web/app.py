"""FastAPI app factory for the lynceus-setup web wizard.

Separate app, separate lifecycle from ``lynceus.webui`` (the
persistent read-only dashboard). The wizard runs once when the
operator invokes ``lynceus-setup --web``, gates every non-exempt
route on a per-run setup token, reuses the existing
``CSRFMiddleware`` for state-changing routes, and serves a multi-
page form. Phase 2a ships the scaffold; routes for the form pages
land in Touches 4-7 below.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from lynceus import __version__
from lynceus.setup.core import stored_answers
from lynceus.setup.web.auth import SetupTokenMiddleware
from lynceus.setup.web.session import SessionStore
from lynceus.webui.csp import CSPMiddleware
from lynceus.webui.csrf import CSRFMiddleware, get_csrf_token

# Paths exempt from setup-token gating. ``/healthz`` is a liveness
# probe; ``/static`` is exempt so the operator's browser can fetch
# CSS without re-attaching the token to every asset URL (Pico assets
# are public anyway). Equal-or-child-of matching in the middleware
# means ``/static`` covers ``/static/pico.min.css`` without exempting
# ``/staticthing``.
TOKEN_EXEMPT_PATHS: tuple[str, ...] = ("/healthz", "/static")

# Ordered titles for the wizard's form steps. The progress indicator
# template reads this; the placeholder ``/step/<n>`` routes use the
# tuple length as the upper bound. Touches 4-7 below replace each
# placeholder with the real form route while keeping the same ordinal.
# Adding or reordering steps belongs in one place: here.
STEP_TITLES: tuple[str, ...] = (
    "Kismet URL",
    "Kismet API key",
    "Kismet probe",
    "Kismet sources",
    "Probe SSIDs",
    # Carries two decisions: capturing BLE advertised names, and whether to
    # run the passive BLE bridge. Both are "how much Bluetooth do you want",
    # and an operator treats them as one choice — same reasoning as the
    # Touch 5 merge below.
    "BLE capture",
    "ntfy URL",
    "ntfy topic",
    "ntfy probe",
    "RSSI threshold",
    "Severity overrides",
    # v0.7.7 Touch 5: merged the prior "Rules engine" (step 12) and
    # "Argus watchlist" (step 13) into a single configuration step.
    # Operators conceptually treat Argus setup as one decision; the
    # split added friction without giving them anything extra.
    "Argus configuration",
)
TOTAL_STEPS: int = len(STEP_TITLES)


def _resolve_wizard_templates_dir() -> Path:
    """Locate the wizard templates directory.

    Mirrors ``webui.app._resolve_templates_dir``: prefer
    ``importlib.resources`` (works inside an installed wheel), fall
    back to the source tree for editable installs and tests.
    """
    try:
        from importlib.resources import files

        p = Path(str(files("lynceus.setup.web") / "templates"))
        if p.is_dir():
            return p
    except (ModuleNotFoundError, TypeError, OSError):
        pass
    p = Path(__file__).resolve().parent / "templates"
    if p.is_dir():
        return p
    raise FileNotFoundError("Could not locate lynceus-setup wizard templates directory.")


def _resolve_webui_static_dir() -> Path:
    """Locate ``lynceus.webui``'s static dir for re-mounting.

    The wizard piggybacks on the dashboard's pico.css to avoid
    duplicating the asset (operator decision: shared mount). If the
    dashboard ever ships a wizard-incompatible CSS change, the wizard
    can carve out its own ``setup/web/static`` later — for now the
    shared mount is intentional.
    """
    try:
        from importlib.resources import files

        p = Path(str(files("lynceus.webui") / "static"))
        if p.is_dir():
            return p
    except (ModuleNotFoundError, TypeError, OSError):
        pass
    from lynceus import webui  # local import to avoid eager dashboard loading

    p = Path(webui.__file__).resolve().parent / "static"
    if p.is_dir():
        return p
    raise FileNotFoundError("Could not locate lynceus.webui static directory.")


def create_wizard_app(
    *,
    setup_token: str,
    scope: str,
    target_path: Path,
    reconfigure: bool = False,
    skip_probes: bool = False,
) -> FastAPI:
    """Build the wizard FastAPI app.

    ``setup_token`` gates every non-exempt route. ``scope``,
    ``target_path``, ``reconfigure``, ``skip_probes`` ride on
    ``app.state`` so the Phase 2b apply route can consume them without
    re-deriving from argparse.
    """
    app = FastAPI(
        title="lynceus-setup",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    app.state.setup_token = setup_token
    app.state.scope = scope
    app.state.target_path = target_path
    app.state.reconfigure = reconfigure
    app.state.skip_probes = skip_probes
    app.state.session_store = SessionStore()

    # --reconfigure starts from what is stored, so Next keeps it. ``stored``
    # stays server side: it holds the logins and the key.
    app.state.stored, app.state.stored_problem, app.state.stored_rejected = (
        stored_answers(target_path) if reconfigure else (None, None, [])
    )
    if app.state.stored:
        # Not the heartbeat: steps 9 to Apply read that from the file themselves.
        app.state.session_store.get_or_create(setup_token).answers.update(
            {k: v for k, v in app.state.stored.items() if k != "heartbeat_enabled"}
        )

    templates = Jinja2Templates(directory=str(_resolve_wizard_templates_dir()))
    templates.env.globals["csrf_token"] = lambda request: get_csrf_token(request)

    app.state.templates = templates

    app.mount(
        "/static",
        StaticFiles(directory=str(_resolve_webui_static_dir())),
        name="static",
    )

    # Middleware order: ``add_middleware`` wraps LIFO, so the LAST
    # added is OUTERMOST. We want the token gate to run first (cheap
    # reject of unauth requests before CSRF state setup), so CSRF is
    # added first and Token second.
    # Secure is decided per request from the scheme (see CSRFMiddleware).
    # This wizard is reached over plain HTTP, so in practice that is off here.
    app.add_middleware(CSRFMiddleware)
    app.add_middleware(
        SetupTokenMiddleware,
        setup_token=setup_token,
        exempt_paths=TOKEN_EXEMPT_PATHS,
    )
    # ⭐ OUTERMOST, so every response carries the policy -- including the 403s
    # SetupTokenMiddleware itself returns. This app shipped with NO CSP while
    # the dashboard had one, which was an omission rather than a decision: the
    # wizard is the MORE sensitive of the two, because it holds the Kismet API
    # key and the ntfy topic in flight and may be running as root.
    # Pinned by tests/test_setup_web_csp.py.
    app.add_middleware(CSPMiddleware)

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "lynceus-setup-web"})

    @app.get("/", response_class=HTMLResponse)
    async def landing(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="landing.html",
            context={
                "version": __version__,
                "scope": scope,
                "target_path": str(target_path),
                "stored_problem": app.state.stored_problem,
                "stored_rejected": app.state.stored_rejected,
                "step_titles": STEP_TITLES,
                "total_steps": TOTAL_STEPS,
                "step_index": 0,
            },
        )

    # GET only asks; POST cancels. Cancelling clears the wizard session, and
    # a GET that changes state can be fired by a prefetch or a stray link
    # (audit 2026-12-12). The footer's Cancel link lands on the question.
    @app.get("/cancel")
    async def cancel_confirm(request: Request):
        return templates.TemplateResponse(
            request=request,
            name="cancel_confirm.html",
            context={
                "version": __version__,
                "target_path": str(target_path),
                "step_titles": STEP_TITLES,
                "total_steps": TOTAL_STEPS,
                "step_index": 0,
            },
        )

    @app.post("/cancel")
    async def cancel(request: Request):
        # Finding 1.6: refuse Cancel while an apply is mid-pipeline.
        # session_store.clear() would orphan the running
        # _run_apply_task (it still holds a Python reference to the
        # OLD session and keeps writing files / chowning / running
        # the bundled-import subprocess) while letting the operator
        # re-walk the wizard with a fresh session whose apply_state
        # is "idle" — bypassing the /apply 409 guard and spawning a
        # second concurrent apply against the same target paths.
        # Redirect to /apply-progress so the operator sees the live
        # state they were trying to cancel out of.
        session = app.state.session_store.get_or_create(setup_token)
        if session.apply_state == "running":
            return RedirectResponse(
                "/apply-progress",
                status_code=303,
            )
        # Clear in-flight session state on cancel. The session store is
        # in-memory, but clearing makes the operator's "start over"
        # path predictable even if they re-open the wizard URL.
        app.state.session_store.clear()
        return templates.TemplateResponse(
            request=request,
            name="cancelled.html",
            context={
                "version": __version__,
                "target_path": str(target_path),
                "step_titles": STEP_TITLES,
                "total_steps": TOTAL_STEPS,
                "step_index": 0,
            },
        )

    # Real step routes. Each section module registers its own
    # ordinals; with Touch 6 landed, every step ordinal 1..TOTAL_STEPS
    # has a literal route, so /step/<unknown> 404s via FastAPI's
    # default unmatched-route handler.
    from lynceus.setup.web.review import register_review_routes
    from lynceus.setup.web.steps_argus import register_argus_step
    from lynceus.setup.web.steps_capture import register_capture_steps
    from lynceus.setup.web.steps_kismet import register_kismet_steps
    from lynceus.setup.web.steps_severity_rules import register_severity_rules_steps
    register_kismet_steps(app)
    register_capture_steps(app)
    register_severity_rules_steps(app)
    register_argus_step(app)
    register_review_routes(app)

    return app
