"""Application factory: lifespan (engine, schema guard, seed, capabilities), guards, routers, UI."""

import asyncio
import logging
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager, suppress

from fastapi import FastAPI, Request
from fastapi.routing import APIRoute
from sqlalchemy.exc import DatabaseError
from starlette.middleware.body_limit import RequestBodyLimitMiddleware
from starlette.routing import Match, Mount
from starlette.types import Scope

from app.api import (
    attack,
    attest,
    findings,
    honeypot,
    machine,
    projects,
    scans,
    stats,
    system,
    uploads,
)
from app.capabilities import load_capabilities
from app.config import Settings, get_settings
from app.db.session import SCHEMA_HINT, SchemaMismatch, SessionFactory, init_db, make_engine
from app.db.settings_store import seed_settings_if_empty
from app.errors import ApiError, install_error_handlers
from app.honeypot.manager import HoneypotManager
from app.jobs import cleanup, hooks
from app.jobs.runner import JobRunner
from app.security import (
    BodyLimitEnvelopeMiddleware,
    LocalOnlyMiddleware,
    SecurityHeadersMiddleware,
)

logger = logging.getLogger("vibescan.main")

BODY_LIMIT_SLACK = 1024 * 1024  # multipart framing on top of Settings.max_upload_bytes
SEED_FILENAME = "settings.seed.json"
API_FALLBACK_PATH = "/api/{rest:path}"
API_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
# Included when importable (R78): each lane adds its module, nobody edits this tuple again.
OPTIONAL_ROUTER_MODULES = ("app.api.ai", "app.api.routes", "app.api.network", "app.api.email")


def _degrade(app: FastAPI, reason: str) -> None:
    app.state.schema_ok = False
    app.state.schema_error = reason
    app.state.session_factory = None


def build_lifespan(settings: Settings) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings.ensure_dirs()
        engine = make_engine(settings.db_path)
        app.state.settings = settings
        app.state.engine = engine
        app.state.schema_ok = True
        app.state.schema_error = None
        app.state.session_factory = None
        app.state.runner = None
        app.state.honeypots = HoneypotManager(settings.data_dir)
        sweeper: asyncio.Task | None = None
        stop_sweep = threading.Event()
        try:
            try:
                await asyncio.to_thread(init_db, engine)
                factory = SessionFactory(engine)
                await asyncio.to_thread(
                    seed_settings_if_empty, factory, settings.data_dir / SEED_FILENAME
                )
            except SchemaMismatch as exc:
                # Keep serving: /api/health reports schema_ok=false and DB routes answer 503
                # with the hint, instead of the process dying before the browser can show
                # anything.
                _degrade(app, str(exc))
                logger.error("%s. %s", exc, SCHEMA_HINT)
            except DatabaseError as exc:
                # A corrupt or locked file ("file is not a database", "database is locked")
                # gets the same degraded start as a version mismatch.
                _degrade(app, str(exc).splitlines()[0] if str(exc) else type(exc).__name__)
                logger.warning(
                    "Local database unusable (%s). %s",
                    exc.__class__.__name__,
                    SCHEMA_HINT,
                    exc_info=True,
                )
            else:
                app.state.session_factory = factory
            app.state.capabilities = await asyncio.to_thread(
                load_capabilities, settings.capabilities_path
            )
            hooks.load_plugins()
            if app.state.schema_ok:
                app.state.runner = JobRunner(app.state.session_factory, settings)
                await app.state.runner.start()
            if app.state.schema_ok and settings.retention_sweep:
                # In the background: serving /api/health never waits for a sweep (R49).
                sweeper = asyncio.create_task(
                    cleanup.sweep_forever(app.state.session_factory, settings, stop_sweep),
                    name="vibescan-retention-sweep",
                )
            await app.state.honeypots.start_automatic()
            yield
        finally:
            await app.state.honeypots.stop_all()
            if sweeper is not None:
                stop_sweep.set()  # a sweep thread in flight stops at its next entry
                sweeper.cancel()
                with suppress(asyncio.CancelledError):
                    await sweeper
            if app.state.runner is not None:
                await app.state.runner.stop()
            engine.dispose()

    return lifespan


def register_routers(app: FastAPI) -> None:
    """One include_router line per API module.

    Runs before register_api_fallback: the catch-all /api/{rest:path} is added last, so it
    cannot shadow any router included here (Starlette matches in registration order).
    """
    app.include_router(system.router)
    app.include_router(uploads.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
    app.include_router(projects.router)
    app.include_router(stats.router)
    app.include_router(attest.router)
    app.include_router(machine.router)
    app.include_router(attack.router)
    app.include_router(honeypot.router)
    for module in OPTIONAL_ROUTER_MODULES:
        loaded = hooks.import_optional(module)
        if loaded is not None:
            app.include_router(loaded.router)


def _allowed_methods(app: FastAPI, scope: Scope) -> set[str]:
    """Methods with a real (non-fallback) route for this path.

    Asks each route to match a probe scope per method instead of walking route attributes:
    FastAPI wraps include_router() routes in a lazy container, so APIRoute.path_regex is not
    reachable from app.routes.
    """
    allowed: set[str] = set()
    for route in app.router.routes:
        if isinstance(route, APIRoute) and route.path == API_FALLBACK_PATH:
            continue
        if isinstance(route, Mount):
            # Mounts match every method, so probing one would turn a 404 into a 405. Do not
            # skip on a missing `methods` attribute instead: include_router() wraps routes in a
            # lazy container that has none and must still be probed.
            continue
        for method in API_METHODS:
            match, _ = route.matches({**scope, "method": method})
            if match == Match.FULL:
                allowed.add(method)
    return allowed


def register_api_fallback(app: FastAPI) -> None:
    """Unknown /api paths answer with the JSON envelope instead of the SPA's index.html."""

    async def api_fallback(request: Request, rest: str) -> None:
        allowed = _allowed_methods(request.app, request.scope)
        if allowed:
            raise ApiError(
                405,
                "method_not_allowed",
                f"{request.method} is not allowed on /api/{rest}",
                f"Allowed: {', '.join(sorted(allowed))}",
            )
        raise ApiError(
            404,
            "not_found",
            f"No API route /api/{rest}",
            "The page and the backend may be different versions; restart VibeScan with run",
        )

    app.add_api_route(API_FALLBACK_PATH, api_fallback, methods=API_METHODS, include_in_schema=False)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings if settings is not None else get_settings()
    settings.ensure_dirs()
    app = FastAPI(
        title="VibeScan",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=build_lifespan(settings),
    )
    # Last added is outermost: security headers wrap the guards (so 400/403/415 rejections carry
    # CSP/nosniff too); the byte-counting body limit is innermost, with the Content-Length
    # pre-check (JSON 413 envelope) just outside it.
    body_limit = settings.max_upload_bytes + BODY_LIMIT_SLACK
    app.add_middleware(RequestBodyLimitMiddleware, max_body_size=body_limit)
    app.add_middleware(BodyLimitEnvelopeMiddleware, max_body_size=body_limit)
    app.add_middleware(LocalOnlyMiddleware)
    app.add_middleware(SecurityHeadersMiddleware)
    install_error_handlers(app)
    register_routers(app)
    register_api_fallback(app)
    if settings.static_dir.is_dir():
        app.frontend("/", directory=str(settings.static_dir), fallback="index.html")
    else:
        logger.warning(
            "No frontend build at %s; only /api is served (run scripts/build_frontend)",
            settings.static_dir,
        )
    return app


app = create_app()
