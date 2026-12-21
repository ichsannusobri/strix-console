from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.config import get_settings
from app.db import init_db
from app.deps import get_proxy_manager
from app.scope.compiler import write_empty_scope
from app.security.headers import SecurityHeadersMiddleware
from app.security.redact import RedactingLogFilter

limiter = Limiter(key_func=get_remote_address)


def _configure_logging() -> None:
    root = logging.getLogger()
    if not any(isinstance(f, RedactingLogFilter) for f in root.filters):
        root.addFilter(RedactingLogFilter())


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    _configure_logging()
    settings = get_settings()
    settings.ensure_dirs()
    init_db()
    # Always ensure scope starts in deny-all state
    write_empty_scope(settings.scope_file)
    try:
        yield
    finally:
        write_empty_scope(settings.scope_file)
        await get_proxy_manager().stop()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Strix Console",
        debug=settings.debug,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

    allowed_hosts = [h.strip() for h in settings.allowed_hosts.split(",") if h.strip()]
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=allowed_hosts or ["127.0.0.1", "localhost", "testserver"],
    )
    app.add_middleware(SecurityHeadersMiddleware)

    static_dir = Path(__file__).resolve().parent / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.exception_handler(500)
    async def generic_500_handler(_request: Request, _exc: Exception) -> Response:
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error"},
        )

    from app.routes import auth, dashboard, projects, runs
    from app.routes import settings as settings_routes

    app.include_router(auth.router)
    app.include_router(dashboard.router)
    app.include_router(projects.router)
    app.include_router(runs.router)
    app.include_router(settings_routes.router)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "runner": get_settings().runner}

    @app.get("/")
    async def root() -> RedirectResponse:
        return RedirectResponse(url="/dashboard", status_code=303)

    return app


app = create_app()
