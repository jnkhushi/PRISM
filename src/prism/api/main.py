"""FastAPI application for the ``prism-api`` process.

``create_app`` builds the app and ``run`` starts it under uvicorn. ``/api/health`` is liveness;
``/api/health/ready`` also checks the database. A worker heartbeat joins it with the worker.
"""

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import uvicorn
from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from prism import __version__
from prism.api.account import router as account_router
from prism.api.audits import router as audits_router
from prism.api.auth import router as auth_router
from prism.api.automatic import router as automatic_router
from prism.api.billing import router as billing_router
from prism.api.problems import install_problem_handler, with_request_id
from prism.api.ratelimit import RateLimiter
from prism.api.repos import router as repos_router
from prism.api.webhooks import router as webhooks_router
from prism.api.workspaces import router as workspaces_router
from prism.core.config import Settings, get_settings
from prism.core.logging import configure_logging
from prism.db.engine import make_engine
from prism.monitoring import github_app_health, queue_status


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    production = settings.environment == "production"

    app = FastAPI(
        title="PRISM API",
        version=__version__,
        # The interactive docs describe every endpoint; useful in development only.
        openapi_url=None if production else "/api/openapi.json",
        docs_url=None if production else "/api/docs",
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.user_limiter = RateLimiter(settings.rate_limit_user_per_minute)
    app.state.login_limiter = RateLimiter(settings.rate_limit_login_per_minute)
    # This does not connect yet; the first request that needs the database does.
    engine = make_engine(settings.database_url.get_secret_value(), pool_pre_ping=True)
    app.state.session_factory = sessionmaker(engine, expire_on_commit=False)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
    install_problem_handler(app)
    app.include_router(auth_router)
    app.include_router(repos_router)
    app.include_router(automatic_router)
    app.include_router(audits_router)
    app.include_router(account_router)
    app.include_router(workspaces_router)
    app.include_router(billing_router)
    app.include_router(webhooks_router)

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        # Reviews hold customer code: no browser or proxy may keep a copy.
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.middleware("http")(with_request_id)  # added last, so it wraps everything above

    @app.get("/api/health", tags=["ops"])
    def health() -> dict[str, str]:
        """Liveness: the process is up. Does not check dependencies."""
        return {"status": "ok", "version": __version__}

    @app.get("/api/health/ready", tags=["ops"])
    def ready() -> JSONResponse:
        """Readiness: the database answers. 503 (no error details) when it does not."""
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except SQLAlchemyError:
            return JSONResponse({"status": "unavailable", "database": "unreachable"}, 503)
        return JSONResponse({"status": "ok", "database": "ok"})

    @app.get("/api/health/worker", tags=["ops"])
    def worker_health() -> JSONResponse:
        """503 when no worker looked for work lately, a review has waited far too long, or no
        scanner worked in the latest review."""
        try:
            with Session(engine) as session:
                status = queue_status(session, settings, datetime.now(UTC))
        except SQLAlchemyError:
            return JSONResponse({"status": "unavailable"}, 503)
        return JSONResponse({"status": status}, 200 if status == "ok" else 503)

    @app.get("/api/health/github", tags=["ops"])
    def github_health() -> JSONResponse:
        """503 when the worker cannot sign in to GitHub as the App. Asks the database only."""
        try:
            with Session(engine) as session:
                health = github_app_health(session, datetime.now(UTC))
        except SQLAlchemyError:
            return JSONResponse({"status": "unavailable"}, 503)
        checked_at = health.checked_at.isoformat() if health.checked_at else None
        return JSONResponse(
            {**health._asdict(), "checked_at": checked_at},
            503 if health.status == "degraded" else 200,
        )

    return app


def run() -> None:
    """Entry point for ``uv run prism-api``."""
    settings = get_settings()
    configure_logging(settings.log_level, settings.log_format, settings.secret_values())
    # log_config=None keeps uvicorn from replacing our scrubbing log handler.
    uvicorn.run(
        create_app(settings),
        host=settings.api_host,
        port=settings.api_port,
        proxy_headers=True,
        forwarded_allow_ips=settings.forwarded_allow_ips,
        server_header=False,
        log_config=None,
    )
