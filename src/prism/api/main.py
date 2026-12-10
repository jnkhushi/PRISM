"""FastAPI application for the ``prism-api`` process.

``create_app`` builds the app and ``run`` starts it under uvicorn. ``/api/health`` is liveness;
``/api/health/ready`` also checks the database. A worker heartbeat joins it with the worker.
"""

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from prism import __version__
from prism.api.audits import router as audits_router
from prism.api.auth import router as auth_router
from prism.api.problems import install_problem_handler
from prism.api.repos import router as repos_router
from prism.core.config import Settings, get_settings
from prism.core.logging import configure_logging


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    app = FastAPI(
        title="PRISM API",
        version=__version__,
        openapi_url="/api/openapi.json",
        docs_url="/api/docs",
        redoc_url=None,
    )
    app.state.settings = settings
    # create_engine does not connect yet; the first request that needs the database does.
    engine = create_engine(settings.database_url.get_secret_value(), pool_pre_ping=True)
    app.state.session_factory = sessionmaker(engine, expire_on_commit=False)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )
    install_problem_handler(app)
    app.include_router(auth_router)
    app.include_router(repos_router)
    app.include_router(audits_router)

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

    return app


def run() -> None:
    """Entry point for ``uv run prism-api``."""
    settings = get_settings()
    configure_logging(settings.log_level)
    # log_config=None keeps uvicorn from replacing our scrubbing log handler.
    uvicorn.run(
        create_app(settings),
        host="127.0.0.1",
        port=8000,
        log_config=None,
    )
