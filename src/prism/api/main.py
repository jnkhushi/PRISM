"""FastAPI application for the ``prism-api`` process.

``create_app`` builds the app and ``run`` starts it under uvicorn. Phase 0 exposes only
``/api/health``. Readiness checks (database, worker heartbeat) come with those components.
"""

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from prism import __version__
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

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,  # the session cookie (Phase 1) has to be sent cross-origin in dev
        allow_methods=["GET", "POST", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token"],
    )

    @app.get("/api/health", tags=["ops"])
    def health() -> dict[str, str]:
        """Liveness: the process is up. Does not check dependencies."""
        return {"status": "ok", "version": __version__}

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
