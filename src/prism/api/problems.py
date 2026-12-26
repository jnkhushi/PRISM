"""RFC 9457 problem details for API errors (API_DESIGN §1)."""

import logging
import uuid
from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse

from prism.core.logging import request_id

log = logging.getLogger("prism.api")
REQUEST_ID_HEADER = "X-Request-ID"
PROBLEM_TYPE_BASE = "https://prism.dev/errors/"


class ProblemError(Exception):
    """Raise inside a route to return a problem-details response."""

    def __init__(self, status: int, slug: str, title: str, detail: str | None = None) -> None:
        super().__init__(title)
        self.status = status
        self.slug = slug
        self.title = title
        self.detail = detail


async def with_request_id(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Name each request and turn an unexpected error into a plain 500 that carries the name.

    The name is always made here: one sent by a client could forge log entries.
    """
    name = uuid.uuid4().hex
    token = request_id.set(name)
    try:
        response = await call_next(request)
    except Exception:
        # The path's IDs are random; the query string and body are left out of the log.
        log.exception("unexpected error in %s %s", request.method, request.url.path)
        response = JSONResponse(
            {
                "type": PROBLEM_TYPE_BASE + "internal",
                "title": "Something went wrong on the server",
                "status": 500,
                "instance": request.url.path,
                "detail": f"If it happens again, tell support this ID: {name}",
            },
            status_code=500,
            media_type="application/problem+json",
        )
    finally:
        request_id.reset(token)
    response.headers[REQUEST_ID_HEADER] = name
    return response


def install_problem_handler(app: FastAPI) -> None:
    @app.exception_handler(ProblemError)
    def _handle(request: Request, exc: ProblemError) -> JSONResponse:
        body: dict[str, object] = {
            "type": PROBLEM_TYPE_BASE + exc.slug,
            "title": exc.title,
            "status": exc.status,
            "instance": request.url.path,
        }
        if exc.detail:
            body["detail"] = exc.detail
        return JSONResponse(body, status_code=exc.status, media_type="application/problem+json")
