"""RFC 9457 problem details for API errors (API_DESIGN §1)."""

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

PROBLEM_TYPE_BASE = "https://prism.dev/errors/"


class ProblemError(Exception):
    """Raise inside a route to return a problem-details response."""

    def __init__(self, status: int, slug: str, title: str, detail: str | None = None) -> None:
        super().__init__(title)
        self.status = status
        self.slug = slug
        self.title = title
        self.detail = detail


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
