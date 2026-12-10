"""Typed HTTP client for the PRISM API, used by the Streamlit server.

The browser's ``prism_session`` cookie is forwarded on each call, and the CSRF token from
``/api/me`` is sent with state-changing calls. Responses are parsed into the API's own
Pydantic models, so the UI never handles untyped data.
"""

import re
import uuid
from typing import Any

import httpx
from pydantic import BaseModel, ValidationError

from prism.api.schemas import (
    AuditOut,
    AuditsResponse,
    FindingsResponse,
    FixtureOut,
    FixturesResponse,
    InstallationsResponse,
    MeResponse,
    PullDetailOut,
    PullsResponse,
    RepositoriesResponse,
)

SESSION_COOKIE = "prism_session"
# Session IDs are URL-safe base64 (43 chars). Anything else is never forwarded.
_COOKIE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


class ApiError(Exception):
    """An API call failed. ``slug`` is the problem type (e.g. ``not-found``) or a local code."""

    def __init__(self, status: int, slug: str, title: str, detail: str | None = None) -> None:
        super().__init__(title)
        self.status = status
        self.slug = slug
        self.title = title
        self.detail = detail


def _safe_id(value: str) -> str:
    if not re.fullmatch(r"[a-z0-9-]{1,64}", value):
        raise ApiError(404, "not-found", "Not found")
    return value


def valid_session_cookie(value: str | None) -> str | None:
    return value if value and _COOKIE_RE.fullmatch(value) else None


class PrismApi:
    def __init__(
        self,
        base_url: str,
        session_cookie: str | None,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        cookie = valid_session_cookie(session_cookie)
        headers = {"Accept": "application/json"}
        if cookie:
            headers["Cookie"] = f"{SESSION_COOKIE}={cookie}"
        self.signed_in_cookie = cookie is not None
        self._http = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> PrismApi:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- Endpoints -----------------------------------------------------------------------------

    def me(self) -> MeResponse | None:
        """The signed-in user, or None when not signed in (or the session ended)."""
        if not self.signed_in_cookie:
            return None
        try:
            return self._get("/api/me", MeResponse)
        except ApiError as exc:
            if exc.status == 401:
                return None
            raise

    def installations(self, *, refresh: bool = False) -> InstallationsResponse:
        return self._get("/api/installations", InstallationsResponse, {"refresh": refresh})

    def repositories(self, *, refresh: bool = False) -> RepositoriesResponse:
        return self._get("/api/repositories", RepositoriesResponse, {"refresh": refresh})

    def pulls(self, repo_id: uuid.UUID) -> PullsResponse:
        return self._get(f"/api/repositories/{repo_id}/pulls", PullsResponse)

    def pull(self, repo_id: uuid.UUID, number: int) -> PullDetailOut:
        return self._get(f"/api/repositories/{repo_id}/pulls/{int(number)}", PullDetailOut)

    def fixtures(self) -> FixturesResponse:
        return self._get("/api/fixtures", FixturesResponse)

    def fixture(self, fixture_id: str) -> FixtureOut:
        return self._get(f"/api/fixtures/{_safe_id(fixture_id)}", FixtureOut)

    def create_audit(self, fixture_id: str, csrf_token: str) -> AuditOut:
        response = self._send(
            "POST",
            "/api/audits",
            json={"fixture_id": fixture_id},
            headers={"X-CSRF-Token": csrf_token},
        )
        if response.status_code not in (200, 202):
            raise _error(response)
        return self._parse(response, AuditOut)

    def audits(self) -> AuditsResponse:
        return self._get("/api/audits", AuditsResponse)

    def audit(self, audit_id: uuid.UUID) -> AuditOut:
        return self._get(f"/api/audits/{audit_id}", AuditOut)

    def findings(self, audit_id: uuid.UUID) -> FindingsResponse:
        return self._get(f"/api/audits/{audit_id}/findings", FindingsResponse)

    def report_file(self, audit_id: uuid.UUID, kind: str) -> bytes:
        """The exported report (``json`` or ``md``) as bytes, for a download button."""
        if kind not in ("json", "md"):
            raise ValueError("kind must be json or md")
        response = self._send("GET", f"/api/audits/{audit_id}/report.{kind}")
        if response.status_code != 200:
            raise _error(response)
        return response.content

    def logout(self, csrf_token: str) -> None:
        response = self._send("POST", "/api/auth/logout", headers={"X-CSRF-Token": csrf_token})
        if response.status_code not in (204, 401):
            raise _error(response)

    # --- Plumbing ------------------------------------------------------------------------------

    def _get[M: BaseModel](
        self, path: str, model: type[M], params: dict[str, Any] | None = None
    ) -> M:
        clean = {
            k: ("true" if v is True else "false" if v is False else v)
            for k, v in (params or {}).items()
        }
        response = self._send("GET", path, params=clean)
        if response.status_code != 200:
            raise _error(response)
        return self._parse(response, model)

    def _parse[M: BaseModel](self, response: httpx.Response, model: type[M]) -> M:
        try:
            return model.model_validate(response.json())
        except ValueError, ValidationError:
            raise ApiError(502, "bad-response", "The API returned an unexpected response") from None

    def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            return self._http.request(method, path, **kwargs)
        except httpx.HTTPError:
            raise ApiError(0, "api-unreachable", "The PRISM API is not reachable") from None


def _error(response: httpx.Response) -> ApiError:
    slug, title, detail = "http-error", f"Request failed (HTTP {response.status_code})", None
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict):
        problem_type = body.get("type")
        if isinstance(problem_type, str) and "/errors/" in problem_type:
            slug = problem_type.rsplit("/", 1)[-1][:64]
        if isinstance(body.get("title"), str):
            title = body["title"][:200]
        if isinstance(body.get("detail"), str):
            detail = body["detail"][:300]
    return ApiError(response.status_code, slug, title, detail)
