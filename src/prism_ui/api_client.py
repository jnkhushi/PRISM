"""Typed HTTP client for the PRISM API, used by the Streamlit server.

The browser's ``prism_session`` cookie is forwarded on each call, and the CSRF token from
``/api/me`` is sent with state-changing calls. Responses are parsed into the API's own
Pydantic models, so the UI never handles untyped data.
"""

import re
import uuid
from typing import Any, Literal

import httpx
from pydantic import BaseModel, ValidationError

from prism.api.schemas import (
    AboutOut,
    ActivityResponse,
    AuditOut,
    AuditsResponse,
    AutomaticReviewsOut,
    BillingOut,
    DeletedOut,
    DisconnectOut,
    FindingsResponse,
    FixtureOut,
    FixturesResponse,
    InstallationsResponse,
    LinkOut,
    MembersResponse,
    MeResponse,
    PullDetailOut,
    PullsResponse,
    RepositoriesResponse,
    SessionsResponse,
    WorkspacesResponse,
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


def _workspace(workspace_id: str) -> str:
    return f"/api/workspaces/{uuid.UUID(workspace_id)}"


def _member(workspace_id: str, user_id: str) -> str:
    return f"{_workspace(workspace_id)}/members/{uuid.UUID(user_id)}"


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

    def automatic_reviews(self, repo_id: uuid.UUID) -> AutomaticReviewsOut:
        return self._get(f"/api/repositories/{repo_id}/automatic-reviews", AutomaticReviewsOut)

    def set_automatic_reviews(self, repo_id: uuid.UUID, enabled: bool, csrf_token: str) -> None:
        path = f"/api/repositories/{repo_id}/automatic-reviews"
        self._change("PUT", path, csrf_token, json={"enabled": enabled})

    def fixtures(self) -> FixturesResponse:
        return self._get("/api/fixtures", FixturesResponse)

    def fixture(self, fixture_id: str) -> FixtureOut:
        return self._get(f"/api/fixtures/{_safe_id(fixture_id)}", FixtureOut)

    def create_audit(self, fixture_id: str, csrf_token: str) -> AuditOut:
        return self._create({"fixture_id": fixture_id}, csrf_token)

    def review_pull(self, repo_id: uuid.UUID, number: int, csrf_token: str) -> AuditOut:
        body = {"repository_id": str(repo_id), "pr_number": int(number)}
        return self._create(body, csrf_token)

    def _create(self, body: dict[str, Any], csrf_token: str) -> AuditOut:
        response = self._send(
            "POST", "/api/audits", json=body, headers={"X-CSRF-Token": csrf_token}
        )
        if response.status_code not in (200, 202):
            raise _error(response)
        return self._parse(response, AuditOut)

    def audits(self, repo_id: uuid.UUID | None = None) -> AuditsResponse:
        params = {"repository_id": str(repo_id)} if repo_id else None
        return self._get("/api/audits", AuditsResponse, params)

    def cancel_audit(self, audit_id: uuid.UUID, csrf_token: str) -> None:
        self._change("POST", f"/api/audits/{audit_id}/cancel", csrf_token)

    def delete_audit(self, audit_id: uuid.UUID, csrf_token: str) -> None:
        self._change("DELETE", f"/api/audits/{audit_id}", csrf_token)

    def rate_finding(
        self, audit_id: uuid.UUID, public_id: str, rating: str, csrf_token: str
    ) -> None:
        if not re.fullmatch(r"[A-Z0-9-]{1,32}", public_id):
            raise ApiError(404, "not-found", "Not found")
        path = f"/api/audits/{audit_id}/findings/{public_id}/feedback"
        self._change("PUT", path, csrf_token, json={"rating": rating})

    # --- Settings ------------------------------------------------------------------------------

    def workspaces(self) -> WorkspacesResponse:
        return self._get("/api/workspaces", WorkspacesResponse)

    def set_retention(self, workspace_id: str, days: int, csrf_token: str) -> None:
        self._change("PATCH", _workspace(workspace_id), csrf_token, json={"retention_days": days})

    def delete_workspace(self, workspace_id: str, name: str, csrf_token: str) -> int:
        body = {"confirm_login": name}
        response = self._change("DELETE", _workspace(workspace_id), csrf_token, json=body)
        return self._parse(response, DeletedOut).deleted_reviews

    def members(self, workspace_id: str) -> MembersResponse:
        return self._get(_workspace(workspace_id) + "/members", MembersResponse)

    def set_role(self, workspace_id: str, user_id: str, role: str, csrf_token: str) -> None:
        self._change("PATCH", _member(workspace_id, user_id), csrf_token, json={"role": role})

    def restore_member(self, workspace_id: str, user_id: str, csrf_token: str) -> None:
        self._change("PATCH", _member(workspace_id, user_id), csrf_token, json={"restore": True})

    def remove_member(self, workspace_id: str, user_id: str, csrf_token: str) -> None:
        self._change("DELETE", _member(workspace_id, user_id), csrf_token)

    def activity(self, workspace_id: str) -> ActivityResponse:
        return self._get(_workspace(workspace_id) + "/activity", ActivityResponse)

    def billing(self, workspace_id: str) -> BillingOut:
        return self._get(_workspace(workspace_id) + "/billing", BillingOut)

    def billing_action(
        self,
        workspace_id: str,
        action: Literal["plan", "cancel", "resume"],
        csrf_token: str,
        *,
        plan: str | None = None,
    ) -> None:
        path = f"{_workspace(workspace_id)}/billing/{action}"
        self._change("POST", path, csrf_token, json={"plan": plan} if plan else None)

    def billing_link(
        self,
        workspace_id: str,
        page: Literal["checkout", "portal"],
        csrf_token: str,
        *,
        plan: str | None = None,
    ) -> str:
        path = f"{_workspace(workspace_id)}/billing/{page}"
        response = self._change("POST", path, csrf_token, json={"plan": plan} if plan else None)
        return self._parse(response, LinkOut).url

    def sessions(self) -> SessionsResponse:
        return self._get("/api/me/sessions", SessionsResponse)

    def end_other_sessions(self, csrf_token: str) -> None:
        self._change("DELETE", "/api/me/sessions", csrf_token)

    def about(self) -> AboutOut:
        return self._get("/api/about", AboutOut)

    def export_repository(self, repo_id: str) -> bytes:
        response = self._send("GET", f"/api/repositories/{uuid.UUID(repo_id)}/export.json")
        if response.status_code != 200:
            raise _error(response)
        return response.content

    def delete_repository_reviews(self, repo_id: str, csrf_token: str) -> int:
        path = f"/api/repositories/{uuid.UUID(repo_id)}/reviews"
        return self._parse(self._change("DELETE", path, csrf_token), DeletedOut).deleted_reviews

    def disconnect(self, csrf_token: str) -> bool:
        response = self._change("POST", "/api/me/disconnect", csrf_token)
        return self._parse(response, DisconnectOut).revoked_at_github

    def delete_account(self, csrf_token: str) -> bool:
        response = self._change("DELETE", "/api/me", csrf_token)
        return self._parse(response, DisconnectOut).revoked_at_github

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

    def _change(self, method: str, path: str, csrf_token: str, **kwargs: Any) -> httpx.Response:
        response = self._send(method, path, headers={"X-CSRF-Token": csrf_token}, **kwargs)
        if not response.is_success:
            raise _error(response)
        return response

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
