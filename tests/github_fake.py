"""A simulated GitHub for tests (httpx.MockTransport handler). No network calls.

Covers OAuth token exchange and refresh, ``GET /user``, installations, installation
repositories, open pull requests, pull request detail and files, with GitHub-style pagination
(``Link: <...>; rel="next"``). All IDs, names and tokens are fake.
"""

import re
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from fastapi.testclient import TestClient

from prism.api.sessions import SESSION_COOKIE

API = "https://api.github.com"
UI = "http://ui.test"
CLIENT_ID = "Iv23liTESTCLIENTID"
ACCESS_TOKEN = "ghu_FakeAccessToken0123456789abcdefghij"
REFRESH_TOKEN = "ghr_FakeRefreshToken0123456789abcdefghij"
SHA_A = "a" * 40
SHA_B = "b" * 40


def token_body(access: str = ACCESS_TOKEN, refresh: str = REFRESH_TOKEN) -> dict[str, Any]:
    return {
        "access_token": access,
        "expires_in": 28800,
        "refresh_token": refresh,
        "refresh_token_expires_in": 15897600,
        "token_type": "bearer",
        "scope": "",
    }


def installation(gh_id: int, login: str, *, suspended: bool = False) -> dict[str, Any]:
    return {
        "id": gh_id,
        "account": {"login": login, "type": "Organization"},
        "repository_selection": "selected",
        "permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"},
        "suspended_at": "2026-12-01T00:00:00Z" if suspended else None,
    }


def repo(gh_id: int, full_name: str, *, push: bool = False) -> dict[str, Any]:
    return {
        "id": gh_id,
        "full_name": full_name,
        "private": True,
        "default_branch": "main",
        "archived": False,
        "permissions": {
            "admin": False,
            "maintain": False,
            "push": push,
            "triage": push,
            "pull": True,
        },
    }


def pull(number: int, title: str = "Add feature") -> dict[str, Any]:
    return {
        "number": number,
        "title": title,
        "state": "open",
        "draft": False,
        "user": {"login": "contributor"},
        "head": {"sha": SHA_A, "ref": "feature"},
        "base": {"sha": SHA_B, "ref": "main"},
        "updated_at": "2026-12-06T10:00:00Z",
        "html_url": f"https://github.com/acme/app/pull/{number}",
    }


def pull_file(
    filename: str, *, additions: int = 5, deletions: int = 1, patch: bool = True
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "filename": filename,
        "status": "modified",
        "additions": additions,
        "deletions": deletions,
        "changes": additions + deletions,
    }
    if patch:
        body["patch"] = "@@ -1 +1 @@\n-old\n+new"
    return body


class FakeGitHub:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.token_response = httpx.Response(200, json=token_body())
        self.refresh_response = httpx.Response(
            200,
            json=token_body(
                "ghu_RefreshedAccess0123456789abcdefghij", "ghr_Rotated0123456789abcdefghij"
            ),
        )
        self.user: dict[str, Any] = {
            "id": 583231,
            "login": "octo-tester",
            "name": "Octo Tester",
            "avatar_url": "https://avatars.example/u/583231",
        }
        self.installations: list[dict[str, Any]] = []
        self.repos: dict[int, list[dict[str, Any]]] = {}
        self.pulls: dict[str, list[dict[str, Any]]] = {}
        self.pull_details: dict[tuple[str, int], dict[str, Any]] = {}
        self.files: dict[tuple[str, int], list[dict[str, Any]]] = {}
        # Force a response for a path, e.g. {"/repos/acme/app/pulls": httpx.Response(404)}.
        self.overrides: dict[str, httpx.Response] = {}

    # --- Inspection helpers ------------------------------------------------------------------

    def token_requests(self) -> list[dict[str, list[str]]]:
        return [
            parse_qs(r.content.decode())
            for r in self.requests
            if r.url.path == "/login/oauth/access_token"
        ]

    def token_form(self) -> dict[str, list[str]]:
        (form,) = self.token_requests()
        return form

    def api_paths(self) -> list[str]:
        return [r.url.path for r in self.requests if r.url.host == "api.github.com"]

    # --- Routing -----------------------------------------------------------------------------

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        path = request.url.path
        if path in self.overrides:
            return self.overrides[path]
        if path == "/login/oauth/access_token":
            form = parse_qs(request.content.decode())
            if form.get("grant_type") == ["refresh_token"]:
                return self.refresh_response
            return self.token_response
        if path == "/user":
            return httpx.Response(200, json=self.user)
        if path == "/user/installations":
            return self._page(request, self.installations, key="installations")
        if match := re.fullmatch(r"/user/installations/(\d+)/repositories", path):
            return self._page(request, self.repos.get(int(match[1]), []), key="repositories")
        if match := re.fullmatch(r"/repos/([^/]+/[^/]+)/pulls", path):
            return self._page(request, self.pulls.get(match[1], []), key=None)
        if match := re.fullmatch(r"/repos/([^/]+/[^/]+)/pulls/(\d+)", path):
            detail = self.pull_details.get((match[1], int(match[2])))
            return httpx.Response(200, json=detail) if detail else httpx.Response(404)
        if match := re.fullmatch(r"/repos/([^/]+/[^/]+)/pulls/(\d+)/files", path):
            return self._page(request, self.files.get((match[1], int(match[2])), []), key=None)
        return httpx.Response(404, json={"message": "Not Found"})

    @staticmethod
    def _page(request: httpx.Request, items: list[Any], *, key: str | None) -> httpx.Response:
        page = int(request.url.params.get("page", "1"))
        per_page = min(int(request.url.params.get("per_page", "30")), 100)
        chunk = items[(page - 1) * per_page : page * per_page]
        headers = {}
        if page * per_page < len(items):
            query = urlencode({"per_page": per_page, "page": page + 1})
            headers["link"] = f'<{API}{request.url.path}?{query}>; rel="next"'
        body: Any = {"total_count": len(items), key: chunk} if key else chunk
        return httpx.Response(200, json=body, headers=headers)


# --- Sign-in helpers ---------------------------------------------------------------------------


def start_login(client: TestClient) -> dict[str, str]:
    response = client.get("/api/auth/github/login")
    assert response.status_code == 302
    query = parse_qs(urlsplit(response.headers["location"]).query)
    return {key: values[0] for key, values in query.items()}


def sign_in(client: TestClient) -> str:
    params = start_login(client)
    response = client.get(
        "/api/auth/github/callback", params={"code": "fake-code", "state": params["state"]}
    )
    assert response.status_code == 302
    assert response.headers["location"] == UI
    return client.cookies[SESSION_COOKIE]
