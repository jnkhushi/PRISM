"""A simulated GitHub for tests (httpx.MockTransport handler). No network calls.

Covers OAuth token exchange and refresh, ``GET /user``, installations, installation
repositories, pull requests, comparisons, trees, blobs and App tokens, with GitHub-style pagination
(``Link: <...>; rel="next"``). All IDs, names and tokens are fake.
"""

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
from fastapi.testclient import TestClient

from prism.api.sessions import SESSION_COOKIE
from prism.github.rest import git_blob_id

API = "https://api.github.com"
UI = "http://ui.test"
CLIENT_ID = "Iv23liTESTCLIENTID"
ACCESS_TOKEN = "ghu_FakeAccessToken0123456789abcdefghij"
REFRESH_TOKEN = "ghr_FakeRefreshToken0123456789abcdefghij"
INSTALLATION_TOKEN = "ghs_FakeInstallationToken0123456789abcdef"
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


def installation(
    gh_id: int, login: str, *, suspended: bool = False, account_id: int | None = None
) -> dict[str, Any]:
    return {
        "id": gh_id,
        "account": {
            "login": login,
            "id": account_id if account_id is not None else gh_id + 9000,
            "type": "Organization",
        },
        "repository_selection": "selected",
        "permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"},
        "suspended_at": "2026-12-01T00:00:00Z" if suspended else None,
    }


def repo(gh_id: int, full_name: str, *, push: bool = False, admin: bool = False) -> dict[str, Any]:
    return {
        "id": gh_id,
        "full_name": full_name,
        "private": True,
        "default_branch": "main",
        "archived": False,
        "permissions": {
            "admin": admin,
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


def tree_entry(path: str, content: str | bytes | dict[str, Any]) -> dict[str, Any]:
    """A GitHub tree entry. Pass a dict to describe a symlink, submodule or odd size."""
    if isinstance(content, dict):
        return {"path": path, "mode": "100644", "type": "blob", "sha": "f" * 40, **content}
    data = content.encode() if isinstance(content, str) else content
    return {
        "path": path,
        "mode": "100644",
        "type": "blob",
        "sha": git_blob_id(data),
        "size": len(data),
    }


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
        # commit SHA -> {path: content}. A str is a normal file; see ``tree_entry`` for others.
        self.commits: dict[str, dict[str, str | bytes | dict[str, Any]]] = {}
        self.merge_bases: dict[tuple[str, str], str] = {}
        self.compare_files: list[dict[str, Any]] = []
        self.tree_truncated = False
        self.grants_revoked: list[str] = []
        # What GitHub tells the App itself about its installations: ID -> suspended or not.
        self.app_installations: dict[int, bool] = {}
        # Attempts to deliver the App's webhooks, newest first, and those asked for again.
        self.webhook_attempts: list[dict[str, Any]] = []
        self.redelivered: list[int] = []
        self.webhook_config: dict[str, Any] | None = None
        # The App's own registration, and the repositories the last App token was limited to.
        self.app: dict[str, Any] = {
            "id": 1,
            "slug": "prism-test",
            "name": "PRISM Test",
            "permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"},
            "events": [],
        }
        self.token_repos: list[dict[str, Any]] = []
        self.tokens_revoked: list[str] = []
        self.installation_tokens_ended = 0
        # Old name -> repository ID. GitHub redirects these, and answers under the ID.
        self.renamed: dict[str, int] = {}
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
        for old, repo_id in self.renamed.items():
            if path.startswith(f"/repos/{old}/"):
                moved = path.replace(f"/repos/{old}", f"/repositories/{repo_id}", 1)
                return httpx.Response(301, headers={"location": f"{API}{moved}"})
            # The simulation keeps the data under the old name.
            path = path.replace(f"/repositories/{repo_id}/", f"/repos/{old}/", 1)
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
        if path == f"/applications/{CLIENT_ID}/grant" and request.method == "DELETE":
            self.grants_revoked.append(json.loads(request.content)["access_token"])
            return httpx.Response(204)
        if path == f"/applications/{CLIENT_ID}/token" and request.method == "DELETE":
            self.tokens_revoked.append(json.loads(request.content)["access_token"])
            return httpx.Response(204)
        if path == "/installation/token" and request.method == "DELETE":
            self.installation_tokens_ended += 1
            return httpx.Response(204)
        if path == "/app":
            return httpx.Response(200, json=self.app)
        if path == "/app/hook/config" and self.webhook_config is not None:
            return httpx.Response(200, json=self.webhook_config)
        if path == "/app/hook/deliveries":
            return self._page(request, self.webhook_attempts, key=None)
        if match := re.fullmatch(r"/app/hook/deliveries/(\d+)/attempts", path):
            assert request.method == "POST"
            self.redelivered.append(int(match[1]))
            return httpx.Response(202, json={})
        if path == "/app/installations":
            return self._page(request, self.installations, key=None)
        if match := re.fullmatch(r"/repos/([^/]+/[^/]+)/installation", path):
            for item in self.installations:
                names = {r["full_name"].lower() for r in self.repos.get(item["id"], [])}
                if match[1].lower() in names:
                    return httpx.Response(200, json=item)
            return httpx.Response(404)
        if path == "/installation/repositories":
            return self._page(request, self.token_repos, key="repositories")
        if match := re.fullmatch(r"/app/installations/(\d+)", path):
            known = int(match[1])
            if known not in self.app_installations:
                return httpx.Response(404)
            suspended = "2026-12-14T00:00:00Z" if self.app_installations[known] else None
            return httpx.Response(200, json={"id": known, "suspended_at": suspended})
        if match := re.fullmatch(r"/app/installations/(\d+)/access_tokens", path):
            asked = json.loads(request.content)
            self.token_repos = [
                r
                for r in self.repos.get(int(match[1]), [])
                if r["id"] in asked.get("repository_ids", [])
                or r["full_name"].split("/")[1] in asked.get("repositories", [])
            ]
            return httpx.Response(
                201,
                json={
                    "token": INSTALLATION_TOKEN,
                    "expires_at": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
                    "permissions": asked["permissions"],
                },
            )
        if match := re.fullmatch(r"/repos/[^/]+/[^/]+/compare/(\w+)\.\.\.(\w+)", path):
            base = self.merge_bases.get((match[1], match[2]), match[1])
            return httpx.Response(
                200, json={"merge_base_commit": {"sha": base}, "files": self.compare_files}
            )
        if match := re.fullmatch(r"/repos/[^/]+/[^/]+/git/trees/(\w+)", path):
            files = self.commits.get(match[1])
            if files is None:
                return httpx.Response(404)
            tree = [tree_entry(p, c) for p, c in files.items()]
            return httpx.Response(200, json={"tree": tree, "truncated": self.tree_truncated})
        if match := re.fullmatch(r"/repos/[^/]+/[^/]+/git/blobs/(\w+)", path):
            for files in self.commits.values():
                for content in files.values():
                    data = content.encode() if isinstance(content, str) else content
                    if isinstance(data, bytes) and git_blob_id(data) == match[1]:
                        return httpx.Response(200, content=data)
            return httpx.Response(404)
        return httpx.Response(404, json={"message": "Not Found"})

    def add_pull(
        self,
        full_name: str,
        number: int,
        base: dict[str, Any],
        head: dict[str, Any],
        *,
        title: str = "Add feature",
    ) -> None:
        """One open pull request whose commits contain exactly these files."""
        self.commits |= {SHA_B: base, SHA_A: head}
        self.pull_details[(full_name, number)] = {
            **pull(number, title),
            "changed_files": len({p for p in base | head if base.get(p) != head.get(p)}),
            "additions": 1,
            "deletions": 0,
            "commits": 1,
        }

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
