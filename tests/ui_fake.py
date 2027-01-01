"""A fake PRISM API for UI tests: canned JSON per path, served through ``httpx.MockTransport``."""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

REPO_ID = "01a24fe6-ea84-7263-8bd2-e8598d66df12"
INSTALL_ID = "01a24fe6-ea6e-748b-8f3b-76a1666cc0f9"
WORKSPACE_ID = "01a24fe6-eb00-7263-8bd2-e8598d66df12"
COOKIE = "TestSessionCookie_0123456789abcdefghijklmnop"
CSRF = "csrf-token-for-tests"
HOSTILE_TITLE = "<img src=x onerror=alert(1)> **bold** [click](javascript:alert(1))"


def _iso(delta: timedelta = timedelta()) -> str:
    return (datetime.now(UTC) - delta).isoformat()


def me() -> dict[str, Any]:
    return {
        "user": {"id": "u1", "login": "octo-reviewer", "name": None, "avatar_url": None},
        "csrf_token": CSRF,
    }


def installations(*, checked: bool = True) -> dict[str, Any]:
    return {
        "items": [
            {
                "id": INSTALL_ID,
                "github_installation_id": 11,
                "account_login": "acme",
                "account_type": "Organization",
                "suspended": False,
            }
        ],
        "install_url": "https://github.com/apps/prism/installations/new",
        "access_checked_at": _iso() if checked else None,
    }


def repositories(*, empty: bool = False) -> dict[str, Any]:
    items = [
        {
            "id": REPO_ID,
            "installation_id": INSTALL_ID,
            "full_name": "acme/payments-api",
            "private": True,
            "default_branch": "main",
            "permission": "write",
            "llm_opt_in": False,
        }
    ]
    return {"items": [] if empty else items, "access_checked_at": _iso()}


def pull_summary(number: int, title: str) -> dict[str, Any]:
    return {
        "number": number,
        "title": title,
        "author": "contributor",
        "draft": False,
        "head_ref": "feature",
        "base_ref": "main",
        "head_sha": "a" * 40,
        "base_sha": "b" * 40,
        "updated_at": _iso(timedelta(hours=3)),
        "html_url": f"https://github.com/acme/payments-api/pull/{number}",
    }


def pulls() -> dict[str, Any]:
    return {
        "repository_id": REPO_ID,
        "full_name": "acme/payments-api",
        "items": [pull_summary(42, "Validate refund amounts"), pull_summary(43, HOSTILE_TITLE)],
        "truncated": False,
    }


def pull_file(name: str, *, status: str = "modified", patch: bool = True) -> dict[str, Any]:
    return {
        "filename": name,
        "previous_filename": None,
        "status": status,
        "additions": 3,
        "deletions": 1,
        "is_python": name.endswith(".py"),
        "patch_available": patch,
    }


def pull_detail(
    number: int = 42,
    *,
    title: str = "Validate refund amounts",
    changed_files: int = 3,
    files: list[dict[str, Any]] | None = None,
    too_large: bool = False,
    html_url: str | None = None,
) -> dict[str, Any]:
    files = (
        files
        if files is not None
        else [
            pull_file("pay/refunds.py"),
            pull_file("README.md"),
            pull_file("old.py", status="removed"),
        ]
    )
    python = sum(1 for f in files if f["is_python"] and f["status"] != "removed")
    other = sum(1 for f in files if not f["is_python"] and f["status"] != "removed")
    reasons = [f"{changed_files} changed files (limit 50)"] if too_large else []
    return {
        **pull_summary(number, title),
        **({"html_url": html_url} if html_url is not None else {}),
        "repository_id": REPO_ID,
        "full_name": "acme/payments-api",
        "changed_files": changed_files,
        "additions": 30,
        "deletions": 4,
        "commits": 2,
        "files": files,
        "scope": {
            "python_files_changed": python,
            "non_python_files_changed": other,
            "changed_lines": 34,
            "too_large": too_large,
            "too_large_reasons": reasons,
            "files_complete": len(files) >= changed_files,
            "files_without_patch": sum(1 for f in files if not f["patch_available"]),
            "mode_hint": "refused_or_scanners_only" if too_large else "full",
        },
    }


def automatic_reviews(**extra: Any) -> dict[str, Any]:
    return {"enabled": False, "can_change": False, "skipped": [], **extra}


def problem(status: int, slug: str, title: str, detail: str | None = None) -> httpx.Response:
    body: dict[str, Any] = {"type": f"https://prism.dev/errors/{slug}", "title": title}
    if detail is not None:
        body["detail"] = detail
    return httpx.Response(status, json=body, headers={"Content-Type": "application/problem+json"})


def usage(**extra: Any) -> dict[str, Any]:
    return {
        "plan": "evaluation",
        "plan_name": "Evaluation",
        "limit": 10,
        "used": 4,
        "remaining": 6,
        "window_start": "2026-12-01T00:00:00Z",
        "window_end": "2027-01-01T00:00:00Z",
        "payment_overdue": False,
        **extra,
    }


def workspace(**extra: Any) -> dict[str, Any]:
    return {
        "id": WORKSPACE_ID,
        "login": "acme",
        "status": "PENDING",
        "my_role": "MEMBER",
        "connected": True,
        "daily_review_limit": 50,
        "reviews_used_today": 3,
        "retention_days": 90,
        "usage": usage(),
        **extra,
    }


class FakePrismApi:
    """Routes ``METHOD /path`` to a JSON body or a ready ``httpx.Response``."""

    def __init__(self) -> None:
        self.routes: dict[str, Any] = {
            "GET /api/me": me(),
            "GET /api/installations": installations(),
            "GET /api/repositories": repositories(),
            f"GET /api/repositories/{REPO_ID}/pulls": pulls(),
            f"GET /api/repositories/{REPO_ID}/pulls/42": pull_detail(),
            f"GET /api/repositories/{REPO_ID}/automatic-reviews": automatic_reviews(),
            "GET /api/audits": {"items": []},
            "GET /api/workspaces": {
                "items": [workspace()],
            },
            "GET /api/me/sessions": {
                "items": [{"current": True, "created_at": _iso(), "last_seen_at": _iso()}]
            },
            "GET /api/about": {
                "version": "0.0-test",
                "support_email": None,
                "reviews_possible": True,
            },
            "POST /api/auth/logout": httpx.Response(204),
        }
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        key = f"{request.method} {request.url.path}"
        if key not in self.routes:
            return problem(404, "not-found", "Not found")
        route = self.routes[key]
        if callable(route):
            return route(request)
        if isinstance(route, httpx.Response):
            return route
        return httpx.Response(200, json=route)

    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)

    def paths(self) -> list[str]:
        return [f"{r.method} {r.url.path}" for r in self.requests]
