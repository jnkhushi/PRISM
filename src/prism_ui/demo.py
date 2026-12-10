"""Demo mode (``PRISM_UI_DEMO_MODE=true``): the UI runs without an API, on fictional data.

This is the Streamlit Community Cloud target approved in D-14 (Option B): a clearly labelled
demo. Responses have exactly the API's JSON shapes and pass through the same typed client, so
the demo exercises the real pages. Rules:

- Every page shows the "DEMO DATA" banner (views.run).
- Names are fictional (``example-org``); links point nowhere real except GitHub's homepage.
- The fictional repositories and pull requests above carry no findings: nothing invents them.
- The sample pull request (a fixture, labelled as such) is reviewed by the real engine through
  ``prism.review.demo_backend``: findings come from that run, with the scanner step replayed
  from a recorded run of the real scanner image (decision D1). There are no evaluation results.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

import prism.review.demo_backend as demo_backend

DEMO_SESSION = "demo-session-not-a-real-cookie-000000"
DEMO_API_URL = "https://demo.invalid"
_INSTALL = "00000000-0000-7000-8000-00000000d001"
_REPO_PAYMENTS = "00000000-0000-7000-8000-00000000d101"
_REPO_DOCS = "00000000-0000-7000-8000-00000000d102"


def _ago(**delta: float) -> str:
    return (datetime.now(UTC) - timedelta(**delta)).isoformat()


def _pull(
    number: int, title: str, author: str, head: str, hours: float, draft: bool = False
) -> dict[str, Any]:
    return {
        "number": number,
        "title": title,
        "author": author,
        "draft": draft,
        "head_ref": head,
        "base_ref": "main",
        "head_sha": f"{number:04d}" + "d" * 36,
        "base_sha": "b" * 40,
        "updated_at": _ago(hours=hours),
        "html_url": "https://github.com/",
    }


def _file(
    name: str, add: int, rem: int, status: str = "modified", patch: bool = True
) -> dict[str, Any]:
    return {
        "filename": name,
        "previous_filename": None,
        "status": status,
        "additions": add,
        "deletions": rem,
        "is_python": name.endswith((".py", ".pyi")),
        "patch_available": patch,
    }


def _detail(
    summary: dict[str, Any], files: list[dict[str, Any]], changed: int, commits: int
) -> dict[str, Any]:
    live = [f for f in files if f["status"] != "removed"]
    adds = sum(f["additions"] for f in files)
    dels = sum(f["deletions"] for f in files)
    reasons = []
    if changed > 50:
        reasons.append(f"{changed} changed files (limit 50)")
    if adds + dels > 3000:
        reasons.append(f"{adds + dels} changed lines (limit 3000)")
    python = sum(1 for f in live if f["is_python"])
    mode = (
        "refused_or_scanners_only" if reasons else ("full" if python else "language_agnostic_only")
    )
    return {
        **summary,
        "repository_id": _REPO_PAYMENTS,
        "full_name": "example-org/payments-service",
        "changed_files": changed,
        "additions": adds,
        "deletions": dels,
        "commits": commits,
        "files": files,
        "scope": {
            "python_files_changed": python,
            "non_python_files_changed": len(live) - python,
            "changed_lines": adds + dels,
            "too_large": bool(reasons),
            "too_large_reasons": reasons,
            "files_complete": len(files) >= changed,
            "files_without_patch": sum(1 for f in files if not f["patch_available"]),
            "mode_hint": mode,
        },
    }


def _routes() -> dict[str, Any]:
    pulls = [
        _pull(
            118,
            "Validate refund amounts before issuing credit",
            "demo-dev-a",
            "fix/refund-validation",
            2,
        ),
        _pull(
            117, "Add per-account rate limit to login", "demo-dev-b", "feat/login-rate-limit", 26
        ),
        _pull(115, "Update API reference and changelog", "demo-dev-c", "docs/api-reference", 50),
        _pull(
            112,
            "Migrate billing module to new ledger",
            "demo-dev-a",
            "refactor/ledger",
            120,
            draft=True,
        ),
    ]
    big_files = [_file(f"billing/ledger/m{i:03d}.py", 40, 12) for i in range(60)]
    base = f"GET /api/repositories/{_REPO_PAYMENTS}/pulls"
    return {
        "GET /api/me": {
            "user": {
                "id": "demo",
                "login": "demo-viewer",
                "name": "Demo viewer",
                "avatar_url": None,
            },
            "csrf_token": "demo-csrf",
        },
        "GET /api/installations": {
            "items": [
                {
                    "id": _INSTALL,
                    "github_installation_id": 1,
                    "account_login": "example-org",
                    "account_type": "Organization",
                    "suspended": False,
                }
            ],
            "install_url": None,
            "access_checked_at": _ago(minutes=3),
        },
        "GET /api/repositories": {
            "items": [
                {
                    "id": _REPO_DOCS,
                    "installation_id": _INSTALL,
                    "full_name": "example-org/developer-docs",
                    "private": False,
                    "default_branch": "main",
                    "permission": "read",
                    "llm_opt_in": False,
                },
                {
                    "id": _REPO_PAYMENTS,
                    "installation_id": _INSTALL,
                    "full_name": "example-org/payments-service",
                    "private": True,
                    "default_branch": "main",
                    "permission": "write",
                    "llm_opt_in": False,
                },
            ],
            "access_checked_at": _ago(minutes=3),
        },
        base: {
            "repository_id": _REPO_PAYMENTS,
            "full_name": "example-org/payments-service",
            "items": pulls,
            "truncated": False,
        },
        f"GET /api/repositories/{_REPO_DOCS}/pulls": {
            "repository_id": _REPO_DOCS,
            "full_name": "example-org/developer-docs",
            "items": [],
            "truncated": False,
        },
        f"{base}/118": _detail(
            pulls[0],
            [
                _file("payments/refunds.py", 64, 9),
                _file("payments/validation.py", 31, 2, status="added"),
                _file("tests/test_refunds.py", 48, 0),
                _file("CHANGELOG.md", 4, 0),
            ],
            changed=4,
            commits=3,
        ),
        f"{base}/117": _detail(
            pulls[1],
            [
                _file("auth/login.py", 22, 5),
                _file("auth/ratelimit.py", 70, 0, status="added"),
                _file("config/limits.yaml", 6, 1),
                _file("static/login-illustration.png", 0, 0, status="added", patch=False),
            ],
            changed=4,
            commits=5,
        ),
        f"{base}/115": _detail(
            pulls[2],
            [
                _file("docs/api.md", 210, 40),
                _file("CHANGELOG.md", 12, 0),
                _file("docs/old-api.md", 0, 180, status="removed"),
            ],
            changed=3,
            commits=2,
        ),
        f"{base}/112": _detail(pulls[3], big_files, changed=86, commits=14),
        "POST /api/auth/logout": None,
    }


def handler(
    request: httpx.Request, reviews: dict[str, dict[str, Any]] | None = None
) -> httpx.Response:
    if reviews is not None:
        reviewed = demo_backend.handle(request, reviews)
        if reviewed is not None:
            return reviewed
    key = f"{request.method} {request.url.path}"
    routes = _routes()
    if key not in routes:
        return httpx.Response(
            404,
            json={"type": "https://prism.dev/errors/not-found", "title": "Not found"},
            headers={"Content-Type": "application/problem+json"},
        )
    body = routes[key]
    return httpx.Response(204) if body is None else httpx.Response(200, json=body)


def transport(reviews: dict[str, dict[str, Any]] | None = None) -> httpx.MockTransport:
    """The demo API. ``reviews`` is this visitor's review store (kept in session state)."""
    store = {} if reviews is None else reviews
    return httpx.MockTransport(lambda request: handler(request, store))
