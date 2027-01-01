"""Installations, repositories and pull request endpoints, plus user-token refresh.

Runs the API against the Postgres test database and the simulated GitHub.
"""

from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from github_fake import FakeGitHub, installation, pull, pull_file, repo, sign_in
from sqlalchemy import select
from sqlalchemy.orm import Session

from prism.api.authz import REPO_ACCESS_TTL
from prism.api.sessions import token_context
from prism.core.config import Settings
from prism.core.crypto import TokenCipher, decode_key
from prism.db.models import GitHubUserToken, RepoAccess, Repository, User


@pytest.fixture
def world(github: FakeGitHub) -> FakeGitHub:
    """One organisation with two repositories the user can read, one suspended org."""
    github.installations = [installation(11, "acme"), installation(12, "frozen", suspended=True)]
    github.repos[11] = [repo(1001, "acme/app", push=True), repo(1002, "acme/docs")]
    github.repos[12] = [repo(2001, "frozen/secret")]
    github.pulls["acme/app"] = [pull(7, "Fix login"), pull(8, "Bump deps")]
    github.pull_details[("acme/app", 7)] = {
        **pull(7, "Fix login"),
        "changed_files": 3,
        "additions": 40,
        "deletions": 10,
        "commits": 2,
    }
    github.files[("acme/app", 7)] = [
        pull_file("src/auth.py"),
        pull_file("src/types.pyi"),
        pull_file("README.md", patch=False),
    ]
    return github


def _repo_id(client: TestClient, full_name: str) -> str:
    items = client.get("/api/repositories").json()["items"]
    return next(r["id"] for r in items if r["full_name"] == full_name)


def _user(db: Session) -> User:
    return db.execute(select(User)).scalar_one()


# --- Listing -----------------------------------------------------------------------------------


def test_endpoints_require_sign_in(client: TestClient) -> None:
    for path in ("/api/installations", "/api/repositories"):
        assert client.get(path).status_code == 401


def test_installations_sync_from_github(client: TestClient, world: FakeGitHub) -> None:
    sign_in(client)

    body = client.get("/api/installations").json()

    assert [i["account_login"] for i in body["items"]] == ["acme"]  # suspended org has no access
    assert body["install_url"] == "https://github.com/apps/prism-test/installations/new"
    assert body["access_checked_at"] is not None


def test_repositories_with_permissions(client: TestClient, world: FakeGitHub) -> None:
    sign_in(client)

    items = client.get("/api/repositories").json()["items"]

    assert [(r["full_name"], r["permission"], r["llm_opt_in"]) for r in items] == [
        ("acme/app", "write", False),
        ("acme/docs", "read", False),
    ]  # frozen/secret is missing: its installation is suspended


def test_cached_access_is_reused_within_ttl(client: TestClient, world: FakeGitHub) -> None:
    sign_in(client)
    client.get("/api/repositories")
    calls = len(world.api_paths())

    client.get("/api/repositories")
    client.get("/api/installations")

    assert len(world.api_paths()) == calls


def test_revoked_repository_disappears_on_refresh(
    client: TestClient, world: FakeGitHub, db: Session
) -> None:
    sign_in(client)
    docs_id = _repo_id(client, "acme/docs")
    world.repos[11] = [repo(1001, "acme/app", push=True)]  # access to acme/docs removed on GitHub

    items = client.get("/api/repositories", params={"refresh": "true"}).json()["items"]

    assert [r["full_name"] for r in items] == ["acme/app"]
    assert client.get(f"/api/repositories/{docs_id}/pulls").status_code == 404
    assert db.scalar(select(RepoAccess).where(RepoAccess.repository_id == docs_id)) is None


# --- Authorization on repository routes --------------------------------------------------------


def test_pulls_for_accessible_repo(client: TestClient, world: FakeGitHub) -> None:
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")

    body = client.get(f"/api/repositories/{repo_id}/pulls").json()

    assert body["full_name"] == "acme/app"
    assert [(p["number"], p["title"]) for p in body["items"]] == [
        (7, "Fix login"),
        (8, "Bump deps"),
    ]


def test_repo_of_another_user_is_404(client: TestClient, world: FakeGitHub, db: Session) -> None:
    sign_in(client)
    client.get("/api/repositories")
    # A repository that exists in PRISM but this user has no access to.
    other = Repository(
        installation_id=db.scalars(select(Repository.installation_id)).first(),
        github_repo_id=9999,
        full_name="acme/private-hr",
        private=True,
        default_branch="main",
    )
    db.add(other)
    db.flush()

    response = client.get(f"/api/repositories/{other.id}/pulls")

    assert response.status_code == 404
    assert not any("private-hr" in path for path in world.api_paths())  # GitHub was not asked


@pytest.mark.parametrize("repo_id", ["00000000-0000-0000-0000-000000000000", "not-a-uuid"])
def test_unknown_or_invalid_repo_ids(client: TestClient, world: FakeGitHub, repo_id: str) -> None:
    sign_in(client)

    assert client.get(f"/api/repositories/{repo_id}/pulls").status_code in (404, 422)


def test_stale_access_is_rechecked_with_github(
    client: TestClient, world: FakeGitHub, db: Session
) -> None:
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")
    for row in db.scalars(select(RepoAccess)):
        row.checked_at -= REPO_ACCESS_TTL + timedelta(minutes=1)
    db.flush()
    world.repos[11] = []  # meanwhile, access was revoked on GitHub

    response = client.get(f"/api/repositories/{repo_id}/pulls")

    assert response.status_code == 404
    paths = world.api_paths()
    assert paths.count("/user/installations") == 2  # initial sync + re-check of the stale cache
    assert "/repos/acme/app/pulls" not in paths  # nothing fetched after access was lost


# --- Pull request detail -----------------------------------------------------------------------


def test_pull_detail_and_scope(client: TestClient, world: FakeGitHub) -> None:
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")

    body = client.get(f"/api/repositories/{repo_id}/pulls/7").json()

    assert (body["head_sha"], body["changed_files"]) == ("a" * 40, 3)
    assert [(f["filename"], f["is_python"], f["patch_available"]) for f in body["files"]] == [
        ("src/auth.py", True, True),
        ("src/types.pyi", True, True),
        ("README.md", False, False),
    ]
    assert "patch" not in body["files"][0]  # diff content is not sent to the UI here
    assert body["scope"] == {
        "python_files_changed": 2,
        "non_python_files_changed": 1,
        "changed_lines": 50,
        "too_large": False,
        "too_large_reasons": [],
        "files_complete": True,
        "files_without_patch": 1,
        "mode_hint": "full",
    }


def test_large_pull_is_flagged(
    client: TestClient, world: FakeGitHub, auth_settings: Settings
) -> None:
    world.pull_details[("acme/app", 7)].update(changed_files=60, additions=3500, deletions=0)
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")

    scope = client.get(f"/api/repositories/{repo_id}/pulls/7").json()["scope"]

    assert scope["too_large"] is True
    assert scope["mode_hint"] == "refused_or_scanners_only"
    assert len(scope["too_large_reasons"]) == 2
    assert scope["files_complete"] is False  # GitHub returned 3 of 60 files


def test_python_free_pull_is_language_agnostic_only(client: TestClient, world: FakeGitHub) -> None:
    world.files[("acme/app", 7)] = [pull_file("README.md"), pull_file("package.json")]
    world.pull_details[("acme/app", 7)]["changed_files"] = 2
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")

    scope = client.get(f"/api/repositories/{repo_id}/pulls/7").json()["scope"]

    assert scope["mode_hint"] == "language_agnostic_only"


@pytest.mark.parametrize("number", ["0", "-1", "99999999999"])
def test_invalid_pull_numbers(client: TestClient, world: FakeGitHub, number: str) -> None:
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")

    assert client.get(f"/api/repositories/{repo_id}/pulls/{number}").status_code == 422


def test_missing_pull_is_404(client: TestClient, world: FakeGitHub) -> None:
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")

    assert client.get(f"/api/repositories/{repo_id}/pulls/999").status_code == 404


def test_github_rate_limit_becomes_503(client: TestClient, world: FakeGitHub) -> None:
    sign_in(client)
    repo_id = _repo_id(client, "acme/app")
    world.overrides["/repos/acme/app/pulls"] = httpx.Response(429, headers={"retry-after": "60"})

    response = client.get(f"/api/repositories/{repo_id}/pulls")

    assert response.status_code == 503
    assert response.json()["type"].endswith("/github-rate-limited")


# --- User token refresh ------------------------------------------------------------------------


def _expire_access_token(db: Session) -> GitHubUserToken:
    row = db.get(GitHubUserToken, _user(db).id)
    assert row is not None and row.access_expires_at is not None
    row.access_expires_at = row.access_expires_at - timedelta(hours=9)
    db.flush()
    return row


def test_expired_token_is_refreshed_and_rotated(
    client: TestClient, world: FakeGitHub, db: Session, auth_settings: Settings
) -> None:
    sign_in(client)
    _expire_access_token(db)

    assert client.get("/api/repositories").status_code == 200

    refresh = world.token_requests()[-1]
    assert refresh["grant_type"] == ["refresh_token"]
    assert refresh["refresh_token"] == ["ghr_FakeRefreshToken0123456789abcdefghij"]
    user = _user(db)
    row = db.get(GitHubUserToken, user.id)
    assert row is not None and row.refresh_token_enc is not None
    key = auth_settings.token_encryption_key
    assert key is not None
    cipher = TokenCipher(decode_key(key.get_secret_value(), name="k"))
    assert (
        cipher.decrypt(row.refresh_token_enc, context=token_context(user.id, "refresh"))
        == "ghr_Rotated0123456789abcdefghij"
    )
    # The refreshed token is the one GitHub received for the API call.
    last_api = [r for r in world.requests if r.url.host == "api.github.com"][-1]
    assert last_api.headers["Authorization"] == "Bearer ghu_RefreshedAccess0123456789abcdefghij"


def test_failed_refresh_requires_sign_in_again(
    client: TestClient, world: FakeGitHub, db: Session
) -> None:
    sign_in(client)
    _expire_access_token(db)
    world.refresh_response = httpx.Response(200, json={"error": "bad_refresh_token"})

    response = client.get("/api/repositories")

    assert response.status_code == 401
    assert response.json()["type"].endswith("/reauth-required")


@pytest.mark.parametrize("status", [429, 500, 502, 503])
def test_github_trouble_does_not_sign_anyone_out(
    client: TestClient, world: FakeGitHub, db: Session, status: int
) -> None:
    sign_in(client)
    _expire_access_token(db)
    good = world.refresh_response
    world.refresh_response = httpx.Response(status, text="<html>Unicorn!</html>")

    response = client.get("/api/repositories")

    assert response.status_code == 502
    assert response.json()["type"].endswith("/github-unreachable")
    world.refresh_response = good  # the stored refresh token was kept, so it goes on
    assert client.get("/api/repositories").status_code == 200


def test_expired_refresh_token_is_not_sent(
    client: TestClient, world: FakeGitHub, db: Session
) -> None:
    sign_in(client)
    row = _expire_access_token(db)
    assert row.refresh_expires_at is not None
    row.refresh_expires_at = row.access_expires_at  # already in the past
    db.flush()
    requests_before = len(world.token_requests())

    response = client.get("/api/repositories")

    assert response.status_code == 401
    assert len(world.token_requests()) == requests_before


def test_undecryptable_token_requires_sign_in_again(
    client: TestClient, world: FakeGitHub, db: Session
) -> None:
    sign_in(client)
    row = db.get(GitHubUserToken, _user(db).id)
    assert row is not None
    row.access_token_enc = b"\x00" * 40  # corrupted or encrypted with another key
    db.flush()

    response = client.get("/api/repositories")

    assert response.status_code == 401
    assert response.json()["detail"] == "undecryptable"


def test_github_rejecting_the_token_requires_sign_in_again(
    client: TestClient, world: FakeGitHub
) -> None:
    sign_in(client)
    world.overrides["/user/installations"] = httpx.Response(401)

    response = client.get("/api/repositories")

    assert response.status_code == 401
    assert response.json()["type"].endswith("/reauth-required")


def test_another_repository_with_the_old_name_is_not_shown_or_reviewed(
    client: TestClient, world: FakeGitHub
) -> None:
    sign_in(client)
    repo_id = next(
        r["id"]
        for r in client.get("/api/repositories").json()["items"]
        if r["full_name"] == "acme/app"
    )
    world.add_pull("acme/app", 7, {}, {"a.py": "x = 1\n"}, title="SOMEONE ELSES TITLE")
    stranger = {**world.pull_details[("acme/app", 7)]}
    stranger["base"] = {**stranger["base"], "repo": {"id": 999_999}}
    world.pull_details[("acme/app", 7)] = stranger
    world.pulls["acme/app"] = [stranger]
    for path in ("pulls", "pulls/7"):
        response = client.get(f"/api/repositories/{repo_id}/{path}")
        assert response.status_code == 409
        assert "SOMEONE ELSES TITLE" not in response.text
