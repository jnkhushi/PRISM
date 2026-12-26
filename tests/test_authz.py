"""Repository authorization against a real Postgres test database.

Most tests here are negative: they prove that access is denied in every case except one.
"""

import uuid
from datetime import UTC, datetime, timedelta
from itertools import count

import pytest
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from prism.api.authz import (
    REPO_ACCESS_TTL,
    AccessDecision,
    can_view,
    check_repo_access,
    permission_from_github,
    permission_rank,
)
from prism.db.models import (
    Installation,
    RepoAccess,
    Repository,
    User,
    Workspace,
    WorkspaceMember,
)

NOW = datetime(2026, 12, 7, 12, 0, tzinfo=UTC)
_ids = count(1000)


def _user(db: Session) -> User:
    n = next(_ids)
    user = User(github_user_id=n, login=f"user{n}")
    db.add(user)
    db.flush()
    return user


def _workspace(db: Session, n: int) -> Workspace:
    workspace = Workspace(github_account_id=n, login=f"org{n}", status="ACTIVE")
    db.add(workspace)
    db.flush()
    return workspace


def _repo(db: Session, *, suspended: bool = False) -> Repository:
    n = next(_ids)
    installation = Installation(
        workspace_id=_workspace(db, n).id,
        github_installation_id=n,
        account_login=f"org{n}",
        account_type="Organization",
        suspended_at=NOW - timedelta(days=1) if suspended else None,
    )
    repo = Repository(
        installation=installation,
        github_repo_id=n,
        full_name=f"org{n}/repo",
        private=True,
        default_branch="main",
    )
    db.add(repo)
    db.flush()
    return repo


def _grant(
    db: Session,
    user: User,
    repo: Repository,
    permission: str = "read",
    age: timedelta = timedelta(),
    member: str | None = "ACTIVE",
) -> None:
    workspace_id = repo.installation.workspace_id
    if member and db.get(WorkspaceMember, (workspace_id, user.id)) is None:
        db.add(
            WorkspaceMember(
                workspace_id=workspace_id,
                user_id=user.id,
                role="MEMBER",
                status=member,
                confirmed_at=NOW,
            )
        )
    db.add(
        RepoAccess(
            user_id=user.id, repository_id=repo.id, permission=permission, checked_at=NOW - age
        )
    )
    db.flush()


# --- The one allowed case ----------------------------------------------------------------------


def test_fresh_grant_allows_view(db: Session) -> None:
    user, repo = _user(db), _repo(db)
    _grant(db, user, repo, age=timedelta(minutes=9))

    assert check_repo_access(db, user.id, repo.id, now=NOW) is AccessDecision.ALLOWED
    assert can_view(db, user.id, repo.id, now=NOW)


# --- Denials -----------------------------------------------------------------------------------


def test_no_grant_denies(db: Session) -> None:
    user, repo = _user(db), _repo(db)

    assert check_repo_access(db, user.id, repo.id, now=NOW) is AccessDecision.NO_ACCESS
    assert not can_view(db, user.id, repo.id, now=NOW)


def test_another_users_grant_does_not_apply(db: Session) -> None:
    owner, intruder, repo = _user(db), _user(db), _repo(db)
    _grant(db, owner, repo, permission="admin")

    assert not can_view(db, intruder.id, repo.id, now=NOW)


def test_grant_on_another_repository_does_not_apply(db: Session) -> None:
    user, mine, theirs = _user(db), _repo(db), _repo(db)
    _grant(db, user, mine)

    assert not can_view(db, user.id, theirs.id, now=NOW)


def test_unknown_ids_deny(db: Session) -> None:
    user, repo = _user(db), _repo(db)
    _grant(db, user, repo)

    assert not can_view(db, uuid.uuid4(), repo.id, now=NOW)
    assert not can_view(db, user.id, uuid.uuid4(), now=NOW)


def test_stale_grant_denies(db: Session) -> None:
    user, repo = _user(db), _repo(db)
    _grant(db, user, repo, age=REPO_ACCESS_TTL + timedelta(seconds=1))

    assert check_repo_access(db, user.id, repo.id, now=NOW) is AccessDecision.STALE
    assert not can_view(db, user.id, repo.id, now=NOW)


def test_grant_dated_in_the_future_is_not_trusted(db: Session) -> None:
    user, repo = _user(db), _repo(db)
    _grant(db, user, repo, age=-timedelta(hours=1))

    assert check_repo_access(db, user.id, repo.id, now=NOW) is AccessDecision.STALE


@pytest.mark.parametrize("member", [None, "REMOVED"])
def test_github_access_without_active_membership_denies(db: Session, member: str | None) -> None:
    user, repo = _user(db), _repo(db)
    _grant(db, user, repo, "admin", member=member)

    assert check_repo_access(db, user.id, repo.id, now=NOW) is AccessDecision.NO_ACCESS


def test_uninstalled_app_denies_even_admins(db: Session) -> None:
    user, repo = _user(db), _repo(db)
    _grant(db, user, repo, "admin")
    repo.installation.removed_at = NOW
    db.flush()

    assert check_repo_access(db, user.id, repo.id, now=NOW) is AccessDecision.NO_ACCESS


def test_suspended_installation_denies_even_admins(db: Session) -> None:
    user, repo = _user(db), _repo(db, suspended=True)
    _grant(db, user, repo, permission="admin")

    assert check_repo_access(db, user.id, repo.id, now=NOW) is AccessDecision.INSTALLATION_SUSPENDED
    assert not can_view(db, user.id, repo.id, now=NOW)


@pytest.mark.parametrize(
    ("held", "required", "allowed"),
    [
        ("read", "write", False),
        ("triage", "write", False),
        ("write", "write", True),
        ("maintain", "write", True),
        ("admin", "admin", True),
        ("maintain", "admin", False),
    ],
)
def test_minimum_permission(db: Session, held: str, required: str, allowed: bool) -> None:
    user, repo = _user(db), _repo(db)
    _grant(db, user, repo, permission=held)

    decision = check_repo_access(db, user.id, repo.id, minimum=required, now=NOW)

    assert (decision is AccessDecision.ALLOWED) is allowed


def test_unknown_required_permission_is_an_error(db: Session) -> None:
    user, repo = _user(db), _repo(db)

    with pytest.raises(ValueError):
        check_repo_access(db, user.id, repo.id, minimum="owner", now=NOW)


# --- Database constraints back up the code -----------------------------------------------------


def test_database_rejects_unknown_permission_value(db: Session) -> None:
    user, repo = _user(db), _repo(db)

    with pytest.raises(IntegrityError):
        _grant(db, user, repo, permission="superuser")


def test_database_rejects_half_recorded_llm_opt_in(db: Session) -> None:
    repo = _repo(db)
    repo.llm_opt_in_at = NOW  # without llm_provider_acknowledged

    with pytest.raises(IntegrityError):
        db.flush()


def test_database_rejects_unknown_account_type(db: Session) -> None:
    db.add(Installation(github_installation_id=next(_ids), account_login="x", account_type="Bot"))

    with pytest.raises(IntegrityError):
        db.flush()


def test_primary_keys_are_uuid_v7(db: Session) -> None:
    assert _user(db).id.version == 7


# --- Pure helpers ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        ({"admin": True, "maintain": True, "push": True, "triage": True, "pull": True}, "admin"),
        ({"admin": False, "maintain": False, "push": True, "triage": True, "pull": True}, "write"),
        ({"pull": True}, "read"),
        ({"pull": False}, None),
        ({}, None),
        ({"admin": "true"}, None),  # only real booleans count
    ],
)
def test_permission_from_github(flags: dict[str, bool], expected: str | None) -> None:
    assert permission_from_github(flags) == expected


def test_permission_rank_order() -> None:
    ranks = [permission_rank(p) for p in ("read", "triage", "write", "maintain", "admin")]

    assert ranks == sorted(ranks)
