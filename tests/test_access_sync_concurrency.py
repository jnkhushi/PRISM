"""Two access syncs running at the same time must not fail (found while checking the UI).

Uses real, separate Postgres transactions (not the rolled-back ``db`` fixture), so it cleans
up the rows it commits.
"""

import threading
import uuid
from collections.abc import Iterator

import httpx
import pytest
from github_fake import API, FakeGitHub, installation, repo
from pydantic import SecretStr
from sqlalchemy import Engine, delete, func, select
from sqlalchemy.orm import Session

from prism.api.github_access import sync_user_access
from prism.api.sessions import utcnow
from prism.db.models import Installation, RepoAccess, Repository, User, Workspace
from prism.github.rest import GitHubRestClient

INSTALL_ID = 880011
REPO_IDS = (880101, 880102)


def _client(github: FakeGitHub) -> GitHubRestClient:
    return GitHubRestClient(
        httpx.Client(transport=httpx.MockTransport(github.handler)),
        api_url=API,
        api_version="2026-03-10",
        token=SecretStr("ghu_ConcurrencyTest0123456789abcdef"),
    )


@pytest.fixture
def two_users(db_engine: Engine) -> Iterator[tuple[uuid.UUID, uuid.UUID]]:
    with Session(db_engine) as db:
        users = [
            User(github_user_id=880000 + n, login=f"race-user-{n}", last_login_at=utcnow())
            for n in (1, 2)
        ]
        db.add_all(users)
        db.commit()
        ids = (users[0].id, users[1].id)
    yield ids
    with Session(db_engine) as db:
        db.execute(delete(RepoAccess).where(RepoAccess.user_id.in_(ids)))
        db.execute(delete(Repository).where(Repository.github_repo_id.in_(REPO_IDS)))
        db.execute(delete(Installation).where(Installation.github_installation_id == INSTALL_ID))
        db.execute(delete(Workspace).where(Workspace.github_account_id == INSTALL_ID + 9000))
        db.execute(delete(User).where(User.id.in_(ids)))
        db.commit()


def test_concurrent_first_syncs_of_a_shared_installation(
    db_engine: Engine, two_users: tuple[uuid.UUID, uuid.UUID]
) -> None:
    github = FakeGitHub()
    github.installations = [installation(INSTALL_ID, "race-org")]
    github.repos[INSTALL_ID] = [
        repo(REPO_IDS[0], "race-org/one"),
        repo(REPO_IDS[1], "race-org/two"),
    ]
    first_user, second_user = two_users
    errors: list[BaseException] = []

    # Sync 1 inserts the rows but has not committed yet when sync 2 starts. Sync 2 then
    # waits on the unique indexes. With select-then-insert it failed with a unique
    # violation once sync 1 committed.
    first = Session(db_engine)
    sync_user_access(first, _client(github), first_user, utcnow())

    def second_sync() -> None:
        try:
            with Session(db_engine) as db:
                sync_user_access(db, _client(github), second_user, utcnow())
                db.commit()
        except BaseException as exc:  # reported in the main thread
            errors.append(exc)

    thread = threading.Thread(target=second_sync)
    thread.start()
    thread.join(timeout=1.0)
    assert thread.is_alive(), "second sync should be waiting for the first transaction"
    first.commit()
    first.close()
    thread.join(timeout=10.0)

    assert not thread.is_alive()
    assert errors == []
    with Session(db_engine) as db:
        installs = db.scalar(
            select(func.count())
            .select_from(Installation)
            .where(Installation.github_installation_id == INSTALL_ID)
        )
        repos = db.scalar(
            select(func.count())
            .select_from(Repository)
            .where(Repository.github_repo_id.in_(REPO_IDS))
        )
        access = db.scalars(
            select(RepoAccess.user_id).where(RepoAccess.user_id.in_(two_users))
        ).all()
    assert installs == 1
    assert repos == 2
    assert sorted(access) == sorted([first_user, first_user, second_user, second_user])


def test_repeated_sync_updates_existing_rows(
    db_engine: Engine, two_users: tuple[uuid.UUID, uuid.UUID]
) -> None:
    github = FakeGitHub()
    github.installations = [installation(INSTALL_ID, "race-org")]
    github.repos[INSTALL_ID] = [repo(REPO_IDS[0], "race-org/one")]
    user_id = two_users[0]
    with Session(db_engine) as db:
        sync_user_access(db, _client(github), user_id, utcnow())
        db.commit()

    github.installations = [installation(INSTALL_ID, "race-org-renamed")]
    github.repos[INSTALL_ID] = [repo(REPO_IDS[0], "race-org-renamed/one", push=True)]
    with Session(db_engine) as db:
        sync_user_access(db, _client(github), user_id, utcnow())
        db.commit()
        install = db.execute(
            select(Installation).where(Installation.github_installation_id == INSTALL_ID)
        ).scalar_one()
        stored = db.execute(
            select(Repository).where(Repository.github_repo_id == REPO_IDS[0])
        ).scalar_one()
        access = db.get(RepoAccess, (user_id, stored.id))
    assert install.account_login == "race-org-renamed"
    assert stored.full_name == "race-org-renamed/one"
    assert stored.installation_id == install.id
    assert access is not None
    assert access.permission == "write"
