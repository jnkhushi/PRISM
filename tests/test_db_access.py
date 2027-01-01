"""The second lock: what Postgres itself refuses, whatever PRISM's code asks for."""

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from sqlalchemy import func, inspect, select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import Session
from test_github_reviews import (  # noqa: F401  (fixtures)
    ALICE,
    EVE,
    REPO,
    Team,
    auth_settings,
    factory,
    key_file,
    repo,
    scanner,
    team,
    work,
)

from prism.api.deps import get_db
from prism.db.access import act_as_nobody, act_as_system, act_as_user
from prism.db.base import Base
from prism.db.models import Audit, FindingRow, GitHubUserToken, Report, UsageRecord, User

HIDDEN: tuple[Any, ...] = (Audit, FindingRow, Report, UsageRecord)


def person(db: Session, login: str) -> uuid.UUID:
    found = db.scalar(select(User.id).where(User.login == login))
    assert found is not None
    return found


@pytest.fixture
def reviewed(team: Team, work: Any) -> Iterator[Session]:  # noqa: F811
    """Acme has a finished review. Eve is signed in too, from another company."""
    team.be(ALICE, [repo(1001, REPO, admin=True)])
    assert team.start().status_code == 202
    assert work() == 1
    team.be(EVE, [repo(2001, "evil/corp", admin=True)], install=22, account="evil")
    team.db.execute(text("SET LOCAL ROLE prism_api"))
    yield team.db
    team.db.execute(text("RESET ROLE"))


def seen(db: Session) -> set[int]:
    """Rows found by queries that have no filter at all."""
    return {db.scalar(select(func.count()).select_from(table)) or 0 for table in HIDDEN}


def test_a_query_without_any_filter_still_shows_only_your_own(reviewed: Session) -> None:
    act_as_user(reviewed, person(reviewed, "eve"))
    assert seen(reviewed) == {0}
    act_as_user(reviewed, person(reviewed, "alice"))
    assert 0 not in seen(reviewed)


def test_nobody_means_nothing(reviewed: Session) -> None:
    act_as_nobody(reviewed)
    assert seen(reviewed) == {0}
    act_as_system(reviewed)  # a verified webhook
    assert reviewed.scalar(select(func.count()).select_from(Audit)) == 1


def test_removed_members_lose_it_in_the_database_too(reviewed: Session) -> None:
    alice = person(reviewed, "alice")
    reviewed.execute(
        text("UPDATE workspace_members SET status = 'REMOVED' WHERE user_id = :id"), {"id": alice}
    )
    act_as_user(reviewed, alice)
    assert seen(reviewed) == {0}


def test_github_tokens_belong_to_one_person(reviewed: Session) -> None:
    eve = person(reviewed, "eve")
    act_as_user(reviewed, eve)
    assert reviewed.scalars(select(GitHubUserToken.user_id)).all() == [eve]


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_log SET outcome = 'nothing happened'",
        "DELETE FROM audit_log",
        "UPDATE findings SET status = 'VERIFIED'",
        "UPDATE reports SET markdown = ''",
        "DELETE FROM usage_records",
        "DROP TABLE findings",
        "CREATE TABLE extra (id int)",
    ],
)
def test_the_api_role_cannot_rewrite_history_or_results(reviewed: Session, statement: str) -> None:
    act_as_system(reviewed)
    with pytest.raises(ProgrammingError, match=r"permission denied|must be owner"):
        reviewed.execute(text(statement))
    reviewed.rollback()


def test_requests_really_run_as_the_limited_role(team: Team) -> None:  # noqa: F811
    """Proves the test client uses the role, so the whole API suite exercises the policies."""
    names: list[Any] = []
    provider = team.client.app.dependency_overrides[get_db]  # type: ignore[attr-defined]
    generator = provider()
    session = next(generator)
    names.append(session.scalar(text("SELECT current_user")))
    session.rollback()
    names.append(session.scalar(text("SELECT current_user")))
    generator.close()
    assert names == ["prism_api", "prism_api"]
    assert team.db.scalar(text("SELECT current_user")) != "prism_api"


def test_every_table_has_a_decision(db: Session) -> None:
    """A new table must say what the API may do with it, and whether rows are per customer."""
    connection = db.connection()
    tables = set(inspect(connection).get_table_names()) - {"alembic_version"}
    assert tables == set(Base.metadata.tables)
    granted = set(
        db.scalars(
            text(
                "SELECT DISTINCT table_name FROM information_schema.role_table_grants "
                "WHERE grantee = 'prism_api'"
            )
        )
    )
    assert granted == tables
    protected = set(
        db.scalars(
            text(
                "SELECT relname FROM pg_class WHERE relrowsecurity "
                "AND relnamespace = 'public'::regnamespace"
            )
        )
    )
    # Not protected by rows: needed before anyone is known, or while access is being worked out.
    assert tables - protected == {
        "audit_log",
        "github_app_status",
        "installations",
        "oauth_login_states",
        "repo_access",
        "repositories",
        "sessions",
        "users",
        "webhook_deliveries",
        "worker_heartbeats",
        "workspace_members",
        "workspaces",
    }
