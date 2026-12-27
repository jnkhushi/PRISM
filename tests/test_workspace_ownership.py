"""Who becomes owner of a workspace when PRISM reads a person's access from GitHub.

No database: ``Members`` stands in for the few calls made while access is read, and keeps the
roles that the real code writes. The same rules run through the API and Postgres in
test_workspaces.py.
"""

import uuid
from datetime import UTC, datetime
from typing import Any, cast

import httpx
import pytest
from github_fake import FakeGitHub, installation, repo
from pydantic import SecretStr
from sqlalchemy import Delete, Insert, Update
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session

from prism.admin import AdminError, set_role
from prism.api.github_access import sync_user_access
from prism.db.models import Workspace, WorkspaceMember
from prism.github.rest import GitHubRestClient

ORGANISATION, ALICE, BOB = 9011, 1, 2
WORKSPACE = uuid.UUID(int=77)


def person(github_id: int) -> uuid.UUID:
    return uuid.UUID(int=github_id)


class Answer:
    rowcount = 0

    def __init__(self, value: Any = None) -> None:
        self.value = value

    def scalar_one(self) -> Any:
        return self.value

    def one(self) -> Any:
        return self.value

    def all(self) -> Any:
        return self.value

    def first(self) -> Any:
        return self.value[0] if self.value else None


class Members:
    """A database session that knows one workspace and its members."""

    def __init__(self, **roles: str) -> None:
        ids = {"alice": person(ALICE), "bob": person(BOB)}
        self.members = {ids[name]: [role, "ACTIVE"] for name, role in roles.items()}
        self.reading = person(ALICE)

    def scalar(self, statement: Any) -> Any:
        if "count(" in str(statement):
            return sum(m == ["OWNER", "ACTIVE"] for m in self.members.values())
        return self.reading.int  # the GitHub ID of the person whose access is read

    def execute(self, statement: Any) -> Answer:
        if isinstance(statement, (Insert, Update, Delete)):
            table = cast(Any, statement).table.name
            values = statement.compile(dialect=postgresql.dialect()).params
            if table == "workspaces":
                return Answer(WORKSPACE)
            if table == "installations":
                return Answer((uuid.UUID(int=88), None))
            if table == "workspace_members":
                if isinstance(statement, Update):
                    self.members[self.reading][0] = values["role"]
                else:  # an existing member keeps role and status, as in the real statement
                    self.members.setdefault(self.reading, [values["role"], values["status"]])
                return Answer(self.members[self.reading][1])
        return Answer(uuid.UUID(int=99))

    def flush(self) -> None:
        pass


def read_access(
    db: Members,
    github_id: int,
    *,
    account_id: int = ORGANISATION,
    account_type: str = "Organization",
    admin: bool = True,
) -> str | None:
    """Read one person's access as after signing in. Returns the role they have then."""
    gh = FakeGitHub()
    gh.installations = [installation(11, "acme", account_id=account_id)]
    gh.installations[0]["account"]["type"] = account_type
    gh.repos = {11: [repo(1001, "acme/app", admin=admin), repo(1002, "acme/other")]}
    db.reading = person(github_id)
    with httpx.Client(transport=httpx.MockTransport(gh.handler)) as http:
        client = GitHubRestClient(
            http,
            api_url="https://api.github.com",
            api_version="2022-11-28",
            token=SecretStr("ghu_OwnershipTest0123456789abcdef"),
        )
        sync_user_access(cast(Session, db), client, db.reading, datetime.now(UTC))
    found = db.members.get(db.reading)
    return found[0] if found else None


def test_a_repository_administrator_does_not_own_the_organisation() -> None:
    assert read_access(Members(), ALICE) == "MEMBER"


def test_an_organisation_without_an_owner_stays_without_one() -> None:
    db = Members()
    for _ in range(3):
        for github_id in (ALICE, BOB):
            assert read_access(db, github_id) == "MEMBER"


@pytest.mark.parametrize("role", ["OWNER", "ADMIN", "MEMBER"])
def test_reading_access_again_never_changes_a_role(role: str) -> None:
    db = Members(alice=role)
    assert [read_access(db, ALICE, admin=a) for a in (True, False, True)] == [role] * 3


def test_an_existing_owner_stays_and_gets_no_company() -> None:
    db = Members(alice="OWNER")
    assert read_access(db, BOB) == "MEMBER"
    assert db.members[person(ALICE)] == ["OWNER", "ACTIVE"]


def test_a_removed_person_does_not_return_as_owner() -> None:
    db = Members(alice="MEMBER")
    db.members[person(ALICE)][1] = "REMOVED"
    for kind, account in (("Organization", ORGANISATION), ("User", ALICE)):
        read_access(db, ALICE, account_id=account, account_type=kind)
        assert db.members[person(ALICE)] == ["MEMBER", "REMOVED"]


def test_a_person_owns_the_workspace_of_their_own_account() -> None:
    assert read_access(Members(), ALICE, account_id=ALICE, account_type="User", admin=False) == (
        "OWNER"
    )
    # Also when they had joined before the rule applied to them.
    db = Members(alice="MEMBER")
    assert read_access(db, ALICE, account_id=ALICE, account_type="User") == "OWNER"


def test_nobody_else_owns_a_personal_account() -> None:
    db = Members()
    assert read_access(db, BOB, account_id=ALICE, account_type="User") == "MEMBER"
    assert read_access(db, ALICE, account_id=ALICE, account_type="User") == "OWNER"


class Operator:
    """What ``set-role`` reads: one workspace and the active members with the given login."""

    def __init__(self, found: list[WorkspaceMember]) -> None:
        self.found, self.added = found, list[Any]()

    def scalars(self, statement: Any) -> Answer:
        workspaces = statement.column_descriptions[0]["entity"] is Workspace
        return Answer([Workspace(id=WORKSPACE, login="acme")] if workspaces else self.found)

    def get(self, *_: Any, **__: Any) -> None:
        pass

    def add(self, row: Any) -> None:
        self.added.append(row)


def test_the_operator_names_the_owner() -> None:
    alice = WorkspaceMember(user_id=person(ALICE), role="MEMBER")
    db = Operator([alice])
    set_role(cast(Session, db), "acme", "alice", "OWNER")
    assert alice.role == "OWNER"
    (entry,) = db.added
    assert (entry.action, entry.details["by"]) == ("member.role", "operator")


@pytest.mark.parametrize("count", [0, 2])
def test_the_operator_command_never_guesses_who_is_meant(count: int) -> None:
    """Two people can carry one login: GitHub gives an abandoned name to somebody else."""
    found = [WorkspaceMember(user_id=person(n + 1), role="MEMBER") for n in range(count)]
    db = Operator(found)
    with pytest.raises(AdminError):
        set_role(cast(Session, db), "acme", "alice", "OWNER")
    assert [m.role for m in found] == ["MEMBER"] * count and db.added == []
