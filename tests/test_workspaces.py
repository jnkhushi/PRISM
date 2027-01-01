"""Teams: who belongs to a workspace, what each role may do, and that customers stay apart.

Everything goes through the API with a simulated GitHub and a real Postgres.
"""

import json
import uuid
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import httpx
import pytest
from github_fake import FakeGitHub, installation, repo
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session
from test_github_reviews import (  # noqa: F401  (fixtures)
    ALICE,
    BOB,
    EVE,
    REPO,
    Team,
    auth_settings,
    factory,
    key_file,
    team,
    work,
)

from prism.admin import AdminError, set_role
from prism.api.main import create_app
from prism.api.sessions import utcnow
from prism.api.webhooks import github_signature
from prism.core.config import Settings
from prism.db.models import (
    Audit,
    AuditLogEntry,
    GitHubUserToken,
    Installation,
    Job,
    Repository,
    Subscription,
    UsageRecord,
    User,
    UserSession,
    WebhookDelivery,
    Workspace,
    WorkspaceMember,
)
from prism.worker.maintenance import check_installations, purge_expired

SECRET = "webhook-secret-for-tests"


@pytest.fixture
def acme(team: Team) -> Team:  # noqa: F811
    """The operator made Alice owner of the organisation's workspace. Bob only reads."""
    team.be(ALICE, [repo(1001, REPO, admin=True)])
    make_owner(team, "alice")
    team.be(BOB, [repo(1001, REPO)])
    return team


def make_owner(team: Team, person: str, workspace: str = "acme") -> None:  # noqa: F811
    """What ``prism-admin set-role <workspace> <person> OWNER`` does."""
    set_role(team.db, workspace, person, "OWNER")
    team.db.commit()


def workspace_id(team: Team, login: str = "acme") -> str:  # noqa: F811
    return str(team.db.scalar(select(Workspace.id).where(Workspace.login == login)))


def user_id(team: Team, login: str) -> str:  # noqa: F811
    return str(team.db.scalar(select(User.id).where(User.login == login)))


def roles(team: Team) -> dict[str, str]:  # noqa: F811
    team.db.expire_all()
    rows = team.db.execute(
        select(User.login, WorkspaceMember.role, WorkspaceMember.status)
        .join(User, User.id == WorkspaceMember.user_id)
        .where(WorkspaceMember.workspace_id == uuid.UUID(workspace_id(team)))
    )
    return {login: role if status == "ACTIVE" else status for login, role, status in rows}


def member(team: Team, method: str, login: str, **kwargs: Any) -> httpx.Response:  # noqa: F811
    path = f"/api/workspaces/{workspace_id(team)}/members/{user_id(team, login)}"
    response: httpx.Response = team.call(method, path, **kwargs)
    return response


# --- Becoming a member and an owner --------------------------------------------------------------


def test_github_admins_of_an_organisation_join_as_members(team: Team) -> None:  # noqa: F811
    """Administering one repository says nothing about the organisation it belongs to."""
    team.be(ALICE, [repo(1001, REPO, admin=True)])
    team.be(BOB, [repo(1001, REPO)])
    team.be(EVE, [repo(1002, "acme/other", admin=True)])
    for name in ("alice", "bob", "eve", "alice"):  # asking again changes nothing
        team.back_to(name)
        assert team.client.get("/api/repositories?refresh=true").status_code == 200
    assert roles(team) == {"alice": "MEMBER", "bob": "MEMBER", "eve": "MEMBER"}


def test_without_an_owner_nobody_can_manage_or_take_the_workspace(
    team: Team,  # noqa: F811
) -> None:
    team.be(BOB, [repo(1001, REPO)])
    team.be(ALICE, [repo(1001, REPO, admin=True)])
    ws = f"/api/workspaces/{workspace_id(team)}"
    refused = [
        member(team, "PATCH", "alice", json={"role": "OWNER"}),
        member(team, "PATCH", "alice", json={"role": "ADMIN"}),
        member(team, "DELETE", "bob"),
        team.call("PATCH", ws, json={"retention_days": 1}),
        team.call("DELETE", ws, json={"confirm_login": "acme"}),
        team.call("POST", f"{ws}/billing/checkout", json={"plan": "team"}),
    ]
    assert [r.status_code for r in refused] == [403] * 6
    assert roles(team) == {"alice": "MEMBER", "bob": "MEMBER"}
    assert team.start().status_code == 202  # reviews do not need an owner


def test_the_operator_names_the_owner_who_then_stays(team: Team) -> None:  # noqa: F811
    team.be(BOB, [repo(1001, REPO)])
    with pytest.raises(AdminError):
        make_owner(team, "alice")  # never signed in
    team.be(ALICE, [repo(1001, REPO)])  # no GitHub administrator, and need not be
    make_owner(team, "alice")
    assert roles(team) == {"alice": "OWNER", "bob": "MEMBER"}
    team.be(EVE, [repo(1001, REPO, admin=True)])
    team.back_to("alice")
    team.client.get("/api/repositories?refresh=true")
    assert roles(team) == {"alice": "OWNER", "bob": "MEMBER", "eve": "MEMBER"}


def test_an_organisation_that_loses_its_owner_waits_for_the_operator(
    acme: Team,
) -> None:
    acme.db.execute(delete(User).where(User.login == "alice"))
    acme.db.commit()
    acme.be(EVE, [repo(1001, REPO, admin=True)])
    assert roles(acme) == {"bob": "MEMBER", "eve": "MEMBER"}


def test_the_operator_command_refuses_a_login_that_two_members_carry(acme: Team) -> None:
    """GitHub gives an abandoned name to somebody else; PRISM learns of it at the next sign-in."""
    acme.db.execute(update(User).where(User.login == "bob").values(login="Alice"))
    acme.db.commit()
    with pytest.raises(AdminError, match="2 active members"):
        set_role(acme.db, "acme", "alice", "MEMBER")


def test_a_person_owns_the_workspace_of_their_own_account(team: Team) -> None:  # noqa: F811
    team.be(ALICE, [])
    team.github.installations = [installation(31, "alice", account_id=1)]  # Alice's GitHub ID
    team.github.installations[0]["account"]["type"] = "User"
    team.github.repos = {31: [repo(1002, "alice/app")]}  # no admin flag needed
    team.client.get("/api/repositories?refresh=true")
    items = team.client.get("/api/workspaces").json()["items"]
    assert [(w["login"], w["my_role"]) for w in items] == [("alice", "OWNER")]


def test_seeing_an_installation_without_any_repository_is_not_membership(
    team: Team,  # noqa: F811
) -> None:
    team.be(ALICE, [repo(1001, REPO, admin=True)])
    team.be(EVE, [])
    team.github.installations = [installation(11, "acme")]
    assert team.client.get("/api/workspaces?refresh=true").json()["items"] == []
    assert "eve" not in roles(team)


# --- Roles ---------------------------------------------------------------------------------------


def test_members_cannot_manage_anything(acme: Team) -> None:
    ws = workspace_id(acme)
    assert acme.client.get(f"/api/workspaces/{ws}/members").status_code == 200
    refused = [
        acme.client.get(f"/api/workspaces/{ws}/activity"),
        acme.client.get(f"/api/workspaces/{ws}/billing"),
        acme.call("PATCH", f"/api/workspaces/{ws}", json={"retention_days": 1}),
        acme.call("DELETE", f"/api/workspaces/{ws}", json={"confirm_login": "acme"}),
        member(acme, "PATCH", "bob", json={"role": "OWNER"}),
        member(acme, "DELETE", "alice"),
    ]
    assert [r.status_code for r in refused] == [403] * 6
    assert roles(acme) == {"alice": "OWNER", "bob": "MEMBER"}


def test_admins_manage_members_but_not_roles_or_owners(acme: Team) -> None:
    acme.back_to("alice")
    assert member(acme, "PATCH", "bob", json={"role": "ADMIN"}).json()["role"] == "ADMIN"
    acme.be(EVE, [repo(1001, REPO)])
    acme.back_to("bob")
    ws = workspace_id(acme)
    assert acme.call("PATCH", f"/api/workspaces/{ws}", json={"retention_days": 30}).is_success
    assert member(acme, "PATCH", "eve", json={"role": "ADMIN"}).status_code == 403
    assert member(acme, "PATCH", "bob", json={"role": "OWNER"}).status_code == 403
    assert member(acme, "DELETE", "alice").status_code == 403
    assert (
        acme.call("DELETE", f"/api/workspaces/{ws}", json={"confirm_login": "acme"}).status_code
        == 403
    )
    assert member(acme, "DELETE", "eve").status_code == 204


def test_the_last_owner_stays(acme: Team) -> None:
    acme.back_to("alice")
    assert member(acme, "PATCH", "alice", json={"role": "MEMBER"}).status_code == 409
    assert member(acme, "DELETE", "alice").status_code == 409
    assert member(acme, "PATCH", "bob", json={"role": "OWNER"}).is_success
    assert member(acme, "PATCH", "alice", json={"role": "MEMBER"}).is_success
    assert roles(acme) == {"alice": "MEMBER", "bob": "OWNER"}


def test_removed_people_lose_access_at_once_and_github_cannot_bring_them_back(
    acme: Team,
    work: Callable[..., int],  # noqa: F811
) -> None:
    audit = acme.start().json()["id"]
    work()
    assert acme.client.get(f"/api/audits/{audit}").status_code == 200
    acme.back_to("alice")
    assert member(acme, "DELETE", "bob").status_code == 204

    acme.back_to("bob")
    for path in (f"/api/audits/{audit}", f"/api/audits/{audit}/report.md"):
        assert acme.client.get(path).status_code == 404
    # GitHub still lists the repository for Bob. PRISM keeps him out anyway.
    assert acme.client.get("/api/repositories?refresh=true").json()["items"] == []
    assert acme.client.get("/api/workspaces").json()["items"] == []
    assert acme.client.get("/api/audits").json()["items"] == []
    assert acme.start().status_code == 404

    acme.back_to("alice")
    assert member(acme, "PATCH", "bob", json={"restore": True, "role": "ADMIN"}).status_code == 409
    assert member(acme, "PATCH", "bob", json={"restore": True}).json()["role"] == "MEMBER"
    acme.back_to("bob")
    assert len(acme.client.get("/api/repositories?refresh=true").json()["items"]) == 1


def test_leaving_the_github_organisation_ends_management_rights(acme: Team) -> None:
    ws = workspace_id(acme)
    acme.back_to("alice")
    acme.github.installations, acme.github.repos = [], {}
    old = utcnow() - timedelta(minutes=11)
    acme.db.execute(update(WorkspaceMember).values(confirmed_at=old))
    assert acme.client.get(f"/api/workspaces/{ws}/members").status_code == 404
    assert (
        acme.call("PATCH", f"/api/workspaces/{ws}", json={"retention_days": 1}).status_code == 404
    )


# --- Two customers -------------------------------------------------------------------------------


def test_another_customer_sees_and_changes_nothing(
    acme: Team,
    work: Callable[..., int],  # noqa: F811
) -> None:
    acme.back_to("alice")
    audit = acme.start().json()["id"]
    work()
    finding = acme.client.get(f"/api/audits/{audit}/findings").json()["items"][0]["public_id"]
    ws, repo_id = workspace_id(acme), acme.repo_id()
    alice = user_id(acme, "alice")
    before = acme.db.scalars(select(AuditLogEntry.id).order_by(AuditLogEntry.id.desc())).first()

    # Eve is an owner too, of her own workspace.
    acme.be(EVE, [repo(2001, "evil/app", admin=True)], install=99, account="evil")
    make_owner(acme, "eve", "evil")
    attempts: list[tuple[str, str, dict[str, Any] | None]] = [
        ("GET", f"/api/audits/{audit}", None),
        ("GET", f"/api/audits/{audit}/findings", None),
        ("GET", f"/api/audits/{audit}/report.json", None),
        ("GET", f"/api/audits/{audit}/report.md", None),
        ("POST", f"/api/audits/{audit}/cancel", None),
        ("DELETE", f"/api/audits/{audit}", None),
        ("PUT", f"/api/audits/{audit}/findings/{finding}/feedback", {"rating": "CORRECT"}),
        ("POST", "/api/audits", {"repository_id": repo_id, "pr_number": 7}),
        ("GET", f"/api/repositories/{repo_id}/pulls", None),
        ("GET", f"/api/repositories/{repo_id}/pulls/7", None),
        ("GET", f"/api/repositories/{repo_id}/automatic-reviews", None),
        ("PUT", f"/api/repositories/{repo_id}/automatic-reviews", {"enabled": True}),
        ("GET", f"/api/repositories/{repo_id}/export.json", None),
        ("DELETE", f"/api/repositories/{repo_id}/reviews", None),
        ("PATCH", f"/api/workspaces/{ws}", {"retention_days": 1}),
        ("DELETE", f"/api/workspaces/{ws}", {"confirm_login": "acme"}),
        ("GET", f"/api/workspaces/{ws}/members", None),
        ("PATCH", f"/api/workspaces/{ws}/members/{alice}", {"role": "MEMBER"}),
        ("DELETE", f"/api/workspaces/{ws}/members/{alice}", None),
        ("GET", f"/api/workspaces/{ws}/activity", None),
        ("GET", f"/api/workspaces/{ws}/billing", None),
        ("POST", f"/api/workspaces/{ws}/billing/checkout", {"plan": "team"}),
        ("POST", f"/api/workspaces/{ws}/billing/plan", {"plan": "team"}),
        ("POST", f"/api/workspaces/{ws}/billing/cancel", None),
        ("POST", f"/api/workspaces/{ws}/billing/resume", None),
        ("POST", f"/api/workspaces/{ws}/billing/portal", None),
    ]
    for method, path, body in attempts:
        answer = acme.call(method, path, json=body)
        assert answer.status_code == 404, (method, path)
        assert "acme" not in answer.text
    for path in ("workspaces", "repositories", "installations", "audits"):
        assert "acme" not in acme.client.get(f"/api/{path}").text
    # Her own workspace ID with a member of the other one.
    mine = workspace_id(acme, "evil")
    assert acme.call("DELETE", f"/api/workspaces/{mine}/members/{alice}").status_code == 404
    touched = acme.db.scalars(
        select(AuditLogEntry.id).where(
            AuditLogEntry.id > before, AuditLogEntry.workspace_id == uuid.UUID(ws)
        )
    ).all()
    assert touched == []


def test_every_workspace_route_is_covered_by_the_isolation_test(settings: Settings) -> None:
    """A new route for one customer's data must be added to the test above."""
    app = create_app(settings)
    paths = {
        path
        for path in app.openapi()["paths"]
        if "{workspace_id}" in path or "{audit_id}" in path or "{repo_id}" in path
    }
    assert paths == {
        "/api/audits/{audit_id}",
        "/api/audits/{audit_id}/cancel",
        "/api/audits/{audit_id}/findings",
        "/api/audits/{audit_id}/findings/{public_id}/feedback",
        "/api/audits/{audit_id}/report.json",
        "/api/audits/{audit_id}/report.md",
        "/api/repositories/{repo_id}/automatic-reviews",
        "/api/repositories/{repo_id}/export.json",
        "/api/repositories/{repo_id}/pulls",
        "/api/repositories/{repo_id}/pulls/{number}",
        "/api/repositories/{repo_id}/reviews",
        "/api/workspaces/{workspace_id}",
        "/api/workspaces/{workspace_id}/activity",
        "/api/workspaces/{workspace_id}/billing",
        "/api/workspaces/{workspace_id}/billing/cancel",
        "/api/workspaces/{workspace_id}/billing/checkout",
        "/api/workspaces/{workspace_id}/billing/plan",
        "/api/workspaces/{workspace_id}/billing/portal",
        "/api/workspaces/{workspace_id}/billing/resume",
        "/api/workspaces/{workspace_id}/members",
        "/api/workspaces/{workspace_id}/members/{user_id}",
    }


# --- Retention, activity, deletion ---------------------------------------------------------------


def test_activity_shows_this_workspace_without_addresses(acme: Team) -> None:
    acme.start()
    acme.back_to("alice")
    member(acme, "PATCH", "bob", json={"role": "ADMIN"})
    path = f"/api/workspaces/{workspace_id(acme)}/activity"
    items = acme.client.get(path).json()["items"]
    assert [(i["action"], i["actor"]) for i in items] == [
        ("member.role", "alice"),
        ("audit.create", "bob"),
        ("member.role", None),  # by the operator, who has no account
    ]
    assert items[0]["details"] == {"login": "bob", "role": "ADMIN"}
    assert items[1]["details"] == {"repository": REPO, "pr": "7"}


def test_deleting_a_workspace_needs_its_name_and_erases_only_it(
    acme: Team,
    work: Callable[..., int],  # noqa: F811
) -> None:
    acme.back_to("alice")
    acme.start()
    work()
    ws = workspace_id(acme)
    acme.be(EVE, [repo(2001, "evil/app", admin=True)], install=99, account="evil")
    acme.back_to("alice")
    path = f"/api/workspaces/{ws}"
    assert acme.call("DELETE", path, json={"confirm_login": "acm"}).status_code == 422
    assert acme.call("DELETE", path, json={"confirm_login": "ACME"}).json() == {
        "deleted_reviews": 1
    }
    db = acme.db
    db.expire_all()
    assert db.scalars(select(Workspace.login)).all() == ["evil"]
    assert db.scalars(select(Audit)).all() == []
    assert db.scalars(select(UsageRecord)).all() == []
    assert db.scalars(select(Repository.full_name)).all() == ["evil/app"]


@pytest.mark.parametrize("ends", [False, True])
def test_nobody_is_left_paying_for_deleted_data(acme: Team, ends: bool) -> None:
    acme.back_to("alice")
    ws = workspace_id(acme)
    now = utcnow()
    acme.db.add(
        Subscription(
            workspace_id=uuid.UUID(ws),
            provider="dodo",
            provider_subscription_id="sub_1",
            plan="team",
            status="ACTIVE",
            period_start=now,
            period_end=now + timedelta(days=30),
            cancel_at_period_end=ends,  # already cancelled: no further charge
            updated_at=now,
        )
    )
    acme.db.commit()
    expected = 200 if ends else 409
    body = {"confirm_login": "acme"}
    if not ends:
        # Nor may the only person who can cancel it disappear.
        assert acme.call("DELETE", "/api/me").status_code == 409
    assert acme.call("DELETE", f"/api/workspaces/{ws}", json=body).status_code == expected


# --- Sessions ------------------------------------------------------------------------------------


def test_signing_out_other_devices_keeps_this_one(acme: Team) -> None:
    first = acme.sessions["bob"]
    acme.be(BOB, [repo(1001, REPO)])
    sessions = acme.client.get("/api/me/sessions").json()["items"]
    assert sorted(s["current"] for s in sessions) == [False, True]
    assert acme.call("DELETE", "/api/me/sessions").status_code == 204
    assert acme.client.get("/api/me").status_code == 200
    acme.sessions["bob"] = first
    acme.back_to("bob")
    assert acme.client.get("/api/me").status_code == 401
    acme.back_to("alice")
    assert acme.client.get("/api/me").status_code == 200


# --- GitHub webhooks -----------------------------------------------------------------------------


@pytest.fixture
def hook(acme: Team) -> Callable[..., int]:
    from pydantic import SecretStr

    app: Any = acme.client.app
    app.state.settings = acme.settings.model_copy(
        update={"github_webhook_secret": SecretStr(SECRET)}
    )
    count = iter(range(1000))

    def send(event: str, payload: Any, *, delivery: str | None = None, secret: str = SECRET) -> int:
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        response = acme.client.post(
            "/api/webhooks/github",
            content=body,
            headers={
                "X-GitHub-Event": event,
                "X-GitHub-Delivery": delivery or f"delivery-{next(count)}",
                "X-Hub-Signature-256": github_signature(secret, body),
            },
        )
        acme.db.expire_all()
        return response.status_code

    return send


def _install(action: str, gh_id: int = 11) -> dict[str, Any]:
    return {"action": action, "installation": {"id": gh_id}}


def test_webhooks_need_the_right_signature(acme: Team, hook: Callable[..., int]) -> None:
    assert hook("installation", _install("deleted"), secret="wrong") == 401
    unsigned = acme.client.post("/api/webhooks/github", json=_install("deleted"))
    assert unsigned.status_code == 401
    assert acme.db.scalars(select(WebhookDelivery)).all() == []
    assert acme.client.get("/api/repositories").json()["items"]


def test_webhooks_are_off_without_a_secret(acme: Team) -> None:
    assert acme.client.post("/api/webhooks/github", json={}).status_code == 404
    assert acme.client.post("/api/webhooks/billing", json={}).status_code == 404


@pytest.mark.parametrize("body", [b"", b"[]", b"not json", b'{"installation": "x"}'])
def test_odd_webhooks_change_nothing(acme: Team, hook: Callable[..., int], body: bytes) -> None:
    assert hook("installation", body) in (204, 400)
    assert acme.client.get("/api/repositories").json()["items"]


def test_oversized_webhook_is_refused(
    acme: Team, hook: Callable[..., int], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("prism.api.webhooks.MAX_BODY_BYTES", 1000)
    assert hook("installation", b"x" * 1001) == 413


def test_uninstalling_ends_access_cancels_waiting_reviews_and_is_final(
    acme: Team, hook: Callable[..., int]
) -> None:
    audit = acme.start().json()["id"]
    assert hook("installation", _install("deleted"), delivery="d1") == 204
    assert acme.client.get(f"/api/audits/{audit}").status_code == 404
    row = acme.db.get(Audit, uuid.UUID(audit))
    job = acme.db.scalars(select(Job)).one()
    usage = acme.db.scalars(select(UsageRecord)).one()
    assert row is not None and row.status == "CANCELLED" and job.state == "DONE"
    assert usage.credited_at is not None
    # GitHub's list may still show it for a moment, and an older event may arrive late.
    assert hook("installation", _install("unsuspend")) == 204
    assert hook("installation", _install("deleted"), delivery="d1") == 204  # repeated
    assert hook("installation", _install("deleted"), delivery="d2") == 204  # sent twice
    assert acme.client.get("/api/repositories?refresh=true").json()["items"] == []
    log = acme.db.scalars(select(AuditLogEntry).where(AuditLogEntry.action.like("github.%"))).all()
    assert [e.action for e in log] == ["github.uninstalled"]


def test_owner_can_still_erase_everything_after_uninstalling(
    acme: Team, hook: Callable[..., int]
) -> None:
    hook("installation", _install("deleted"))
    acme.back_to("alice")
    acme.github.installations, acme.github.repos = [], {}
    (ws,) = acme.client.get("/api/workspaces").json()["items"]
    assert (ws["connected"], ws["my_role"]) == (False, "OWNER")
    path, body = f"/api/workspaces/{ws['id']}", {"confirm_login": "acme"}
    acme.back_to("bob")
    assert acme.call("DELETE", path, json=body).status_code == 403
    acme.back_to("alice")
    assert acme.call("DELETE", path, json=body).status_code == 200


def test_reinstalling_continues_the_same_workspace(acme: Team, hook: Callable[..., int]) -> None:
    ws = workspace_id(acme)
    hook("installation", _install("deleted"))
    acme.github.installations = [installation(12, "acme", account_id=9011)]
    acme.github.repos = {12: [repo(1001, REPO)]}
    assert acme.client.get("/api/repositories?refresh=true").json()["items"]
    (found,) = acme.client.get("/api/workspaces").json()["items"]
    assert (found["id"], found["connected"]) == (ws, True)
    # The abandoned installation goes after a month. The repository moved, so it stays.
    acme.db.execute(
        update(Installation)
        .where(Installation.github_installation_id == 11)
        .values(removed_at=utcnow() - timedelta(days=31))
    )
    assert purge_expired(acme.db, utcnow())["installations"] == 1
    assert acme.db.scalars(select(Repository.full_name)).all() == [REPO]


def test_suspension_and_return_follow_github(acme: Team, hook: Callable[..., int]) -> None:
    hook("installation", _install("suspend"))
    assert acme.start().status_code == 404
    hook("installation", _install("unsuspend"))  # on its own this gives nothing back
    acme.github.installations = [installation(11, "acme", suspended=True)]
    assert acme.start().status_code == 404
    acme.github.installations = [installation(11, "acme")]
    acme.client.get("/api/repositories?refresh=true")
    assert acme.start().status_code == 202


@pytest.mark.parametrize(
    ("event", "payload"),
    [
        ("installation_repositories", _install("removed")),
        ("repository", {"action": "privatized", "repository": {"id": 1001}}),
        ("repository", {"action": "transferred", "repository": {"id": 1001}}),
    ],
)
def test_repository_changes_make_prism_ask_github_again(
    acme: Team, hook: Callable[..., int], event: str, payload: dict[str, Any]
) -> None:
    acme.github.repos = {11: []}  # GitHub took it away; PRISM's answer is still cached
    assert len(acme.client.get("/api/repositories").json()["items"]) == 1
    assert hook(event, payload) == 204
    assert acme.client.get("/api/repositories").json()["items"] == []


def test_revoking_authorization_signs_the_person_out(acme: Team, hook: Callable[..., int]) -> None:
    assert hook("github_app_authorization", {"action": "revoked", "sender": {"id": 2}}) == 204
    assert acme.client.get("/api/me").status_code == 401
    left = acme.db.scalars(select(GitHubUserToken.user_id)).all()
    assert [str(u) for u in left] == [user_id(acme, "alice")]
    assert len(acme.db.scalars(select(UserSession)).all()) == 1


# --- The hourly check that replaces lost webhooks ------------------------------------------------


def _check(team: Team) -> int:  # noqa: F811
    with httpx.Client(transport=httpx.MockTransport(team.github.handler)) as http:
        changes = check_installations(team.db, team.settings, http)
    team.db.expire_all()
    return changes


def test_hourly_check_notices_what_a_lost_webhook_would_have_said(acme: Team) -> None:
    acme.github.app_installations = {11: False}
    assert _check(acme) == 0
    acme.github.app_installations = {11: True}
    assert _check(acme) == 1
    assert acme.db.scalars(select(Installation)).one().suspended_at is not None
    acme.github.app_installations = {}
    assert _check(acme) == 1
    assert acme.db.scalars(select(Installation)).one().removed_at is not None


def test_a_github_fault_never_looks_like_an_uninstall(acme: Team, db: Session) -> None:
    from prism.github.rest import GitHubApiError

    for status in (401, 403, 500):
        acme.github.overrides["/app/installations/11"] = httpx.Response(status)
        with pytest.raises(GitHubApiError):
            _check(acme)
    assert db.scalars(select(Installation)).one().removed_at is None


def test_a_passing_github_fault_is_tried_again(github: FakeGitHub) -> None:
    from pydantic import SecretStr

    from prism.github.rest import GitHubApiError, GitHubRestClient

    def client(*answers: httpx.Response | Exception) -> GitHubRestClient:
        waiting = iter(answers)

        def handler(request: httpx.Request) -> httpx.Response:
            calls.append(request)
            answer = next(waiting)
            if isinstance(answer, Exception):
                raise answer
            return answer

        http = httpx.Client(transport=httpx.MockTransport(handler))
        return GitHubRestClient(
            http, api_url="https://api.github.com", api_version="1", token=SecretStr("t")
        )

    good = httpx.Response(200, json={"id": 5, "suspended_at": None})
    calls: list[httpx.Request] = []
    flaky = client(httpx.Response(502), httpx.ConnectError("x"), good)
    assert flaky.get_app_installation(5) is None
    for final in (httpx.Response(404), httpx.ReadTimeout("x"), httpx.Response(403)):
        calls.clear()
        with pytest.raises(GitHubApiError):
            client(final, good).get_app_installation(5)
        assert len(calls) == 1
