"""Reviews that start by themselves when a pull request changes.

GitHub and the scanners are simulated; Postgres is real. Requests run as the API's limited role
and the queueing as the worker's, as in production.
"""

# ruff: noqa: F811  (fixtures are imported, then named as arguments)

import threading
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import httpx
import pytest
from github_fake import SHA_A, SHA_B, FakeGitHub, pull, repo
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session, sessionmaker
from test_github_reviews import (  # noqa: F401  (fixtures)
    ALICE,
    BOB,
    EVE,
    HEAD,
    REPO,
    Team,
    auth_settings,
    factory,
    key_file,
    scanner,
    team,
    work,
)
from test_queue_fairness import Committed, committed  # noqa: F401
from test_workspaces import acme, hook, make_owner, user_id, workspace_id  # noqa: F401  (fixtures)

from prism.automatic import note_pull_update
from prism.core.config import Settings
from prism.db.access import act_as_nobody, act_as_user
from prism.db.models import (
    Audit,
    AuditLogEntry,
    Installation,
    Job,
    PullUpdate,
    Repository,
    Subscription,
    UsageRecord,
    Workspace,
)
from prism.reviews import delete_reviews
from prism.worker import automatic
from prism.worker.maintenance import purge_expired, repeat_missed_events

SHA_C = "c" * 40
TOKEN = "/app/installations/11/access_tokens"
Hook = Callable[..., int]
Work = Callable[..., int]


def changed(action: str = "opened", number: Any = 7, **extra: Any) -> dict[str, Any]:
    return {
        "action": action,
        "number": number,
        "installation": {"id": 11},
        "repository": {"id": 1001},
        "pull_request": {"draft": False},
        **extra,
    }


def setting(team: Team, repo_id: str | None = None) -> str:
    return f"/api/repositories/{repo_id or team.repo_id()}/automatic-reviews"


def switch(team: Team, on: bool = True, repo_id: str | None = None) -> httpx.Response:
    response: httpx.Response = team.call("PUT", setting(team, repo_id), json={"enabled": on})
    return response


@pytest.fixture
def auto(acme: Team) -> Team:
    """Alice, the owner, switched automatic reviews on."""
    acme.back_to("alice")
    assert switch(acme).json() == {"enabled": True, "can_change": True, "skipped": []}
    return acme


def pass_time(db: Session) -> None:
    """As if the short wait after a push were over."""
    db.execute(
        update(PullUpdate)
        .where(PullUpdate.due_at.is_not(None))
        .values(due_at=automatic.utcnow() - timedelta(seconds=1))
    )
    db.commit()
    db.expire_all()


def push(team: Team, sha: str, number: int = 7) -> None:
    team.github.commits[sha] = dict(HEAD)
    team.github.pull_details[(REPO, number)]["head"]["sha"] = sha


def reviews(db: Session) -> list[tuple[str, str]]:
    db.expire_all()
    rows = db.scalars(select(Audit).order_by(Audit.id)).all()
    return [(a.head_sha, a.status) for a in rows]


def outcome(db: Session, number: int = 7) -> str | None:
    db.expire_all()
    return db.scalar(select(PullUpdate.outcome).where(PullUpdate.pr_number == number))


# --- From the event to the report ----------------------------------------------------------------


def test_an_opened_pull_request_is_reviewed_without_anyone_asking(
    auto: Team,
    hook: Hook,
    work: Work,
) -> None:
    assert hook("pull_request", changed()) == 204
    assert work() == 0  # not yet: another push may follow
    assert reviews(auto.db) == []
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_A, "COMPLETED")]
    (seen,) = auto.client.get("/api/audits").json()["items"]
    assert (seen["automatic"], seen["requested_by_me"]) == (True, False)
    assert outcome(auto.db) == "queued"
    assert auto.client.get(setting(auto)).json() == {
        "enabled": True,
        "can_change": True,
        "skipped": [],
    }
    assert auto.db.scalar(select(func.count()).select_from(UsageRecord)) == 1
    assert auto.db.scalar(select(Workspace.usage_count)) == 1
    entry = auto.db.scalars(
        select(AuditLogEntry).where(AuditLogEntry.action == "audit.create")
    ).one()
    assert entry.actor_user_id is None and entry.details["automatic"] is True


def test_the_api_needs_no_private_key_for_it(auto: Team, hook: Hook, work: Work) -> None:
    app: Any = auto.client.app
    app.state.settings = app.state.settings.model_copy(
        update={"github_app_private_key_file": None, "github_app_key_on_worker": True}
    )
    before = len(auto.github.requests)
    assert hook("pull_request", changed()) == 204
    assert len(auto.github.requests) == before  # the API asked GitHub nothing
    pass_time(auto.db)
    assert work() == 1


def test_the_worker_asks_with_a_read_only_token_for_one_repository(
    auto: Team,
    hook: Hook,
    work: Work,
) -> None:
    hook("pull_request", changed())
    pass_time(auto.db)
    ended = auto.github.installation_tokens_ended
    work()
    minted = [r for r in auto.github.requests if r.url.path.endswith("/access_tokens")]
    assert len(minted) == 2  # one to look, one to review
    assert all(b'"repository_ids":[1001]' in r.content.replace(b" ", b"") for r in minted)
    assert all(b"write" not in r.content for r in minted)
    assert auto.github.installation_tokens_ended == ended + 2


@pytest.mark.parametrize("action", ["opened", "synchronize", "reopened", "ready_for_review"])
def test_the_four_events_that_count(auto: Team, hook: Hook, action: str) -> None:
    assert hook("pull_request", changed(action)) == 204
    assert auto.db.scalar(select(func.count()).select_from(PullUpdate)) == 1


@pytest.mark.parametrize(
    "payload",
    [
        changed("closed"),
        changed("edited"),
        changed("labeled"),
        changed(pull_request={"draft": True}),
        changed(number=0),
        changed(number=2**31),
        changed(number="7"),
        changed(repository={"id": 4040}),
        changed(installation={"id": 99}),
        {"action": "opened"},
    ],
)
def test_other_events_are_ignored(auto: Team, hook: Hook, payload: dict[str, Any]) -> None:
    assert hook("pull_request", payload) == 204
    assert auto.db.scalar(select(func.count()).select_from(PullUpdate)) == 0


# --- Forged, repeated and bunched events ---------------------------------------------------------


def test_a_forged_event_starts_nothing(auto: Team, hook: Hook) -> None:
    assert hook("pull_request", changed(), secret="wrong") == 401
    assert auto.db.scalar(select(func.count()).select_from(PullUpdate)) == 0


def test_a_repeated_event_starts_nothing_new(auto: Team, hook: Hook, work: Work) -> None:
    assert hook("pull_request", changed(), delivery="d1") == 204
    pass_time(auto.db)
    assert work() == 1
    assert hook("pull_request", changed(), delivery="d1") == 204
    assert auto.db.scalar(select(PullUpdate.due_at)) is None


def test_a_replay_under_a_new_delivery_id_reviews_and_charges_nothing_twice(
    auto: Team, hook: Hook, work: Work
) -> None:
    """The signature covers the body only, so whoever holds an old one can change the ID."""
    for delivery in ("d1", "d2", "d3"):
        assert hook("pull_request", changed(), delivery=delivery) == 204
        pass_time(auto.db)
        work()
    assert reviews(auto.db) == [(SHA_A, "COMPLETED")]
    assert auto.db.scalar(select(func.count()).select_from(UsageRecord)) == 1


def test_a_renamed_repository_is_still_reviewed(auto: Team, hook: Hook, work: Work) -> None:
    """Nobody has opened PRISM since, so it knows the old name only."""
    auto.github.pull_details[(REPO, 7)]["base"]["repo"] = {"id": 1001}
    auto.github.renamed = {REPO: 1001}
    hook("pull_request", changed())
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_A, "COMPLETED")]


def test_the_same_commit_is_not_reviewed_twice(auto: Team, hook: Hook, work: Work) -> None:
    for _ in range(2):  # closed and reopened, for example
        hook("pull_request", changed("reopened"))
        pass_time(auto.db)
        work()
    assert reviews(auto.db) == [(SHA_A, "COMPLETED")]
    assert outcome(auto.db) == "already-reviewed"
    assert auto.client.get(setting(auto)).json()["skipped"] == []


def test_a_person_who_was_faster_is_not_doubled(auto: Team, hook: Hook, work: Work) -> None:
    hook("pull_request", changed())
    assert auto.start().status_code == 202
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_A, "COMPLETED")]


def test_pushes_in_a_row_become_one_review_of_the_last(
    auto: Team,
    hook: Hook,
    work: Work,
) -> None:
    hook("pull_request", changed())
    push(auto, SHA_C)
    hook("pull_request", changed("synchronize"))
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_C, "COMPLETED")]


def test_steady_pushes_cannot_put_a_review_off_forever(auto: Team, hook: Hook) -> None:
    hook("pull_request", changed())
    long_ago = automatic.utcnow() - timedelta(minutes=9)
    auto.db.execute(update(PullUpdate).values(waiting_since=long_ago))
    auto.db.commit()
    hook("pull_request", changed("synchronize"))
    row = auto.db.scalars(select(PullUpdate)).one()
    assert row.waiting_since == long_ago
    assert row.due_at == long_ago + timedelta(minutes=10)


def test_a_push_while_github_answers_wins(
    auto: Team,
    hook: Hook,
    work: Work,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The answer about the older commit is thrown away; the newer push keeps its own turn."""
    real = automatic._ask_github

    def slow(*args: Any) -> Any:
        found = real(*args)
        later = automatic.utcnow() + timedelta(minutes=2)
        auto.db.execute(update(PullUpdate).values(due_at=later))
        return found

    hook("pull_request", changed())
    pass_time(auto.db)
    monkeypatch.setattr(automatic, "_ask_github", slow)
    assert work() == 0
    assert reviews(auto.db) == []
    assert auto.db.scalar(select(PullUpdate.due_at)) is not None


# --- A newer commit replaces an older one that has not begun -------------------------------------


def queue_only(team: Team, monkeypatch: pytest.MonkeyPatch, work: Work) -> None:
    """Let the worker queue reviews without starting any."""
    with monkeypatch.context() as patch:
        patch.setattr("prism.worker.main.claim_job", lambda *_: None)
        work()


def test_a_newer_push_replaces_a_waiting_review_and_returns_its_allowance(
    auto: Team,
    hook: Hook,
    work: Work,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # One review a day and one a month: the newer commit must still fit in.
    auto.db.execute(update(Workspace).values(daily_review_limit=1, monthly_review_limit=1))
    auto.db.commit()
    hook("pull_request", changed())
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]
    push(auto, SHA_C)
    hook("pull_request", changed("synchronize"))
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_A, "CANCELLED"), (SHA_C, "COMPLETED")]
    assert auto.db.scalar(select(Workspace.usage_count)) == 1
    counted = select(func.count()).select_from(UsageRecord).where(UsageRecord.credited_at.is_(None))
    assert auto.db.scalar(counted) == 1


@pytest.mark.parametrize(
    ("action", "state", "reason"),
    [
        ("closed", {"state": "closed"}, "closed"),
        ("converted_to_draft", {"draft": True}, "draft"),
    ],
)
def test_a_waiting_review_ends_with_its_pull_request_and_can_come_back(
    auto: Team,
    hook: Hook,
    work: Work,
    monkeypatch: pytest.MonkeyPatch,
    action: str,
    state: dict[str, Any],
    reason: str,
) -> None:
    hook("pull_request", changed())
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]
    before = dict(auto.github.pull_details[(REPO, 7)])
    auto.github.pull_details[(REPO, 7)] |= state
    assert hook("pull_request", changed(action, pull_request={"draft": reason == "draft"})) == 204
    assert work() == 0  # at once: the review could begin at any moment
    assert reviews(auto.db) == [(SHA_A, "CANCELLED")]
    assert outcome(auto.db) == reason
    assert auto.db.scalar(select(Workspace.usage_count)) == 0
    assert auto.db.scalar(select(UsageRecord.credited_at)) is not None
    assert "before its review began" in (auto.db.scalar(select(Audit.failure_reason)) or "")
    # Reopened, or ready again: the same commit now gets its review.
    auto.github.pull_details[(REPO, 7)] = before
    hook("pull_request", changed("reopened" if reason == "closed" else "ready_for_review"))
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_A, "CANCELLED"), (SHA_A, "COMPLETED")]


def test_a_closing_event_that_github_does_not_confirm_cancels_nothing(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Late or repeated: the pull request is open again by now."""
    hook("pull_request", changed())
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    hook("pull_request", changed("closed"))
    queue_only(auto, monkeypatch, work)
    assert outcome(auto.db) == "already-reviewed"
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]


@pytest.mark.parametrize("other", [{"installation": {"id": 22}}, {"repository": {"id": 1002}}])
def test_closing_concerns_only_that_repository_and_installation(
    auto: Team,
    hook: Hook,
    work: Work,
    monkeypatch: pytest.MonkeyPatch,
    other: dict[str, Any],
) -> None:
    hook("pull_request", changed())
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    auto.github.pull_details[(REPO, 7)]["state"] = "closed"
    hook("pull_request", changed("closed", **other))
    assert auto.db.scalar(select(PullUpdate.due_at)) is None
    queue_only(auto, monkeypatch, work)
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]


def test_a_review_a_person_started_outlives_the_pull_request(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert auto.start().status_code == 202
    auto.github.pull_details[(REPO, 7)]["state"] = "closed"
    hook("pull_request", changed("closed"))
    queue_only(auto, monkeypatch, work)
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]


@pytest.mark.parametrize("reason", ["review-limit", "plan-limit", "payment-overdue"])
def test_the_older_review_stays_when_the_newer_commit_may_not_have_one(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch, reason: str
) -> None:
    """Otherwise neither commit would be reviewed."""
    hook("pull_request", changed())
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    now = automatic.utcnow()
    if reason == "review-limit":
        # It was queued yesterday, and others have used up today's.
        auto.db.execute(update(Audit).values(created_at=now - timedelta(days=1)))
        auto.db.execute(update(Workspace).values(daily_review_limit=1, usage_count=1))
    elif reason == "plan-limit":  # lowered by the operator in the meantime
        auto.db.execute(update(Workspace).values(monthly_review_limit=0))
    else:
        auto.db.add(overdue(auto))
    auto.db.commit()
    used = auto.db.scalar(select(Workspace.usage_count))
    push(auto, SHA_C)
    hook("pull_request", changed("synchronize"))
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    assert outcome(auto.db) == reason
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]
    assert auto.db.scalars(select(Job.state)).all() == ["READY"]
    assert auto.db.scalar(select(UsageRecord.credited_at)) is None
    assert auto.db.scalar(select(Workspace.usage_count)) == used


def test_replacing_a_review_waits_for_nobody_who_deletes_or_cancels_it() -> None:
    """Without a database: what is asked of it. The next test shows what that is for."""
    asked: list[str] = []

    class Capture:
        def execute(self, statement: Any) -> Any:
            asked.append(str(statement.compile(dialect=postgresql.dialect())))
            return SimpleNamespace(all=list)

    newer = cast(Any, SimpleNamespace(number=7, head_sha=SHA_C))
    automatic._cancel_outdated(cast(Session, Capture()), uuid.uuid4(), newer, automatic.utcnow())
    assert asked[0].rstrip().endswith("FOR UPDATE OF jobs, audits SKIP LOCKED")


def test_replacing_a_review_that_is_being_deleted_is_no_deadlock(committed: Committed) -> None:
    """Deleting locks the review, then its job. Two connections, so it needs real Postgres."""
    queue = committed.queue
    repository = queue.customer("a")
    job = queue.add("older", repository)
    queue.db.execute(update(Audit).values(automatic=True))
    queue.db.commit()
    audit = queue.db.get_one(Audit, job.audit_id)
    newer = cast(Any, SimpleNamespace(number=audit.pr_number, head_sha=SHA_C))
    with Session(committed.engine) as deleting, Session(committed.engine) as worker:
        # The first thing the deletion does; it goes on to the job below.
        deleting.scalars(select(Audit.id).where(Audit.id == audit.id).with_for_update()).one()
        worker.execute(text("SET LOCAL lock_timeout = '2s'"))
        now = automatic.utcnow()
        assert automatic._cancel_outdated(worker, repository.id, newer, now) == 0
        worker.commit()  # waited for nothing
        deleting.execute(delete(Audit).where(Audit.id == audit.id))
        deleting.commit()
    queue.db.rollback()
    assert queue.db.scalar(select(func.count()).select_from(Job)) == 0


def test_deleting_a_review_waits_for_the_worker_that_writes_it(committed: Committed) -> None:
    """Both lock the job first, so neither can hold what the other needs. Needs real Postgres."""
    queue = committed.queue
    job = queue.add("busy", queue.customer("a"))
    queue.db.commit()
    audit_id, job_id = job.audit_id, job.id
    started = threading.Event()

    def remove() -> int:
        with Session(committed.engine) as session:
            started.set()
            count = delete_reviews(session, Audit.id == audit_id)
            session.commit()
            return count

    with Session(committed.engine) as worker, ThreadPoolExecutor(1) as pool:
        worker.scalars(select(Job.id).where(Job.id == job_id).with_for_update()).one()
        removing = pool.submit(remove)
        assert started.wait(10)
        with pytest.raises(TimeoutError):
            removing.result(timeout=0.5)
        # The review itself is still free for the worker. A deadlock would end one of the two.
        worker.execute(update(Audit).where(Audit.id == audit_id).values(status="COMPLETED"))
        worker.commit()
        assert removing.result(timeout=10) == 1
    queue.db.rollback()
    assert queue.db.scalar(select(func.count()).select_from(Job)) == 0


def cancel(team: Team) -> None:
    (seen,) = team.client.get("/api/audits").json()["items"]
    assert team.call("POST", f"/api/audits/{seen['id']}/cancel").status_code == 200


def test_a_cancelled_review_is_not_started_again_by_an_event(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch
) -> None:
    hook("pull_request", changed(), delivery="d1")
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    cancel(auto)
    # The same event again, one that was missed and now arrives, and a reopened pull request.
    for action, delivery in (("opened", "d1"), ("synchronize", "d2"), ("reopened", "d3")):
        assert hook("pull_request", changed(action), delivery=delivery) == 204
        pass_time(auto.db)
        assert work() == 0
    assert reviews(auto.db) == [(SHA_A, "CANCELLED")]
    assert auto.db.scalar(select(func.count()).select_from(UsageRecord)) == 1
    assert auto.db.scalar(select(UsageRecord.credited_at)) is not None  # nothing to pay
    assert auto.client.get(setting(auto)).json()["skipped"] == []
    # A new commit is a new question.
    push(auto, SHA_C)
    hook("pull_request", changed("synchronize"), delivery="d4")
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_A, "CANCELLED"), (SHA_C, "COMPLETED")]
    counted = select(func.count()).select_from(UsageRecord).where(UsageRecord.credited_at.is_(None))
    assert auto.db.scalar(counted) == 1


def test_a_person_may_start_a_cancelled_review_again(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch
) -> None:
    hook("pull_request", changed())
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    cancel(auto)
    assert auto.start().status_code == 202
    assert work() == 1
    assert reviews(auto.db) == [(SHA_A, "CANCELLED"), (SHA_A, "COMPLETED")]


def test_a_commit_prism_itself_replaced_is_reviewed_when_it_comes_back(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A push that is taken back by force. Nobody decided against the first commit."""
    hook("pull_request", changed())
    pass_time(auto.db)
    queue_only(auto, monkeypatch, work)
    for sha in (SHA_C, SHA_A):
        push(auto, sha)
        hook("pull_request", changed("synchronize"))
        pass_time(auto.db)
        queue_only(auto, monkeypatch, work)
    assert reviews(auto.db) == [(SHA_A, "CANCELLED"), (SHA_C, "CANCELLED"), (SHA_A, "QUEUED")]


def test_a_review_a_person_started_is_never_replaced(
    auto: Team,
    hook: Hook,
    work: Work,
) -> None:
    assert auto.start().status_code == 202
    push(auto, SHA_C)
    hook("pull_request", changed("synchronize"))
    pass_time(auto.db)
    assert work() == 2
    assert reviews(auto.db) == [(SHA_A, "COMPLETED"), (SHA_C, "COMPLETED")]


# --- When no review may start --------------------------------------------------------------------


def test_it_is_off_until_someone_switches_it_on(acme: Team, hook: Hook) -> None:
    assert acme.client.get(setting(acme)).json()["enabled"] is False
    assert hook("pull_request", changed()) == 204
    assert acme.db.scalar(select(func.count()).select_from(PullUpdate)) == 0


@pytest.mark.parametrize("when", ["before the event", "while it waits"])
@pytest.mark.parametrize(
    "change",
    [
        update(Repository).values(auto_review_workspace_id=None),
        update(Workspace).values(status="PENDING"),
        update(Workspace).values(status="SUSPENDED"),
        update(Installation).values(suspended_at=func.now()),
        update(Installation).values(removed_at=func.now()),
    ],
    ids=["switched off", "not activated", "workspace suspended", "app suspended", "uninstalled"],
)
def test_nothing_starts_where_it_must_not(
    auto: Team,
    hook: Hook,
    work: Work,
    change: Any,
    when: str,
) -> None:
    if when == "while it waits":
        hook("pull_request", changed())
    auto.db.execute(change)
    auto.db.commit()
    if when == "before the event":
        hook("pull_request", changed())
    pass_time(auto.db)
    before = len(auto.github.requests)
    assert work() == 0
    assert reviews(auto.db) == [] and len(auto.github.requests) == before


def test_the_setting_does_not_follow_a_repository_to_another_customer(
    auto: Team,
    hook: Hook,
    work: Work,
) -> None:
    auto.be(EVE, [repo(2001, "evil/corp", admin=True)], install=22, account="evil")
    make_owner(auto, "eve", "evil")
    auto.be(EVE, [repo(1001, "evil/app", admin=True)], install=22, account="evil")
    assert auto.client.get(setting(auto, auto.repo_id("evil/app"))).json()["enabled"] is False
    assert hook("pull_request", changed(installation={"id": 22})) == 204
    assert auto.db.scalar(select(func.count()).select_from(PullUpdate)) == 0


@pytest.mark.parametrize(
    ("detail", "reason"),
    [
        ({"state": "closed"}, "closed"),
        ({"draft": True}, "draft"),
        ({"changed_files": 301}, "too-large"),
        ({"base": {"sha": SHA_B, "ref": "main", "repo": {"id": 5}}}, "not-readable"),
    ],
)
def test_what_github_says_now_decides_and_the_reason_is_shown(
    auto: Team,
    hook: Hook,
    work: Work,
    detail: dict[str, Any],
    reason: str,
) -> None:
    hook("pull_request", changed())
    auto.github.pull_details[(REPO, 7)] |= detail
    pass_time(auto.db)
    assert work() == 0
    assert reviews(auto.db) == []
    (skipped,) = auto.client.get(setting(auto)).json()["skipped"]
    assert (skipped["pr_number"], skipped["reason"]) == (7, reason)


def test_a_repository_taken_away_is_not_read(auto: Team, hook: Hook, work: Work) -> None:
    hook("pull_request", changed())
    auto.github.overrides[f"/repos/{REPO}/pulls/7"] = httpx.Response(404)
    pass_time(auto.db)
    assert work() == 0
    assert outcome(auto.db) == "not-readable"


# --- Limits --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("limit", "reason"),
    [({"daily_review_limit": 2}, "review-limit"), ({"monthly_review_limit": 2}, "plan-limit")],
)
def test_limits_hold_when_many_events_arrive_together(
    auto: Team,
    hook: Hook,
    work: Work,
    limit: dict[str, int],
    reason: str,
) -> None:
    auto.db.execute(update(Workspace).values(**limit))
    auto.db.commit()
    detail = auto.github.pull_details[(REPO, 7)]
    for number in range(1, 6):
        auto.github.pull_details[(REPO, number)] = {**detail, "number": number}
        assert hook("pull_request", changed(number=number)) == 204
    pass_time(auto.db)
    assert work() == 2
    assert len(reviews(auto.db)) == 2
    skipped = auto.client.get(setting(auto)).json()["skipped"]
    assert [s["reason"] for s in skipped] == [reason] * 3


def overdue(team: Team) -> Subscription:
    now = automatic.utcnow()
    return Subscription(
        workspace_id=uuid.UUID(workspace_id(team)),
        provider="dodo",
        plan="team",
        status="PAST_DUE",
        period_start=now - timedelta(days=20),
        period_end=now + timedelta(days=10),
        past_due_since=now - timedelta(days=8),
        updated_at=now,
    )


def test_an_unpaid_plan_starts_nothing(auto: Team, hook: Hook, work: Work) -> None:
    auto.db.add(overdue(auto))
    auto.db.commit()
    hook("pull_request", changed())
    pass_time(auto.db)
    assert work() == 0
    assert outcome(auto.db) == "payment-overdue"


# --- Several customers ---------------------------------------------------------------------------


def test_one_customers_burst_does_not_hold_up_another(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(automatic, "MAX_PER_ROUND", 2)  # far fewer than are waiting
    detail = auto.github.pull_details[(REPO, 7)]
    for number in range(1, 9):
        auto.github.pull_details[(REPO, number)] = {**detail, "number": number}
        hook("pull_request", changed(number=number))
    auto.be(EVE, [repo(2001, "evil/corp", admin=True)], install=22, account="evil")
    make_owner(auto, "eve", "evil")
    auto.github.pull_details[("evil/corp", 1)] = {**detail, "number": 1}
    assert switch(auto, repo_id=auto.repo_id("evil/corp")).status_code == 200
    theirs = changed(number=1, installation={"id": 22}, repository={"id": 2001})
    hook("pull_request", theirs)  # last of all
    pass_time(auto.db)
    order: list[str] = []

    def watch(settings: Any) -> Any:
        running = select(Audit.repository).where(Audit.status == "RUNNING")
        order.append(str(auto.db.scalar(running)))
        return scanner(settings)

    assert work(watch) == 9
    assert "evil/corp" in order[:2]


def test_customers_see_only_their_own_skipped_reviews(
    auto: Team,
    hook: Hook,
    work: Work,
) -> None:
    hook("pull_request", changed())
    auto.github.pull_details[(REPO, 7)]["draft"] = True
    pass_time(auto.db)
    work()
    ours = setting(auto)
    auto.be(EVE, [repo(2001, "evil/corp", admin=True)], install=22, account="evil")
    assert auto.client.get(ours).status_code == 404
    assert auto.call("PUT", ours, json={"enabled": False}).status_code == 404
    # What the database itself lets through, with no filter in the query.
    eve, alice = (uuid.UUID(user_id(auto, login)) for login in ("eve", "alice"))
    everything = select(func.count()).select_from(PullUpdate)
    auto.db.execute(text("SET LOCAL ROLE prism_api"))
    for person, count in ((eve, 0), (alice, 1)):
        act_as_user(auto.db, person)
        assert auto.db.scalar(everything) == count
    act_as_nobody(auto.db)
    assert auto.db.scalar(everything) == 0
    auto.db.execute(text("RESET ROLE"))
    assert auto.db.scalar(select(func.count()).select_from(PullUpdate)) == 1


# --- Who may switch it ---------------------------------------------------------------------------


def test_members_may_look_but_only_owners_and_admins_may_switch(acme: Team) -> None:
    acme.back_to("bob")
    assert acme.client.get(setting(acme)).status_code == 200
    assert switch(acme).status_code == 403
    assert acme.client.put(setting(acme), json={"enabled": True}).status_code == 403  # no token
    assert acme.db.scalar(select(Repository.auto_review_workspace_id)) is None
    acme.back_to("alice")
    assert switch(acme).json()["enabled"] is True
    assert switch(acme).status_code == 200  # again: nothing new to record
    assert switch(acme, on=False).json()["enabled"] is False
    log = acme.db.scalars(
        select(AuditLogEntry)
        .where(AuditLogEntry.action == "repository.automatic_reviews")
        .order_by(AuditLogEntry.id)
    ).all()
    assert [e.details["status"] for e in log] == ["on", "off"]


@pytest.mark.parametrize("body", [{}, {"enabled": "yes"}, {"enabled": None}, {"enabled": 1}])
def test_the_setting_is_either_on_or_off(acme: Team, body: dict[str, Any]) -> None:
    acme.back_to("alice")
    assert acme.call("PUT", setting(acme), json=body).status_code == 422


# --- When GitHub or PRISM has a problem ----------------------------------------------------------


def test_an_unreachable_github_is_asked_again(auto: Team, hook: Hook, work: Work) -> None:
    path = f"/repos/{REPO}/pulls/7"
    hook("pull_request", changed())
    auto.github.overrides[path] = httpx.Response(503)
    pass_time(auto.db)
    assert work() == 0
    row = auto.db.scalars(select(PullUpdate)).one()
    assert row.attempts == 0 and row.due_at is not None and row.due_at > automatic.utcnow()
    del auto.github.overrides[path]
    pass_time(auto.db)
    assert work() == 1


def test_it_gives_up_after_a_few_tries_and_says_so(auto: Team, hook: Hook, work: Work) -> None:
    hook("pull_request", changed())
    # An answer, but one that PRISM does not understand.
    auto.github.overrides[TOKEN] = httpx.Response(201, text="<html>")
    for _ in range(automatic.MAX_ATTEMPTS):
        assert outcome(auto.db) is None
        pass_time(auto.db)
        assert work() == 0
    assert outcome(auto.db) == "github-error"
    (skipped,) = auto.client.get(setting(auto)).json()["skipped"]
    assert (skipped["pr_number"], skipped["reason"]) == (7, "github-error")


class Clock:
    def __init__(self) -> None:
        self.now = datetime.now(UTC)

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    monkeypatch.setattr(automatic, "utcnow", clock)
    return clock


def tries(team: Team) -> int:
    return sum(r.url.path == TOKEN for r in team.github.requests)


def let_pass(team: Team, clock: Clock, work: Work, time: timedelta, step: timedelta) -> int:
    """The worker looks every ``step``. Returns how many reviews it did."""
    done, end = 0, clock.now + time
    while clock.now < end:
        clock.now += step
        done += work()
    team.db.expire_all()
    return done


# GitHub is away, or refuses PRISM's key. Neither is the pull request's fault.
AWAY = pytest.mark.parametrize("status", [503, 401])


@AWAY
@pytest.mark.parametrize("hours", [0.5, 7, 48])
def test_an_outage_loses_no_review(
    auto: Team, hook: Hook, work: Work, clock: Clock, hours: float, status: int
) -> None:
    hook("pull_request", changed())
    auto.github.overrides[TOKEN] = httpx.Response(status)
    step = timedelta(minutes=1 if hours < 1 else 5)
    assert let_pass(auto, clock, work, timedelta(hours=hours), step) == 0
    assert outcome(auto.db) == "unreachable"
    assert auto.client.get(setting(auto)).json()["skipped"] == []  # it still waits
    push(auto, SHA_C)  # its event is lost, too
    del auto.github.overrides[TOKEN]
    assert let_pass(auto, clock, work, timedelta(minutes=20), step) == 1
    assert reviews(auto.db) == [(SHA_C, "COMPLETED")]
    assert auto.db.scalar(select(func.count()).select_from(UsageRecord)) == 1


@AWAY
def test_an_outage_is_asked_about_less_and_less_and_not_forever(
    auto: Team, hook: Hook, work: Work, clock: Clock, status: int
) -> None:
    hook("pull_request", changed())
    auto.github.overrides[TOKEN] = httpx.Response(status)
    before = tries(auto)
    let_pass(auto, clock, work, timedelta(hours=1), timedelta(seconds=30))
    first_hour = tries(auto) - before
    assert 5 <= first_hour <= 10
    let_pass(auto, clock, work, timedelta(hours=4), timedelta(minutes=1))
    assert tries(auto) - before - first_hour <= 4 * 4
    row = auto.db.scalars(select(PullUpdate)).one()
    row.waiting_since = clock.now - timedelta(days=3, minutes=1)
    auto.db.commit()
    let_pass(auto, clock, work, timedelta(minutes=16), timedelta(minutes=4))
    assert outcome(auto.db) == "github-error" and row.due_at is None
    ended = tries(auto)
    let_pass(auto, clock, work, timedelta(hours=1), timedelta(minutes=10))
    assert tries(auto) == ended
    # A new push gets the full time again.
    del auto.github.overrides[TOKEN]
    note(auto, clock)
    assert let_pass(auto, clock, work, timedelta(minutes=3), timedelta(minutes=1)) == 1


def note(team: Team, clock: Clock, number: int = 7) -> None:
    """As a webhook would, at the time of the test's clock."""
    assert note_pull_update(team.db, 11, 1001, number, clock.now)
    team.db.commit()


@AWAY
def test_an_outage_with_many_waiting_is_no_storm(
    auto: Team, hook: Hook, work: Work, clock: Clock, status: int
) -> None:
    for number in range(1, 31):
        note(auto, clock, number)
    auto.github.overrides[TOKEN] = httpx.Response(status)
    clock.now += timedelta(minutes=3)
    before = tries(auto)
    let_pass(auto, clock, work, timedelta(minutes=20), timedelta(seconds=10))
    assert 15 <= tries(auto) - before <= 21  # one a minute for all of them together
    waiting = select(func.count()).select_from(PullUpdate).where(PullUpdate.due_at.is_not(None))
    assert auto.db.scalar(waiting) == 30


def test_a_rate_limit_after_a_long_outage_is_waited_for(
    auto: Team, hook: Hook, work: Work, clock: Clock
) -> None:
    hook("pull_request", changed())
    auto.github.overrides[TOKEN] = httpx.Response(503)
    let_pass(auto, clock, work, timedelta(hours=7), timedelta(minutes=5))
    auto.github.overrides[TOKEN] = httpx.Response(429, headers={"retry-after": "600"})
    let_pass(auto, clock, work, timedelta(minutes=16), timedelta(minutes=16))
    assert outcome(auto.db) == "rate-limited"
    del auto.github.overrides[TOKEN]
    assert let_pass(auto, clock, work, timedelta(minutes=30), timedelta(minutes=5)) == 1


def test_an_outage_does_not_use_up_the_tries_for_other_errors(
    auto: Team, hook: Hook, work: Work, clock: Clock
) -> None:
    hook("pull_request", changed())
    auto.github.overrides[TOKEN] = httpx.Response(503)
    let_pass(auto, clock, work, timedelta(hours=7), timedelta(minutes=5))
    auto.github.overrides[TOKEN] = httpx.Response(201, text="<html>")
    before = tries(auto)
    let_pass(auto, clock, work, timedelta(hours=1), timedelta(minutes=1))
    assert outcome(auto.db) == "github-error"
    assert tries(auto) - before == automatic.MAX_ATTEMPTS


@pytest.mark.parametrize("broken", [None, "not a key"])
def test_a_key_file_that_is_being_replaced_loses_no_review(
    auto: Team,
    hook: Hook,
    work: Work,
    clock: Clock,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    broken: str | None,
) -> None:
    good = auto.settings.github_app_private_key_file
    assert good is not None
    replaced = tmp_path / "app.pem"
    if broken is not None:
        replaced.write_text(broken, encoding="ascii")
    auto.settings = auto.settings.model_copy(update={"github_app_private_key_file": replaced})
    hook("pull_request", changed())
    assert let_pass(auto, clock, work, timedelta(hours=1), timedelta(minutes=5)) == 0
    assert outcome(auto.db) == "unreachable"
    assert "GitHub App sign-in failed" in caplog.text and "client ID" in caplog.text
    assert "not a key" not in caplog.text
    # The new key is in place. The worker is not restarted.
    replaced.write_bytes(good.read_bytes())
    assert let_pass(auto, clock, work, timedelta(minutes=20), timedelta(minutes=5)) == 1
    assert reviews(auto.db) == [(SHA_A, "COMPLETED")]


# --- One customer's trouble is not another's -----------------------------------------------------

BEFORE_ACME, AFTER_ACME = uuid.UUID(int=1), uuid.UUID(int=2**128 - 1)


def newcomer(team: Team, number: int, workspace: uuid.UUID | None = None) -> None:
    """Another customer with automatic reviews on. GitHub's numbers for it are all ``number``."""
    name = f"customer{number}"
    customer = Workspace(
        id=workspace or uuid.uuid4(), github_account_id=number, login=name, status="ACTIVE"
    )
    team.db.add(customer)
    team.db.flush()
    installation = Installation(
        workspace_id=customer.id,
        github_installation_id=number,
        account_login=name,
        account_type="Organization",
        permissions={},
    )
    team.db.add(installation)
    team.db.flush()
    team.db.add(
        Repository(
            installation_id=installation.id,
            github_repo_id=number,
            full_name=f"{name}/app",
            private=True,
            default_branch="main",
            auto_review_workspace_id=customer.id,
        )
    )
    team.db.execute(update(Workspace).values(daily_review_limit=1000, monthly_review_limit=1000))
    team.db.commit()
    team.github.repos[number] = [repo(number, f"{name}/app")]


def note_for(team: Team, clock: Clock, customer: int, *numbers: int) -> None:
    for number in numbers:
        path = f"customer{customer}/app"
        team.github.add_pull(path, number, {"app.py": "import subprocess\n"}, HEAD, title="A")
        assert note_pull_update(team.db, customer, customer, number, clock.now)
    team.db.commit()


def token_of(customer: int) -> str:
    return f"/app/installations/{customer}/access_tokens"


def queued(team: Team, customer: int) -> int:
    team.db.expire_all()
    wanted = select(func.count()).select_from(Audit)
    return team.db.scalar(wanted.where(Audit.repository == f"customer{customer}/app")) or 0


Rounds = Callable[..., None]


@pytest.fixture
def rounds(auto: Team, work: Work, clock: Clock, monkeypatch: pytest.MonkeyPatch) -> Rounds:
    """The worker looks, time after time, and queues reviews without doing any."""
    monkeypatch.setattr("prism.github.rest.RETRY_WAITS", ())

    def run(minutes: float, step: timedelta = timedelta(seconds=30)) -> None:
        end = clock.now + timedelta(minutes=minutes)
        while clock.now < end:
            clock.now += step
            queue_only(auto, monkeypatch, work)

    return run


@pytest.mark.parametrize("workspace", [BEFORE_ACME, AFTER_ACME])
def test_one_customers_failing_pull_requests_do_not_delay_another(
    auto: Team, clock: Clock, rounds: Rounds, workspace: uuid.UUID
) -> None:
    newcomer(auto, 501, workspace)
    for number in range(1, 21):  # GitHub answers, only not about these
        auto.github.overrides[f"/repos/{REPO}/pulls/{number}"] = httpx.Response(503)
        note(auto, clock, number)
    rounds(5)
    for number in range(1, 7):
        before = tries(auto)
        note_for(auto, clock, 501, number)
        rounds(3)  # two of them are the usual wait for another push
        assert queued(auto, 501) == number
        assert tries(auto) - before <= 4  # the other one's trouble costs a try a minute
        rounds(4)
    # The failing ones had their turns, too, and all of them equally often.
    asked = [r.url.path for r in auto.github.requests]
    turns = [asked.count(f"/repos/{REPO}/pulls/{number}") for number in range(1, 21)]
    assert min(turns) >= 1 and max(turns) - min(turns) <= 1
    # GitHub answers again.
    auto.github.overrides.clear()
    for number in range(1, 21):
        auto.github.pull_details[(REPO, number)] = {
            **auto.github.pull_details[(REPO, 7)],
            "number": number,
        }
    rounds(16)
    assert len(reviews(auto.db)) == 6 + 20


@pytest.mark.parametrize("workspace", [BEFORE_ACME, AFTER_ACME])
def test_several_failing_customers_do_not_shut_out_a_healthy_one(
    auto: Team, clock: Clock, rounds: Rounds, workspace: uuid.UUID
) -> None:
    """It looks like an outage, so everyone is slowed down, but each gets a turn."""
    newcomer(auto, 501, workspace)
    for customer in range(601, 607):
        newcomer(auto, customer)
        auto.github.overrides[token_of(customer)] = httpx.Response(503)
        note_for(auto, clock, customer, *range(1, 16))
    rounds(5)
    for number in range(1, 5):
        note_for(auto, clock, 501, number)
        rounds(2 + 6 / automatic.OUTAGE_SIGNS + 2)
        assert queued(auto, 501) == number


@AWAY
def test_an_outage_for_all_customers_is_no_storm_and_all_resume(
    auto: Team, clock: Clock, rounds: Rounds, status: int
) -> None:
    customers = range(601, 613)
    for customer in customers:
        newcomer(auto, customer)
        auto.github.overrides[token_of(customer)] = httpx.Response(status)
        note_for(auto, clock, customer, 1, 2, 3)

    def asked() -> list[str]:
        return [r.url.path for r in auto.github.requests if r.url.path.endswith("access_tokens")]

    before = len(asked())
    rounds(32, timedelta(seconds=10))
    during = asked()[before:]
    # For all twelve together, however many customers and pull requests wait.
    assert 24 * automatic.OUTAGE_SIGNS <= len(during) <= 31 * automatic.OUTAGE_SIGNS
    turns = [during.count(token_of(customer)) for customer in customers]
    assert max(turns) - min(turns) <= 1
    assert auto.db.scalar(select(func.count()).select_from(Audit)) == 0
    auto.github.overrides.clear()
    rounds(16)
    assert [queued(auto, customer) for customer in customers] == [3] * 12
    assert auto.db.scalar(select(func.count()).select_from(UsageRecord)) == 36


@pytest.mark.parametrize("workspace", [BEFORE_ACME, AFTER_ACME])
def test_a_rate_limit_of_one_customer_does_not_delay_another(
    auto: Team, clock: Clock, rounds: Rounds, workspace: uuid.UUID
) -> None:
    newcomer(auto, 501, workspace)
    auto.github.overrides[TOKEN] = httpx.Response(429, headers={"retry-after": "3600"})
    for number in range(1, 16):
        note(auto, clock, number)
    rounds(12)
    assert tries(auto) == 15
    for number in (1, 2, 3):
        note_for(auto, clock, 501, number)
        rounds(3)
        assert queued(auto, 501) == number
    rounds(30, timedelta(minutes=2))  # the hour is not over yet
    assert tries(auto) == 15


def test_a_worker_that_was_overtaken_neither_reviews_nor_charges_again(
    auto: Team,
    hook: Hook,
    work: Work,
    clock: Clock,
    factory: sessionmaker[Session],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """GitHub answers the first worker so late that a second one took the pull request over."""
    hook("pull_request", changed())
    real = automatic._ask_github
    second: list[int] = []

    def slow(*args: Any) -> Any:
        found = real(*args)
        with monkeypatch.context() as patch:
            patch.setattr(automatic, "_ask_github", real)
            clock.now += automatic.HOLD + timedelta(seconds=1)
            second.append(automatic.start_due_reviews(factory, auto.settings, args_http))
        return found

    def args_http() -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(auto.github.handler))

    monkeypatch.setattr(automatic, "_ask_github", slow)
    clock.now += timedelta(minutes=3)
    queue_only(auto, monkeypatch, work)
    assert second == [1]
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]
    assert auto.db.scalar(select(func.count()).select_from(UsageRecord)) == 1
    assert auto.db.scalar(select(Workspace.usage_count)) == 1


def test_workers_at_the_same_time_review_and_charge_each_commit_once(
    committed: Committed,  # noqa: F811
    auth_settings: Settings,  # noqa: F811
) -> None:
    """Several connections, so it needs real Postgres."""
    queue, github = committed.queue, FakeGitHub()
    for name in "ab":
        customer = queue.customer(name)
        customer.auto_review_workspace_id = queue.workspace(customer)
        number = customer.github_repo_id
        github.repos[number] = [repo(number, customer.full_name)]
        for pr in (1, 2, 3):
            github.add_pull(customer.full_name, pr, {"app.py": ""}, HEAD, title="A")
    queue.db.commit()
    workers = 4
    together = threading.Barrier(workers)

    def look(_: int) -> None:
        for _round in range(6):
            together.wait(timeout=30)
            automatic.start_due_reviews(
                sessionmaker(committed.engine, expire_on_commit=False),
                auth_settings,
                lambda: httpx.Client(transport=httpx.MockTransport(github.handler)),
            )

    for _event in range(2):  # the second time, everything is reviewed already
        for number in github.repos:
            for pr in (1, 2, 3):
                past = automatic.utcnow() - timedelta(minutes=5)
                assert note_pull_update(queue.db, number, number, pr, past)
        queue.db.commit()
        with ThreadPoolExecutor(workers) as pool:
            list(pool.map(look, range(workers), timeout=120))
        queue.db.expire_all()
        assert queue.db.scalars(select(PullUpdate.due_at)).all() == [None] * 6
        for counted in (Audit, Job, UsageRecord):
            assert queue.db.scalar(select(func.count()).select_from(counted)) == 6
        assert queue.db.scalars(select(Workspace.usage_count)).all() == [3, 3]
        queue.db.commit()


def test_a_rate_limit_does_not_use_up_a_try(auto: Team, hook: Hook, work: Work) -> None:
    hook("pull_request", changed())
    auto.github.overrides[f"/repos/{REPO}/pulls/7"] = httpx.Response(
        429, headers={"retry-after": "600"}
    )
    pass_time(auto.db)
    assert work() == 0
    row = auto.db.scalars(select(PullUpdate)).one()
    assert row.attempts == 0
    assert row.due_at is not None and row.due_at > automatic.utcnow() + timedelta(minutes=5)


def limited(team: Team, hook: Hook, work: Work, seconds: int = 1800) -> PullUpdate:
    """A pull request that waits because GitHub said "not before"."""
    hook("pull_request", changed())
    team.github.overrides[f"/repos/{REPO}/pulls/7"] = httpx.Response(
        429, headers={"retry-after": str(seconds)}
    )
    pass_time(team.db)
    assert work() == 0
    team.db.expire_all()
    return team.db.scalars(select(PullUpdate)).one()


def test_a_push_does_not_shorten_a_rate_limit(auto: Team, hook: Hook, work: Work) -> None:
    row = limited(auto, hook, work)
    until = row.due_at
    for _ in range(2):
        hook("pull_request", changed("synchronize"))
        auto.db.expire_all()
        assert row.due_at == until
    assert auto.client.get(setting(auto)).json()["skipped"] == []  # it still waits


def test_pushes_after_a_long_wait_are_bunched_again(auto: Team, hook: Hook, work: Work) -> None:
    row = limited(auto, hook, work)
    now = automatic.utcnow()
    row.waiting_since, row.due_at = now - timedelta(minutes=30), now + timedelta(seconds=5)
    auto.db.commit()
    hook("pull_request", changed("synchronize"))
    auto.db.expire_all()
    assert row.due_at is not None and row.due_at > now + timedelta(minutes=1, seconds=50)
    # And, as always, not forever.
    row.waiting_since = now - timedelta(minutes=9)
    auto.db.commit()
    hook("pull_request", changed("synchronize"))
    auto.db.expire_all()
    assert row.due_at == now + timedelta(minutes=1)


def test_a_push_while_github_is_asked_starts_a_new_wait(
    auto: Team, hook: Hook, work: Work, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also after a rate limit, whose mark must be gone by then: else the old answer would count."""
    row = limited(auto, hook, work)
    auto.github.overrides.clear()
    real = automatic._ask_github

    def pushed_meanwhile(*args: Any) -> Any:
        found = real(*args)
        with monkeypatch.context() as patch:
            patch.setattr(automatic, "_ask_github", real)
            auto.db.execute(text("RESET ROLE"))
            hook("pull_request", changed("synchronize"))
            auto.db.execute(text("SET LOCAL ROLE prism_worker"))
        return found

    monkeypatch.setattr(automatic, "_ask_github", pushed_meanwhile)
    pass_time(auto.db)
    assert work() == 0
    auto.db.expire_all()
    assert reviews(auto.db) == [] and row.outcome is None
    assert row.due_at is not None
    assert timedelta(minutes=1) < row.due_at - automatic.utcnow() <= timedelta(minutes=2)


def test_giving_up_is_counted_anew_for_each_push(auto: Team, hook: Hook, work: Work) -> None:
    row = limited(auto, hook, work)
    row.waiting_since = automatic.utcnow() - timedelta(hours=7)
    auto.db.commit()
    hook("pull_request", changed("synchronize"))
    pass_time(auto.db)
    work()
    assert outcome(auto.db) == "rate-limited" and row.due_at is not None  # goes on trying
    row.waiting_since = automatic.utcnow() - timedelta(hours=7)
    auto.db.commit()
    pass_time(auto.db)
    work()
    assert outcome(auto.db) == "github-error" and row.due_at is None  # nobody pushed: the end


def test_time_without_a_worker_is_not_counted(auto: Team, hook: Hook, work: Work) -> None:
    hook("pull_request", changed())
    auto.db.execute(
        update(PullUpdate).values(waiting_since=automatic.utcnow() - timedelta(hours=7))
    )
    auto.db.commit()
    assert limited(auto, lambda *_: 204, work).due_at is not None


def test_an_event_that_never_arrived_is_sent_again(
    auto: Team, hook: Hook, work: Work, factory: sessionmaker[Session]
) -> None:
    """The API was down when the pull request was opened. GitHub does not repeat by itself."""
    attempt = {
        "id": 501,
        "guid": "g-1",
        "delivered_at": (automatic.utcnow() - timedelta(minutes=40)).isoformat(),
        "status_code": 502,
        "event": "pull_request",
        "action": "opened",
        "repository_id": 1001,
    }
    auto.github.webhook_attempts = [attempt]
    with httpx.Client(transport=httpx.MockTransport(auto.github.handler)) as http:
        assert repeat_missed_events(factory, auto.settings, http) == 1
        assert auto.github.redelivered == [501]
        assert hook("pull_request", changed(), delivery="g-1") == 204  # GitHub sends it
        pass_time(auto.db)
        assert work() == 1
        # Switched off again: GitHub is not even asked.
        assert switch(auto, on=False).status_code == 200
        before = len(auto.github.requests)
        assert repeat_missed_events(factory, auto.settings, http) == 0
        assert len(auto.github.requests) == before


def test_an_unexpected_error_stops_neither_the_worker_nor_other_reviews(
    auto: Team,
    hook: Hook,
    work: Work,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken(*_: Any) -> None:
        raise RuntimeError("secret title")

    hook("pull_request", changed())
    pass_time(auto.db)
    auto.github.pull_details[(REPO, 8)] = {
        **auto.github.pull_details[(REPO, 7)],
        **pull(8),
    }
    assert auto.start(8).status_code == 202
    monkeypatch.setattr(automatic, "_ask_github", broken)
    assert work() == 1  # the review that was already waiting
    assert "RuntimeError" in caplog.text and "secret title" not in caplog.text
    row = auto.db.scalars(select(PullUpdate)).one()
    assert row.due_at is not None  # tried again once the hold has passed


# --- Cleaning up ---------------------------------------------------------------------------------


def test_old_notes_are_deleted(auto: Team, hook: Hook) -> None:
    hook("pull_request", changed())
    now = automatic.utcnow()
    assert purge_expired(auto.db, now)["pull_updates"] == 0
    assert purge_expired(auto.db, now + timedelta(days=31))["pull_updates"] == 1


def test_deleting_the_workspace_deletes_its_notes(auto: Team, hook: Hook) -> None:
    hook("pull_request", changed())
    path = f"/api/workspaces/{workspace_id(auto)}"
    assert auto.call("DELETE", path, json={"confirm_login": "acme"}).status_code == 200
    assert auto.db.scalar(select(func.count()).select_from(PullUpdate)) == 0
    assert auto.db.scalar(select(func.count()).select_from(Job)) == 0
    assert auto.db.scalar(select(Repository.auto_review_workspace_id)) is None


# --- Deleted, taken over, and slow ---------------------------------------------------------------


def test_deleting_a_review_does_not_start_it_again(auto: Team, hook: Hook, work: Work) -> None:
    hook("pull_request", changed())
    pass_time(auto.db)
    work()
    (seen,) = auto.client.get("/api/audits").json()["items"]
    assert auto.call("DELETE", f"/api/audits/{seen['id']}").status_code == 204
    hook("pull_request", changed("reopened"))
    pass_time(auto.db)
    assert work() == 0
    assert reviews(auto.db) == [] and outcome(auto.db) == "already-reviewed"
    # A new commit is another matter, and so is a person who asks for it.
    push(auto, SHA_C)
    hook("pull_request", changed("synchronize"))
    pass_time(auto.db)
    assert work() == 1
    assert reviews(auto.db) == [(SHA_C, "COMPLETED")]


def test_a_review_someone_asked_for_is_not_replaced(auto: Team, hook: Hook, work: Work) -> None:
    hook("pull_request", changed())
    pass_time(auto.db)
    automatic.start_due_reviews(
        sessionmaker(auto.db.get_bind(), join_transaction_mode="create_savepoint"),
        auto.settings,
        lambda: httpx.Client(transport=httpx.MockTransport(auto.github.handler)),
    )
    assert reviews(auto.db) == [(SHA_A, "QUEUED")]
    joined = auto.start()
    assert joined.status_code == 200
    assert (joined.json()["automatic"], joined.json()["requested_by_me"]) == (False, True)
    push(auto, SHA_C)
    hook("pull_request", changed("synchronize"))
    pass_time(auto.db)
    assert work() == 2
    assert sorted(reviews(auto.db)) == [(SHA_A, "COMPLETED"), (SHA_C, "COMPLETED")]


def test_slow_answers_do_not_hold_up_waiting_reviews(
    auto: Team, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = iter([0.0, 1.0, 61.0])
    monkeypatch.setattr(automatic, "monotonic", lambda: next(clock))
    keys = [(uuid.uuid4(), n) for n in range(5)]
    monkeypatch.setattr(automatic, "_due", lambda *_: keys)
    asked: list[Any] = []

    def handle(*args: Any) -> bool:
        asked.append(args[3])
        return False

    monkeypatch.setattr(automatic, "_handle", handle)
    settings = auto.settings
    assert settings.github_app_ready
    factory = cast(Any, sessionmaker(auto.db.get_bind()))
    automatic.start_due_reviews(factory, settings, cast(Any, None))
    assert asked == keys[:1]


def test_time_without_a_worker_is_not_counted_as_githubs_silence(
    auto: Team, hook: Hook, work: Work
) -> None:
    hook("pull_request", changed())
    now = automatic.utcnow()
    auto.db.execute(
        update(PullUpdate).values(
            waiting_since=now - timedelta(days=4),
            due_at=now - timedelta(days=4) + timedelta(minutes=5),
            outcome="unreachable",
        )
    )
    auto.db.commit()
    auto.github.overrides[TOKEN] = httpx.Response(503)
    work()
    auto.db.expire_all()
    row = auto.db.scalars(select(PullUpdate)).one()
    assert row.due_at is not None and row.outcome == "unreachable"


def test_members_see_the_setting_but_cannot_change_it(auto: Team) -> None:
    auto.back_to("bob")
    assert auto.client.get(setting(auto)).json()["can_change"] is False
