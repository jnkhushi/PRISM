"""Signing in to GitHub as the App, and leaving a note for the health address about how it went.

Only the worker has the App's private key, so the API cannot tell by itself whether it works. The
note is one row. Each review that signs in keeps it current. Without reviews, ``SignInCheck`` asks
GitHub now and then, so a key that starts to work again clears the warning by itself.

A note that cannot be written never affects a review, and this module changes none.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import httpx
from pydantic import SecretStr
from sqlalchemy import or_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from prism.core.config import Settings
from prism.db.models import GitHubAppStatus
from prism.github.app_auth import (
    CredentialProblem,
    GitHubAppAuthError,
    GitHubAppCredentials,
    InstallationToken,
    create_app_jwt,
    mint_installation_token,
)
from prism.github.rest import GitHubApiError, GitHubRestClient
from prism.monitoring import SIGN_IN_CONFIRMED_EVERY, SIGN_IN_HELP

log = logging.getLogger("prism.worker.sign_in")

# How often the worker looks whether to ask, and so how soon it notices a key that works again.
SIGN_IN_INTERVAL = timedelta(minutes=5)


def as_app(settings: Settings, http: httpx.Client) -> GitHubRestClient:
    jwt = create_app_jwt(GitHubAppCredentials.from_settings(settings))
    return GitHubRestClient(
        http,
        api_url=settings.github_api_url,
        api_version=settings.github_api_version,
        token=SecretStr(jwt),
    )


def installation_token(
    factory: sessionmaker[Session],
    settings: Settings,
    http: httpx.Client,
    installation_id: int,
    repository_id: int,
) -> InstallationToken:
    """A read-only token for one repository. Both IDs are GitHub's. Notes whether the key works."""
    try:
        token = mint_installation_token(
            http,
            GitHubAppCredentials.from_settings(settings),
            installation_id,
            [repository_id],
            api_url=settings.github_api_url,
            api_version=settings.github_api_version,
        )
    except GitHubAppAuthError as exc:
        if exc.problem is not None:
            note_sign_in(factory, exc.problem)
        raise
    note_sign_in(factory, None)
    return token


def note_sign_in(factory: sessionmaker[Session], problem: CredentialProblem | None) -> None:
    """Keep the outcome of the latest sign-in. Never raises for the database."""
    now = utcnow()
    values = {"state": "OK" if problem is None else "FAILED", "problem": problem, "checked_at": now}
    statement = pg_insert(GitHubAppStatus).values(id=1, **values)
    # News is written at once. The same again is not worth a write for every review.
    statement = statement.on_conflict_do_update(
        index_elements=["id"],
        set_=values,
        where=or_(
            GitHubAppStatus.problem.is_distinct_from(problem),
            GitHubAppStatus.checked_at < now - SIGN_IN_INTERVAL / 2,
        ),
    )
    try:
        with factory() as session:
            session.execute(statement)
            session.commit()
    except SQLAlchemyError as exc:
        log.warning("the state of the GitHub App sign-in was not saved: %s", type(exc).__name__)


class SignInCheck:
    """Asks GitHub whether it accepts the App's key, but only when no review has shown it lately."""

    def __init__(
        self,
        factory: sessionmaker[Session],
        settings: Settings,
        http_factory: Callable[[], httpx.Client] = lambda: httpx.Client(follow_redirects=False),
    ) -> None:
        self._factory, self._settings, self._http_factory = factory, settings, http_factory
        self._first = True
        self._reported: CredentialProblem | None = None

    def run(self) -> None:
        """At most one question to GitHub. The first run asks always: the key may be a new one."""
        if not self._first and self._known():
            return
        self._first = False
        try:
            with self._http_factory() as http:
                as_app(self._settings, http).get_app()
            problem = None
        except GitHubAppAuthError as exc:
            problem = exc.problem
        except GitHubApiError as exc:
            if exc.code != "unauthorized":
                log.info("the GitHub App sign-in could not be checked: %s", exc.code)
                return  # an outage or a rate limit says nothing about the key
            problem = "refused"
        note_sign_in(self._factory, problem)
        if problem is not None and problem != self._reported:
            log.error("GitHub App sign-in failed (%s). %s", problem, SIGN_IN_HELP)
        elif problem is None and self._reported is not None:
            log.info("GitHub App sign-in works again")
        self._reported = problem

    def _known(self) -> bool:
        with self._factory() as session:
            note = session.get(GitHubAppStatus, 1)
            if note is None:
                return False
            lately = SIGN_IN_CONFIRMED_EVERY if note.state == "OK" else SIGN_IN_INTERVAL / 2
            return utcnow() - note.checked_at < lately


def utcnow() -> datetime:
    return datetime.now(UTC)
