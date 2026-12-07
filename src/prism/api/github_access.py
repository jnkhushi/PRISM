"""The signed-in user's GitHub token, and syncing what they can access (FR-AUTH-2).

- ``user_access_token`` returns a usable user token, refreshing it when it is about to expire.
  The token row is locked during a refresh: GitHub refresh tokens are single use, so two
  requests refreshing at once would otherwise sign the user out.
- ``sync_user_access`` asks GitHub which installations and repositories the user can reach,
  records them, and deletes ``repo_access`` rows GitHub no longer reports (revocation).
"""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import httpx
from pydantic import SecretStr
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from prism.api.authz import permission_from_github
from prism.api.sessions import AuthKeys, store_user_tokens, token_context
from prism.core.config import Settings
from prism.core.crypto import DecryptionError
from prism.db.models import GitHubUserToken, Installation, RepoAccess, Repository, User
from prism.github.rest import GitHubRestClient
from prism.github.user_oauth import GitHubOAuthError, refresh_user_token

logger = logging.getLogger(__name__)

# Refresh a little before expiry so the token never expires mid-request.
TOKEN_REFRESH_MARGIN = timedelta(minutes=5)
SUPPORTED_ACCOUNT_TYPES = frozenset({"User", "Organization"})


class ReauthRequiredError(Exception):
    """The user must sign in with GitHub again. ``reason`` is a fixed, non-secret code."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"GitHub sign-in required again ({reason})")
        self.reason = reason


def user_access_token(
    db: Session,
    keys: AuthKeys,
    settings: Settings,
    http: httpx.Client,
    user_id: uuid.UUID,
    now: datetime,
) -> SecretStr:
    row = db.get(GitHubUserToken, user_id)
    if row is None:
        raise ReauthRequiredError("no_token")
    if row.access_expires_at is None or now < row.access_expires_at - TOKEN_REFRESH_MARGIN:
        return _decrypt(keys, row.access_token_enc, user_id, "access")

    # Expired or about to: lock the row, then re-check in case another request refreshed it.
    row = db.get(GitHubUserToken, user_id, with_for_update=True, populate_existing=True)
    if row is None:
        raise ReauthRequiredError("no_token")
    if row.access_expires_at is not None and now < row.access_expires_at - TOKEN_REFRESH_MARGIN:
        return _decrypt(keys, row.access_token_enc, user_id, "access")
    if row.refresh_token_enc is None:
        raise ReauthRequiredError("expired")
    if row.refresh_expires_at is not None and now >= row.refresh_expires_at:
        raise ReauthRequiredError("refresh_expired")
    if settings.github_app_client_id is None or settings.github_app_client_secret is None:
        raise ReauthRequiredError("not_configured")

    try:
        tokens = refresh_user_token(
            http,
            github_web_url=settings.github_web_url,
            client_id=settings.github_app_client_id,
            client_secret=settings.github_app_client_secret,
            refresh_token=_decrypt(keys, row.refresh_token_enc, user_id, "refresh"),
            now=now,
        )
    except GitHubOAuthError as exc:
        logger.info("GitHub token refresh failed for a user (%s)", exc.code)
        raise ReauthRequiredError("refresh_failed") from None

    user = db.get(User, user_id)
    if user is None:
        raise ReauthRequiredError("no_user")
    store_user_tokens(db, keys.cipher, user, tokens, now)
    db.commit()  # releases the lock; the old refresh token is already invalid at GitHub
    return tokens.access_token


def _decrypt(keys: AuthKeys, blob: bytes, user_id: uuid.UUID, kind: str) -> SecretStr:
    try:
        return SecretStr(keys.cipher.decrypt(blob, context=token_context(user_id, kind)))
    except DecryptionError:
        # Wrong key (e.g. rotated without migration) or tampered data: never use it.
        logger.warning("Stored GitHub token for a user could not be decrypted")
        raise ReauthRequiredError("undecryptable") from None


@dataclass(frozen=True)
class SyncResult:
    installations: int
    repositories: int
    revoked: int
    skipped_installations: int


def sync_user_access(
    db: Session, client: GitHubRestClient, user_id: uuid.UUID, now: datetime
) -> SyncResult:
    """Replace the user's cached repository access with what GitHub reports now."""
    seen_repo_ids: set[uuid.UUID] = set()
    installations = 0
    skipped = 0

    for gh_install in client.list_installations():
        if gh_install.account_type not in SUPPORTED_ACCOUNT_TYPES:
            skipped += 1  # e.g. enterprise-level installations: out of MVP scope
            continue
        install = db.execute(
            select(Installation).where(Installation.github_installation_id == gh_install.id)
        ).scalar_one_or_none()
        if install is None:
            install = Installation(github_installation_id=gh_install.id)
            db.add(install)
        install.account_login = gh_install.account_login
        install.account_type = gh_install.account_type
        install.permissions = dict(gh_install.permissions)
        install.suspended_at = gh_install.suspended_at
        db.flush()
        installations += 1
        if gh_install.suspended_at is not None:
            continue  # no access through a suspended installation

        for gh_repo in client.list_installation_repos(gh_install.id):
            permission = permission_from_github(
                gh_repo.permissions.model_dump() if gh_repo.permissions else {}
            )
            if permission is None:
                continue
            repo = db.execute(
                select(Repository).where(Repository.github_repo_id == gh_repo.id)
            ).scalar_one_or_none()
            if repo is None:
                repo = Repository(github_repo_id=gh_repo.id)
                db.add(repo)
            repo.installation_id = install.id
            repo.full_name = gh_repo.full_name
            repo.private = gh_repo.private
            repo.default_branch = gh_repo.default_branch
            db.flush()

            access = db.get(RepoAccess, (user_id, repo.id))
            if access is None:
                access = RepoAccess(user_id=user_id, repository_id=repo.id)
                db.add(access)
            access.permission = permission
            access.checked_at = now
            seen_repo_ids.add(repo.id)

    revoke = delete(RepoAccess).where(RepoAccess.user_id == user_id)
    if seen_repo_ids:
        revoke = revoke.where(RepoAccess.repository_id.not_in(seen_repo_ids))
    revoked = db.execute(revoke).rowcount  # type: ignore[attr-defined]
    db.flush()
    return SyncResult(
        installations=installations,
        repositories=len(seen_repo_ids),
        revoked=revoked or 0,
        skipped_installations=skipped,
    )
