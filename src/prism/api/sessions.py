"""Sign-in state, sessions, CSRF tokens and the security audit log.

Rules (SECURITY_THREAT_MODEL §5):

- Session IDs are 256-bit random values. The browser keeps the value in an HttpOnly cookie;
  the database keeps only its SHA-256 hash.
- A session ends after 12 hours without use or 7 days in total, whichever comes first, or when
  the user signs out.
- The CSRF token is HMAC-SHA256(session secret, session ID): unguessable without the cookie,
  different for every session, and needing no storage.
- OAuth ``state`` values are single use and expire after 10 minutes.
"""

import ipaddress
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from prism.core.config import Settings
from prism.core.crypto import TokenCipher, decode_key, hmac_token, new_token, sha256_hex
from prism.db.models import (
    AuditLogEntry,
    GitHubUserToken,
    OAuthLoginState,
    User,
    UserSession,
)
from prism.github.user_oauth import GitHubUser, PkcePair, UserTokens, new_pkce_pair

SESSION_COOKIE = "prism_session"
STATE_COOKIE = "prism_oauth_state"
SESSION_IDLE_TIMEOUT = timedelta(hours=12)
SESSION_MAX_AGE = timedelta(days=7)
# Write last_seen_at at most this often, so reading a page does not always write to the DB.
LAST_SEEN_RESOLUTION = timedelta(minutes=5)
LOGIN_STATE_TTL = timedelta(minutes=10)


class AuthNotConfiguredError(Exception):
    """Sign-in settings are missing. Message names settings only, never values."""


@dataclass(frozen=True)
class AuthKeys:
    session_secret: bytes
    cipher: TokenCipher

    @classmethod
    def from_settings(cls, settings: Settings) -> AuthKeys:
        session_secret = settings.session_secret
        encryption_key = settings.token_encryption_key
        missing = [
            name
            for name, value in (
                ("PRISM_GITHUB_APP_CLIENT_ID", settings.github_app_client_id),
                ("PRISM_GITHUB_APP_CLIENT_SECRET", settings.github_app_client_secret),
                ("PRISM_SESSION_SECRET", session_secret),
                ("PRISM_TOKEN_ENCRYPTION_KEY", encryption_key),
            )
            if not value
        ]
        if missing or session_secret is None or encryption_key is None:
            raise AuthNotConfiguredError(
                "Sign-in is not configured; missing: " + ", ".join(missing)
            )
        try:
            return cls(
                session_secret=decode_key(
                    session_secret.get_secret_value(), name="PRISM_SESSION_SECRET"
                ),
                cipher=token_cipher(settings),
            )
        except ValueError as exc:  # the message names the setting, not its value
            raise AuthNotConfiguredError(str(exc)) from None


def token_cipher(settings: Settings) -> TokenCipher:
    """The cipher for stored GitHub tokens, able to read rows from before a key rotation."""
    current, previous = settings.token_encryption_key, settings.token_encryption_key_previous
    if current is None:
        raise ValueError("PRISM_TOKEN_ENCRYPTION_KEY is not set")
    version = settings.token_encryption_key_version
    old = None
    if previous is not None:
        key = decode_key(previous.get_secret_value(), name="PRISM_TOKEN_ENCRYPTION_KEY_PREVIOUS")
        old = TokenCipher(key, version=max(version - 1, 1))
    return TokenCipher(
        decode_key(current.get_secret_value(), name="PRISM_TOKEN_ENCRYPTION_KEY"),
        version=version,
        previous=old,
    )


# --- OAuth state -------------------------------------------------------------------------------


def start_login(db: Session, now: datetime) -> tuple[str, PkcePair]:
    """Create a single-use login state. Returns the raw state and the PKCE pair."""
    db.execute(delete(OAuthLoginState).where(OAuthLoginState.expires_at < now))
    state = new_token()
    pkce = new_pkce_pair()
    db.add(
        OAuthLoginState(
            state_hash=sha256_hex(state),
            code_verifier=pkce.verifier,
            created_at=now,
            expires_at=now + LOGIN_STATE_TTL,
        )
    )
    return state, pkce


def consume_login_state(db: Session, state: str, now: datetime) -> str | None:
    """Delete the state and return its PKCE verifier, or None if unknown or expired."""
    row = db.get(OAuthLoginState, sha256_hex(state))
    if row is None:
        return None
    db.delete(row)
    if row.expires_at <= now:
        return None
    return row.code_verifier


# --- Users and tokens --------------------------------------------------------------------------


def upsert_user(db: Session, github_user: GitHubUser, now: datetime) -> User:
    user = db.execute(
        select(User).where(User.github_user_id == github_user.id)
    ).scalar_one_or_none()
    if user is None:
        user = User(github_user_id=github_user.id, login=github_user.login)
        db.add(user)
    user.login = github_user.login
    user.name = github_user.name
    user.avatar_url = github_user.avatar_url
    user.last_login_at = now
    db.flush()
    return user


def token_context(user_id: uuid.UUID, kind: str) -> str:
    """Associated data binding an encrypted token to its user and column."""
    return f"github_user_token:{kind}:{user_id}"


def store_user_tokens(
    db: Session, cipher: TokenCipher, user: User, tokens: UserTokens, now: datetime
) -> None:
    row = db.get(GitHubUserToken, user.id) or GitHubUserToken(user_id=user.id)
    row.access_token_enc = cipher.encrypt(
        tokens.access_token.get_secret_value(), context=token_context(user.id, "access")
    )
    row.refresh_token_enc = (
        cipher.encrypt(
            tokens.refresh_token.get_secret_value(), context=token_context(user.id, "refresh")
        )
        if tokens.refresh_token is not None
        else None
    )
    row.access_expires_at = tokens.access_expires_at
    row.refresh_expires_at = tokens.refresh_expires_at
    row.key_version = cipher.version
    row.updated_at = now
    db.add(row)


# --- Sessions ----------------------------------------------------------------------------------


def create_session(db: Session, user_id: uuid.UUID, now: datetime) -> str:
    """Create a session and return the raw ID for the cookie (never stored)."""
    raw = new_token()
    db.add(
        UserSession(
            id_hash=sha256_hex(raw),
            user_id=user_id,
            created_at=now,
            last_seen_at=now,
            expires_at=now + SESSION_MAX_AGE,
        )
    )
    return raw


def resolve_session(db: Session, raw: str | None, now: datetime) -> UserSession | None:
    """The live session for a cookie value, or None. Updates ``last_seen_at``."""
    if not raw or len(raw) > 128:
        return None
    row = db.get(UserSession, sha256_hex(raw))
    if row is None or row.revoked_at is not None:
        return None
    if now >= row.expires_at or now - row.last_seen_at > SESSION_IDLE_TIMEOUT:
        return None
    if now - row.last_seen_at >= LAST_SEEN_RESOLUTION:
        row.last_seen_at = now
    return row


def revoke_session(row: UserSession, now: datetime) -> None:
    row.revoked_at = now


def csrf_token_for(raw_session_id: str, session_secret: bytes) -> str:
    return hmac_token(session_secret, "csrf:" + raw_session_id)


# --- Audit log ---------------------------------------------------------------------------------


def ip_prefix(address: str | None) -> str | None:
    """Truncate an IP address before storing it: IPv4 to /24, IPv6 to /48."""
    if not address:
        return None
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return None
    prefix = 24 if ip.version == 4 else 48
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


def record_audit(
    db: Session,
    action: str,
    outcome: str,
    *,
    actor_user_id: uuid.UUID | None = None,
    client_ip: str | None = None,
    details: dict[str, Any] | None = None,
    workspace_id: uuid.UUID | None = None,
) -> None:
    db.add(
        AuditLogEntry(
            action=action,
            outcome=outcome,
            workspace_id=workspace_id,
            actor_user_id=actor_user_id,
            ip_prefix=ip_prefix(client_ip),
            details=details or {},
        )
    )


def utcnow() -> datetime:
    return datetime.now(UTC)
