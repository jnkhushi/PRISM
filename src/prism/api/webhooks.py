"""Webhooks from GitHub and from the payment provider.

Both follow the same rules:

- the signature is checked over the exact bytes received, before anything is parsed;
- a delivery that was already handled does nothing. The note that it was handled is saved
  together with its effect, so a crash in between means it is simply handled again;
- the content is only a hint. GitHub webhooks can take access away but never give it, a changed
  pull request makes the worker ask GitHub about it, and a payment webhook makes PRISM ask the
  provider for the current state. So a late, repeated or
  reordered delivery cannot leave anything wrong behind.

Webhook bodies are never stored or logged: GitHub's hold repository names and people.
"""

import hashlib
import hmac
import json
import logging
import re
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import ColumnElement
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from prism.api.billing import BillingDep
from prism.api.deps import DbDep, SettingsDep
from prism.api.problems import ProblemError
from prism.api.sessions import record_audit, utcnow
from prism.automatic import ENDED_ACTIONS, PULL_ACTIONS, note_pull_ended, note_pull_update
from prism.billing.provider import BadSignatureError, BillingError
from prism.billing.service import sync
from prism.db.access import act_as_system
from prism.db.models import Repository, WebhookDelivery
from prism.workspaces import (
    mark_removed,
    mark_suspended,
    recheck_access,
    recheck_installation,
    sign_out_github_user,
)

log = logging.getLogger("prism.webhooks")

router = APIRouter(prefix="/api/webhooks", tags=["webhooks"])

# GitHub lists every repository in some installation events, so this is larger than elsewhere.
MAX_BODY_BYTES = 5 * 1024 * 1024
DELIVERY_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
MAX_REPOSITORIES = 5000


async def raw_body(request: Request) -> bytes:
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise ProblemError(413, "too-large", "The request is too large")
    return bytes(body)


RawBody = Annotated[bytes, Depends(raw_body)]


def github_signature(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _first_time(db: Session, source: str, delivery_id: str, event: str) -> bool:
    """Claim a delivery. A second one running at the same time waits here for the first."""
    return (
        db.execute(
            pg_insert(WebhookDelivery)
            .values(source=source, delivery_id=delivery_id, event=event[:64], received_at=utcnow())
            .on_conflict_do_nothing()
            .returning(WebhookDelivery.delivery_id)
        ).first()
        is not None
    )


@router.post("/github", status_code=204)
def github_webhook(request: Request, body: RawBody, settings: SettingsDep, db: DbDep) -> Response:
    secret = settings.github_webhook_secret
    if secret is None:
        raise ProblemError(404, "not-found", "Not found")
    sent = request.headers.get("X-Hub-Signature-256", "")
    expected = github_signature(secret.get_secret_value(), body)
    if not hmac.compare_digest(sent.encode(), expected.encode()):
        raise ProblemError(401, "bad-signature", "The signature is not valid")
    event = request.headers.get("X-GitHub-Event", "")
    delivery = request.headers.get("X-GitHub-Delivery", "")
    try:
        payload = json.loads(body)
    except ValueError:
        payload = None
    if not isinstance(payload, dict) or not DELIVERY_RE.fullmatch(delivery):
        raise ProblemError(400, "bad-request", "Not a GitHub webhook")
    act_as_system(db)
    if _first_time(db, "github", delivery, event):
        _handle_github(db, event, payload)
    db.commit()
    return Response(status_code=204)


def _number(payload: dict[str, Any], *path: str) -> int | None:
    value: Any = payload
    for key in path:
        value = value.get(key) if isinstance(value, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _is_draft(payload: dict[str, Any]) -> bool:
    """Saves asking GitHub about most drafts. The worker looks again."""
    pull = payload.get("pull_request")
    return isinstance(pull, dict) and pull.get("draft") is True


def _handle_github(db: Session, event: str, payload: dict[str, Any]) -> None:
    now = utcnow()
    action = payload.get("action")
    installation = _number(payload, "installation", "id")
    if event == "github_app_authorization" and action == "revoked":
        person = _number(payload, "sender", "id")
        user_id = sign_out_github_user(db, person) if person else None
        if user_id is not None:
            record_audit(db, "github.authorization_revoked", "success", actor_user_id=user_id)
    elif event == "installation" and installation is not None:
        if action == "deleted":
            mark_removed(db, installation, now)
        elif action == "suspend":
            mark_suspended(db, installation, now)
        else:  # created, unsuspend, new permissions: ask GitHub, do not believe the message
            recheck_installation(db, installation)
    elif event == "installation_repositories" and installation is not None:
        recheck_installation(db, installation)
    elif event == "pull_request" and installation is not None:
        repo, number = _number(payload, "repository", "id"), _number(payload, "number")
        if repo is None or number is None:
            pass
        elif action in ENDED_ACTIONS:
            note_pull_ended(db, installation, repo, number, now)
        elif action in PULL_ACTIONS and not _is_draft(payload):
            note_pull_update(db, installation, repo, number, now)
    elif event in ("repository", "public"):
        # Renamed, transferred, made private, deleted: whoever had access is asked about again.
        repo = _number(payload, "repository", "id")
        if repo is not None:
            same: ColumnElement[bool] = Repository.github_repo_id == repo
            recheck_access(db, same)
    log.info("github webhook %s handled", re.sub(r"[^a-z_]", "", event)[:40])


@router.post("/billing", status_code=204)
def billing_webhook(request: Request, body: RawBody, db: DbDep, provider: BillingDep) -> Response:
    if provider is None:
        raise ProblemError(404, "not-found", "Not found")
    try:
        event = provider.read_webhook(request.headers, body)
    except BadSignatureError:
        raise ProblemError(401, "bad-signature", "The signature is not valid") from None
    act_as_system(db)
    if _first_time(db, provider.name, event.delivery_id, event.kind):
        try:
            subscription_id = event.subscription_id
            if subscription_id is None and event.payment_id is not None:
                subscription_id = provider.subscription_of(event.payment_id)
            if subscription_id is not None:
                sync(db, provider, subscription_id, utcnow())
        except BillingError as exc:
            db.rollback()  # also forgets the delivery, so the provider's retry is handled
            log.warning("billing webhook not handled: %s", exc)
            raise ProblemError(503, "try-again", "Could not be handled now") from None
    db.commit()
    return Response(status_code=204)
