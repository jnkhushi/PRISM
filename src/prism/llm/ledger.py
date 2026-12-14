"""Hard spending limits that hold across processes and restarts (NFR-PERF-2).

``prism.core.budget.BudgetGuard`` explains the method: reserve the worst-case cost before a
call, settle the real cost after it. This is the same method in Postgres. Two workers cannot
both spend the last cent, because reservations for one person take the same database lock.

A worker that dies between the two steps leaves its reservation in place. It keeps counting as
spent: the call may have been made, and guessing low could break the limit.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime
from decimal import ROUND_UP, Decimal

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session, sessionmaker

from prism.core.budget import BudgetExceededError
from prism.core.config import Settings
from prism.db.models import LlmCall

MILLION = Decimal(1_000_000)
CENT_FRACTION = Decimal("0.000001")


@dataclass(frozen=True)
class ModelPrice:
    """US dollars per million tokens, from the provider's price list."""

    model: str
    input_usd: Decimal
    output_usd: Decimal

    def cost(self, input_tokens: int, output_tokens: int) -> Decimal:
        if input_tokens < 0 or output_tokens < 0:
            raise ValueError("token counts cannot be negative")
        raw = (input_tokens * self.input_usd + output_tokens * self.output_usd) / MILLION
        return raw.quantize(CENT_FRACTION, rounding=ROUND_UP)


class SpendingLedger:
    def __init__(self, factory: sessionmaker[Session], settings: Settings) -> None:
        self._factory = factory
        self._audit_limit = settings.audit_budget_usd
        self._daily_limit = settings.user_daily_budget_usd

    def reserve(
        self,
        *,
        audit_id: uuid.UUID,
        user_id: uuid.UUID,
        purpose: str,
        model: str,
        max_cost_usd: Decimal,
        now: datetime,
    ) -> uuid.UUID:
        """Set aside a call's worst-case cost, or raise ``BudgetExceededError``: do not call."""
        if max_cost_usd <= 0:
            raise ValueError("max_cost_usd must be positive")
        counted = func.coalesce(
            func.sum(func.coalesce(LlmCall.actual_usd, LlmCall.reserved_usd)), Decimal(0)
        )
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        with self._factory() as session:
            # One lock per person. A review has one requester, so it covers both limits.
            session.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                {"key": f"prism-spend:{user_id}"},
            )
            for name, limit, scope in (
                ("review", self._audit_limit, (LlmCall.audit_id == audit_id,)),
                (
                    "person per day",
                    self._daily_limit,
                    (LlmCall.user_id == user_id, LlmCall.created_at >= midnight),
                ),
            ):
                spent = session.scalar(select(counted).where(*scope)) or Decimal(0)
                if spent + max_cost_usd > limit:
                    raise BudgetExceededError(name, max_cost_usd, max(Decimal(0), limit - spent))
            call = LlmCall(
                audit_id=audit_id,
                user_id=user_id,
                purpose=purpose,
                model=model,
                state="RESERVED",
                reserved_usd=max_cost_usd,
                created_at=now,
            )
            session.add(call)
            session.commit()
            return call.id

    def settle(
        self,
        call_id: uuid.UUID,
        *,
        actual_usd: Decimal,
        input_tokens: int,
        output_tokens: int,
        now: datetime,
    ) -> None:
        """Record the real cost, even if it is higher than reserved: it was already spent."""
        if actual_usd < 0:
            raise ValueError("actual_usd cannot be negative")
        with self._factory() as session:
            call = session.get(LlmCall, call_id, with_for_update=True)
            if call is None or call.state != "RESERVED":
                raise RuntimeError("this reservation is unknown or already settled")
            call.state = "SETTLED"
            call.actual_usd = actual_usd
            call.input_tokens = input_tokens
            call.output_tokens = output_tokens
            call.settled_at = now
            session.commit()
