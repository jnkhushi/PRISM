"""Hard spending limits for model calls (REQUIREMENTS NFR-PERF-2, SYSTEM_ARCHITECTURE Q8).

How it works:

1. Before a model call, the caller asks for a *reservation* of the call's worst-case cost
   (input tokens counted up front × input price + ``max_tokens`` × output price).
2. ``BudgetGuard.reserve`` checks every limit that applies (e.g. this audit's cap and the
   user's daily cap) at once. If any limit could be exceeded, it raises
   ``BudgetExceededError`` and the call must not be made.
3. After the call, ``settle`` replaces the reservation with the actual cost from the
   provider's usage numbers. If a call fails before anything is charged, settle with 0.

Because the worst case is reserved before every call, a limit is never exceeded by
concurrent calls. Once a limit's money is spent, every later reservation is refused.
Nothing in this module raises a limit: limits change only through configuration.

Phase 0 scope: this is in-process logic. In Phase 4 the per-user daily limit is loaded from
the ``llm_calls`` ledger and reserved under a database row lock, so it holds across workers.
"""

import threading
from dataclasses import dataclass, field
from decimal import Decimal

ZERO = Decimal("0")


class BudgetExceededError(Exception):
    """Raised when a reservation would take a limit past its cap. No call may be made."""

    def __init__(self, limit_name: str, requested: Decimal, available: Decimal) -> None:
        self.limit_name = limit_name
        self.requested = requested
        self.available = available
        super().__init__(
            f"budget '{limit_name}' exceeded: requested ${requested}, available ${available}"
        )


@dataclass
class SpendLimit:
    """One cap, e.g. "audit 0193…" at $0.10 or "user 42 on 2026-12-07" at $0.50."""

    name: str
    limit_usd: Decimal
    spent_usd: Decimal = ZERO
    reserved_usd: Decimal = ZERO

    def __post_init__(self) -> None:
        if self.limit_usd <= ZERO:
            raise ValueError("limit_usd must be positive")
        if self.spent_usd < ZERO or self.reserved_usd < ZERO:
            raise ValueError("spent and reserved amounts cannot be negative")

    @property
    def available_usd(self) -> Decimal:
        return max(ZERO, self.limit_usd - self.spent_usd - self.reserved_usd)

    @property
    def exhausted(self) -> bool:
        return self.spent_usd >= self.limit_usd


@dataclass
class Reservation:
    amount_usd: Decimal
    limits: tuple[SpendLimit, ...]
    settled: bool = field(default=False)


class BudgetGuard:
    """Reserves and settles spend against several limits atomically."""

    def __init__(self, *limits: SpendLimit) -> None:
        if not limits:
            raise ValueError("BudgetGuard needs at least one limit")
        self._limits = limits
        self._lock = threading.Lock()

    def reserve(self, max_cost_usd: Decimal) -> Reservation:
        """Reserve a call's worst-case cost on every limit, or refuse the call."""
        if max_cost_usd <= ZERO:
            # A real model call always costs something; zero would mean the estimate is broken.
            raise ValueError("max_cost_usd must be positive")
        with self._lock:
            for limit in self._limits:
                if limit.exhausted or max_cost_usd > limit.available_usd:
                    raise BudgetExceededError(limit.name, max_cost_usd, limit.available_usd)
            for limit in self._limits:
                limit.reserved_usd += max_cost_usd
            return Reservation(amount_usd=max_cost_usd, limits=self._limits)

    def settle(self, reservation: Reservation, actual_cost_usd: Decimal) -> None:
        """Replace a reservation with the actual cost reported by the provider.

        The actual cost is always recorded, even if it is larger than the reservation
        (which would mean the estimate was wrong). Money already spent cannot be refused,
        and recording it makes sure no further calls are allowed.
        """
        if actual_cost_usd < ZERO:
            raise ValueError("actual_cost_usd cannot be negative")
        with self._lock:
            if reservation.settled:
                raise RuntimeError("reservation already settled")
            if reservation.limits is not self._limits:
                raise RuntimeError("reservation belongs to a different BudgetGuard")
            for limit in self._limits:
                limit.reserved_usd -= reservation.amount_usd
                limit.spent_usd += actual_cost_usd
            reservation.settled = True

    @property
    def limits(self) -> tuple[SpendLimit, ...]:
        return self._limits
