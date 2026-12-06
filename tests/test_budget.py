import threading
from decimal import Decimal

import pytest

from prism.core.budget import BudgetExceededError, BudgetGuard, SpendLimit

D = Decimal


def make_guard(audit: str = "0.10", user_day: str = "0.50") -> BudgetGuard:
    return BudgetGuard(
        SpendLimit("audit", D(audit)),
        SpendLimit("user-day", D(user_day)),
    )


def test_reservation_within_limits_is_allowed() -> None:
    guard = make_guard()

    r = guard.reserve(D("0.04"))
    guard.settle(r, D("0.03"))

    audit, user_day = guard.limits
    assert audit.spent_usd == D("0.03")
    assert audit.reserved_usd == 0
    assert user_day.spent_usd == D("0.03")


def test_call_that_could_exceed_audit_cap_is_refused() -> None:
    guard = make_guard(audit="0.10")
    guard.settle(guard.reserve(D("0.08")), D("0.08"))

    with pytest.raises(BudgetExceededError) as exc:
        guard.reserve(D("0.03"))  # 0.08 + 0.03 > 0.10

    assert exc.value.limit_name == "audit"
    assert exc.value.available == D("0.02")


def test_tightest_limit_wins() -> None:
    # The user has already spent most of the day's budget in other audits.
    guard = BudgetGuard(
        SpendLimit("audit", D("0.10")),
        SpendLimit("user-day", D("0.50"), spent_usd=D("0.48")),
    )

    with pytest.raises(BudgetExceededError) as exc:
        guard.reserve(D("0.05"))

    assert exc.value.limit_name == "user-day"


def test_refused_reservation_changes_nothing() -> None:
    guard = BudgetGuard(SpendLimit("audit", D("0.10")), SpendLimit("user-day", D("0.02")))

    with pytest.raises(BudgetExceededError):
        guard.reserve(D("0.05"))

    assert all(limit.reserved_usd == 0 for limit in guard.limits)


def test_outstanding_reservations_count_against_the_limit() -> None:
    guard = make_guard(audit="0.10")
    guard.reserve(D("0.06"))  # call still in flight

    with pytest.raises(BudgetExceededError):
        guard.reserve(D("0.06"))


def test_overspend_is_recorded_and_stops_all_further_calls() -> None:
    guard = make_guard(audit="0.10")
    r = guard.reserve(D("0.09"))
    guard.settle(r, D("0.12"))  # estimate was wrong; the money is spent anyway

    audit, _ = guard.limits
    assert audit.spent_usd == D("0.12")
    assert audit.exhausted
    with pytest.raises(BudgetExceededError):
        guard.reserve(D("0.0001"))


def test_failed_call_settled_at_zero_releases_the_reservation() -> None:
    guard = make_guard(audit="0.10")
    guard.settle(guard.reserve(D("0.09")), D("0"))

    guard.reserve(D("0.09"))  # allowed again


def test_settling_twice_is_an_error() -> None:
    guard = make_guard()
    r = guard.reserve(D("0.01"))
    guard.settle(r, D("0.01"))

    with pytest.raises(RuntimeError):
        guard.settle(r, D("0.01"))


@pytest.mark.parametrize("amount", ["0", "-0.01"])
def test_non_positive_reservation_is_rejected(amount: str) -> None:
    with pytest.raises(ValueError):
        make_guard().reserve(D(amount))


def test_limit_must_be_positive() -> None:
    with pytest.raises(ValueError):
        SpendLimit("audit", D("0"))


def test_concurrent_reservations_never_exceed_the_cap() -> None:
    guard = make_guard(audit="0.10", user_day="1.00")
    granted: list[Decimal] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            r = guard.reserve(D("0.01"))
        except BudgetExceededError:
            return
        with lock:
            granted.append(r.amount_usd)

    threads = [threading.Thread(target=worker) for _ in range(50)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert sum(granted) == D("0.10")
    assert len(granted) == 10
