"""What each plan includes. Prices are settings, not code: see ``prism.core.config``.

A plan is a flat price per workspace. The limit is reviews per month, because a review is what
costs PRISM machine time; a team can add people freely.
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    id: str
    name: str
    monthly_reviews: int
    summary: str


EVALUATION = Plan("evaluation", "Evaluation", 10, "Try PRISM on real pull requests.")
PAID_PLANS = (
    Plan("solo", "Solo", 40, "For one developer with a few pull requests a week."),
    Plan("team", "Team", 100, "For a small team with a few active repositories."),
    Plan("growth", "Growth", 400, "For a team that reviews every pull request."),
)
PLANS = {plan.id: plan for plan in (EVALUATION, *PAID_PLANS)}


# Currencies without a smaller unit: 500 means 500, not 5.00.
WHOLE_CURRENCIES = frozenset({"JPY", "KRW", "VND", "CLP", "ISK", "XAF", "XOF", "UGX", "PYG"})
_PRICE = re.compile(r"([A-Z]{3}) (\d{1,7})(?:\.(\d{2}))? per month")


def read_price(text: str) -> tuple[str, int] | None:
    """Currency and amount in its smallest unit from "USD 29 per month", or None.

    One fixed form, so that the price customers read can be compared with the one they pay.
    """
    found = _PRICE.fullmatch(text)
    if found is None:
        return None
    currency, whole, part = found.groups()
    if currency in WHOLE_CURRENCIES:
        return None if part else (currency, int(whole))
    return currency, int(whole) * 100 + int(part or 0)


def is_upgrade(current: str, wanted: str) -> bool:
    return PLANS[wanted].monthly_reviews > PLANS[current].monthly_reviews
