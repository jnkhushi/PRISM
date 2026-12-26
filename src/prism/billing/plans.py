"""What each plan includes. Prices are settings, not code: see ``prism.core.config``.

A plan is a flat price per workspace. The limit is reviews per month, because a review is what
costs PRISM machine time; a team can add people freely.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Plan:
    id: str
    name: str
    monthly_reviews: int
    summary: str


EVALUATION = Plan("evaluation", "Evaluation", 10, "Try PRISM on real pull requests.")
PAID_PLANS = (
    Plan("team", "Team", 100, "For a small team with a few active repositories."),
    Plan("growth", "Growth", 400, "For a team that reviews every pull request."),
)
PLANS = {plan.id: plan for plan in (EVALUATION, *PAID_PLANS)}


def is_upgrade(current: str, wanted: str) -> bool:
    return PLANS[wanted].monthly_reviews > PLANS[current].monthly_reviews
