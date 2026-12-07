"""How the engine's finding statuses are shown to people.

The engine's verdict model (DATA_MODEL ``findings.verification_status``) is unchanged:
VERIFIED, REJECTED, UNCERTAIN, NEEDS_HUMAN_REVIEW. This module only maps those to the
labels the UI shows. An unknown status is never guessed into a friendlier one: it is shown
as INCONCLUSIVE with its raw value, so a new engine state can't silently look confirmed or
rejected.
"""

from dataclasses import dataclass
from typing import Literal

DisplayVerdict = Literal["CONFIRMED", "NEEDS_REVIEW", "REJECTED", "INCONCLUSIVE"]


@dataclass(frozen=True)
class VerdictStyle:
    label: DisplayVerdict
    icon: str
    css: str  # suffix of the --prism-verdict-* token / .prism-verdict-* class
    meaning: str


VERDICTS: dict[str, VerdictStyle] = {
    "VERIFIED": VerdictStyle(
        "CONFIRMED",
        "▲",
        "verified",
        "Evidence checked against the audited commit; the claim holds.",
    ),
    "NEEDS_HUMAN_REVIEW": VerdictStyle(
        "NEEDS_REVIEW", "!", "review", "Evidence is real but a rule requires a person to decide."
    ),
    "REJECTED": VerdictStyle(
        "REJECTED",
        "✕",
        "rejected",
        "The claim failed the evidence check or was refuted. Counted, not hidden.",
    ),
    "UNCERTAIN": VerdictStyle(
        "INCONCLUSIVE",
        "?",
        "uncertain",
        "Verification could not finish (limits, refusals, missing data).",
    ),
}

DISPLAY_ORDER: tuple[str, ...] = ("VERIFIED", "NEEDS_HUMAN_REVIEW", "UNCERTAIN", "REJECTED")


def present(engine_status: str) -> tuple[VerdictStyle, str | None]:
    """The display style for an engine status, plus a note when the status is unknown."""
    style = VERDICTS.get(engine_status)
    if style is not None:
        return style, None
    return VERDICTS["UNCERTAIN"], f"Unrecognised status: {engine_status[:40]}"
