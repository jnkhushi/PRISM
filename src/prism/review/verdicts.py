"""Deterministic verdict rules for scanner findings (decision D3).

Derived from AGENT_ARCHITECTURE §8.4. Today no verifier runs (it waits on O3), so every review
takes the "not run" branch. The rules read only structured fields: severity, category, tools,
evidence result, whether the PR added the line, and answers already checked against evidence.
Repository text (comments, ``# nosec``, strings) is never an input here. Keeping it from hiding
a result *before* this point is the scanner image's job.

    evidence invalid             -> REJECTED (EVIDENCE_MISMATCH)
                                    but HIGH+ -> NEEDS_HUMAN_REVIEW (SCANNER_HIGH_OVERRIDE)
    secret, gitleaks, added line -> VERIFIED (DETERMINISTIC_SECRET_MATCH, §8.5)
    no verifier answer           -> NEEDS_HUMAN_REVIEW if HIGH+, else UNCERTAIN
    verifier refutes, evidenced  -> NEEDS_HUMAN_REVIEW if HIGH+, else REJECTED
    verifier confirms, evidenced -> VERIFIED (only for lines the PR added)
    anything else                -> NEEDS_HUMAN_REVIEW if HIGH+, else UNCERTAIN
"""

from dataclasses import dataclass

from prism.review.models import Severity, StatusReason, VerificationStatus
from prism.review.verification import (
    CheckedVerification,
    VerifierState,
    confirms,
    refuting_answer,
)


@dataclass(frozen=True)
class VerdictInput:
    severity: Severity
    category: str
    tools: frozenset[str]
    evidence_valid: bool
    evidence_error: str | None
    # Gitleaks' own match is on a line the PR added. Another result nearby is not enough.
    secret_on_added_line: bool
    introduced: bool = False
    verification: CheckedVerification | None = None  # None: no verifier ran


@dataclass(frozen=True)
class Verdict:
    status: VerificationStatus
    reason: StatusReason
    trace: tuple[str, ...]


def decide(item: VerdictInput) -> Verdict:
    high = item.severity.rank >= Severity.HIGH.rank
    if not item.evidence_valid:
        gate = f"evidence_gate:fail({item.evidence_error})"
        if high:
            return Verdict(
                VerificationStatus.NEEDS_HUMAN_REVIEW,
                StatusReason.SCANNER_HIGH_OVERRIDE,
                (gate, "severity>=HIGH:never_discarded", "verdict:NEEDS_HUMAN_REVIEW"),
            )
        return Verdict(
            VerificationStatus.REJECTED,
            StatusReason.EVIDENCE_MISMATCH,
            (gate, "verdict:REJECTED"),
        )
    trace = ["evidence_gate:pass"]
    secret = item.category == "SECRET_EXPOSURE" and "gitleaks" in item.tools
    if secret and item.secret_on_added_line:
        trace += ["secret_matched_on_added_line", "verdict:VERIFIED"]
        return Verdict(
            VerificationStatus.VERIFIED, StatusReason.DETERMINISTIC_SECRET_MATCH, tuple(trace)
        )

    def undecided(reason: StatusReason) -> Verdict:
        """Not proven and not refuted: a person decides when it is serious."""
        if high:
            trace.extend(["severity>=HIGH", "verdict:NEEDS_HUMAN_REVIEW"])
            return Verdict(VerificationStatus.NEEDS_HUMAN_REVIEW, reason, tuple(trace))
        trace.append("verdict:UNCERTAIN")
        return Verdict(VerificationStatus.UNCERTAIN, reason, tuple(trace))

    checked = item.verification
    if checked is None:
        trace.append("verifier:not_run")
        return undecided(StatusReason.VERIFIER_NOT_RUN)
    if checked.state is VerifierState.BUDGET_EXHAUSTED:
        trace.append("verifier:budget_exhausted")
        return undecided(StatusReason.BUDGET_EXHAUSTED)
    if checked.state is VerifierState.FAILED:
        trace.append("verifier:failed")
        return undecided(StatusReason.VERIFIER_FAILED)
    trace.append(f"verifier:{checked.claim_holds}")
    if checked.discarded:
        trace.append(f"answers_without_valid_evidence:{checked.discarded}")
    refutation = refuting_answer(checked)
    if checked.claim_holds == "REFUTED" and refutation is not None:
        trace.append(refutation)
        if high:
            return undecided(StatusReason.VERIFIER_DISAGREES_WITH_HIGH)
        trace.append("verdict:REJECTED")
        return Verdict(VerificationStatus.REJECTED, StatusReason.VERIFIER_REFUTED, tuple(trace))
    if confirms(checked, introduced=item.introduced):
        trace += ["path_exists,not_sanitized,reachable,introduced", "verdict:VERIFIED"]
        return Verdict(VerificationStatus.VERIFIED, StatusReason.VERIFIER_CONFIRMED, tuple(trace))
    return undecided(StatusReason.VERIFIER_UNDETERMINED)
