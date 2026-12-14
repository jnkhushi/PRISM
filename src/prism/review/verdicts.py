"""Deterministic verdict rules for scanner findings (decision D3).

Derived from AGENT_ARCHITECTURE §8.4 with the verifier agent marked "not run" (agents wait on
O3). The rules read only structured fields: severity, category, tools, evidence result and
whether the PR added the line. Repository text (comments, ``# nosec``, strings) is never an
input here. Keeping it from hiding a result *before* this point is the scanner image's job.

    evidence invalid             -> REJECTED (EVIDENCE_MISMATCH)
                                    but HIGH+ -> NEEDS_HUMAN_REVIEW (SCANNER_HIGH_OVERRIDE)
    secret, gitleaks, added line -> VERIFIED (DETERMINISTIC_SECRET_MATCH, §8.5)
    severity HIGH+               -> NEEDS_HUMAN_REVIEW (VERIFIER_NOT_RUN)
    otherwise                    -> UNCERTAIN (VERIFIER_NOT_RUN)
"""

from dataclasses import dataclass

from prism.review.models import Severity, StatusReason, VerificationStatus


@dataclass(frozen=True)
class VerdictInput:
    severity: Severity
    category: str
    tools: frozenset[str]
    evidence_valid: bool
    evidence_error: str | None
    # Gitleaks' own match is on a line the PR added. Another result nearby is not enough.
    secret_on_added_line: bool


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
    trace.append("verifier:not_run")
    if high:
        trace += ["severity>=HIGH", "verdict:NEEDS_HUMAN_REVIEW"]
        return Verdict(
            VerificationStatus.NEEDS_HUMAN_REVIEW, StatusReason.VERIFIER_NOT_RUN, tuple(trace)
        )
    trace.append("verdict:UNCERTAIN")
    return Verdict(VerificationStatus.UNCERTAIN, StatusReason.VERIFIER_NOT_RUN, tuple(trace))
