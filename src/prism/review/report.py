"""JSON and Markdown reports built from a ReviewResult.

Repository-derived text (PR title, paths, code) appears in Markdown only inside code spans or
fenced blocks whose fence is longer than any backtick run in the content, so it cannot break
out into Markdown or HTML.
"""

import re
from collections import Counter
from typing import Any

from prism.review.models import ReviewResult, VerificationStatus

DISPLAY = {
    VerificationStatus.VERIFIED: "CONFIRMED",
    VerificationStatus.NEEDS_HUMAN_REVIEW: "NEEDS_REVIEW",
    VerificationStatus.UNCERTAIN: "INCONCLUSIVE",
    VerificationStatus.REJECTED: "REJECTED",
}
REASON_TEXT = {
    "EVIDENCE_MISMATCH": "The reported location does not match the audited commit.",
    "SCANNER_HIGH_OVERRIDE": (
        "The evidence check failed, but a high-severity scanner result is never discarded."
    ),
    "DETERMINISTIC_SECRET_MATCH": "A secret pattern matched on a line this pull request added.",
    "VERIFIER_NOT_RUN": "Evidence is real, but no independent verifier has run yet.",
    "VERIFIER_FAILED": "Evidence is real, but the independent verifier gave no usable answer.",
    "BUDGET_EXHAUSTED": (
        "Evidence is real, but the spending limit was reached before it was verified."
    ),
    "VERIFIER_CONFIRMED": (
        "An independent verifier tried to disprove this and could not; its evidence was checked."
    ),
    "VERIFIER_REFUTED": (
        "An independent verifier found evidence that this is not a problem; it was checked."
    ),
    "VERIFIER_DISAGREES_WITH_HIGH": "The independent verifier disagrees with the scanner.",
    "VERIFIER_UNDETERMINED": "The independent verifier could not settle this with evidence.",
}
STATUS_TEXT = {
    VerificationStatus.NEEDS_HUMAN_REVIEW: (
        " A high-severity result is never dismissed automatically, so a person must decide."
    ),
    VerificationStatus.UNCERTAIN: " Without proof either way it stays inconclusive.",
}


UNDECIDED = frozenset(
    {
        "VERIFIER_NOT_RUN",
        "VERIFIER_FAILED",
        "BUDGET_EXHAUSTED",
        "VERIFIER_DISAGREES_WITH_HIGH",
        "VERIFIER_UNDETERMINED",
    }
)


def explain(status: VerificationStatus, reason: str) -> str:
    """Plain-language reason for a status, as shown in reports and the UI."""
    extra = STATUS_TEXT.get(status, "") if reason in UNDECIDED else ""
    return REASON_TEXT[reason] + extra


ZERO_FINDINGS = "Zero findings is not a statement that the code is secure."


def to_json(result: ReviewResult) -> dict[str, Any]:
    status_counts = Counter(DISPLAY[f.status] for f in result.findings)
    return {
        "report_version": 1,
        "engine_version": result.engine_version,
        "pull_request": result.pr.model_dump(mode="json"),
        "fixture_notice": (
            "Fixture review: a controlled sample pull request, not a GitHub repository."
            if result.pr.source == "FIXTURE"
            else None
        ),
        "summary": {
            "findings": len(result.findings),
            "by_status": {label: status_counts.get(label, 0) for label in DISPLAY.values()},
            "by_severity": dict(Counter(f.severity.value for f in result.findings)),
            "introduced_by_pr": sum(f.introduced for f in result.findings),
            "pre_existing": sum(not f.introduced for f in result.findings),
            "is_partial": result.is_partial,
            "statement": ZERO_FINDINGS,
        },
        "coverage": {
            "changed_files": len(result.manifest.files),
            "head_files_scanned": result.manifest.head_file_count,
            "excluded": [
                {"path": f.path, "reason": f.excluded_reason}
                for f in result.manifest.files
                if f.excluded_reason
            ],
            "within_limits": result.manifest.within_limits,
            "partial_reasons": list(result.partial_reasons),
            "not_checked": list(result.not_checked),
            "ignored_suppressions": list(result.ignored_suppressions),
        },
        "toolchain": result.toolchain.model_dump(mode="json"),
        "scanners": [r.model_dump(mode="json") for r in result.scanner_runs],
        "findings": [
            {
                **f.model_dump(mode="json"),
                "display_status": DISPLAY[f.status],
                "status_explanation": explain(f.status, f.status_reason.value),
            }
            for f in result.findings
        ],
        "events": [e.model_dump(mode="json") for e in result.events],
    }


def _code_span(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * (longest + 1)
    return f"{fence} {text} {fence}"


def _fence(text: str) -> str:
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


def to_markdown(result: ReviewResult) -> str:
    data = to_json(result)
    pr = result.pr
    out = ["# PRISM review report", ""]
    if pr.source == "FIXTURE":
        out += [
            "> **Fixture review.** A controlled sample pull request, not a GitHub repository.",
            "",
        ]
    out += [
        f"- Pull request: {_code_span(pr.repository)} #{pr.number}: {_code_span(pr.title)}",
        f"- Head: `{pr.head_sha}`  Base: `{pr.base_sha}`"
        + (f"  Merge base: `{pr.merge_base_sha}`" if pr.merge_base_sha else ""),
        f"- Scanner mode: {result.toolchain.scanner_mode}"
        f"  Image: {_code_span(result.toolchain.image)}",
        f"- Engine: {result.engine_version}",
        f"- Partial: {'yes' if result.is_partial else 'no'}",
        "",
        "## Summary",
        "",
        "| Status | Count |",
        "|---|---|",
    ]
    out += [f"| {label} | {count} |" for label, count in data["summary"]["by_status"].items()]
    out += ["", f"_{ZERO_FINDINGS}_", "", "## Scanners", ""]
    out += ["| Tool | Version | Status | Findings |", "|---|---|---|---|"]
    for run in result.scanner_runs:
        out.append(
            f"| {run.tool} | {_code_span(run.version)} | {run.status.value} | {run.findings} |"
        )
    if result.partial_reasons:
        out += ["", "**Incomplete coverage:**", ""]
        out += [f"- {_code_span(reason)}" for reason in result.partial_reasons]
    if result.ignored_suppressions:
        out += ["", "**Attempts to silence scanners (all ignored):**", ""]
        out += [f"- {_code_span(notice)}" for notice in result.ignored_suppressions]
    out += ["", "## Findings", ""]
    if not result.findings:
        out.append("No findings were produced.")
    previous: bool | None = None
    for f in result.findings:
        if f.introduced is not previous:  # findings are sorted: this pull request's come first
            previous = f.introduced
            count = sum(g.introduced is f.introduced for g in result.findings)
            where = "On lines this pull request adds" if f.introduced else "Already there before"
            out += [f"**{where}: {count}**", ""]
        evidence = "\n".join(f"{n:>4}  {text}" for n, text in f.evidence.lines)
        out += [
            f"### {f.public_id}: {f.title}",
            "",
            f"- Status: **{DISPLAY[f.status]}** ({f.status_reason.value})",
            f"- Why: {explain(f.status, f.status_reason.value)}",
            f"- Severity: {f.severity.value}  Confidence: {f.confidence.value}"
            f"  CWE: {f.cwe or 'n/a'}",
            f"- Location: {_code_span(f'{f.path}:{f.start_line}-{f.end_line}')}"
            f" ({'introduced by this PR' if f.introduced else 'pre-existing'})",
            f"- Sources: {', '.join(_code_span(s) for s in f.sources)}",
            f"- Rule trace: {_code_span(' > '.join(f.rule_trace))}",
            "",
        ]
        if evidence:
            out += [_fence(evidence), ""]
        elif f.evidence.error:
            out += [f"Evidence check failed: {_code_span(f.evidence.error)}", ""]
    out += ["## Not checked", ""]
    out += [f"- {item}" for item in result.not_checked]
    return "\n".join(out) + "\n"
