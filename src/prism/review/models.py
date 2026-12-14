"""Typed records passed between review stages and stored as the audit's results.

Engine status names follow AGENT_ARCHITECTURE §8.4 (VERIFIED, NEEDS_HUMAN_REVIEW, UNCERTAIN,
REJECTED); the UI and reports show them as CONFIRMED, NEEDS_REVIEW, INCONCLUSIVE, REJECTED.
"""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {"HIGH": 2, "MEDIUM": 1, "LOW": 0}[self.value]


class VerificationStatus(StrEnum):
    VERIFIED = "VERIFIED"
    NEEDS_HUMAN_REVIEW = "NEEDS_HUMAN_REVIEW"
    UNCERTAIN = "UNCERTAIN"
    REJECTED = "REJECTED"


class StatusReason(StrEnum):
    EVIDENCE_MISMATCH = "EVIDENCE_MISMATCH"
    SCANNER_HIGH_OVERRIDE = "SCANNER_HIGH_OVERRIDE"
    DETERMINISTIC_SECRET_MATCH = "DETERMINISTIC_SECRET_MATCH"  # noqa: S105 - a reason code
    VERIFIER_NOT_RUN = "VERIFIER_NOT_RUN"
    VERIFIER_FAILED = "VERIFIER_FAILED"
    BUDGET_EXHAUSTED = "BUDGET_EXHAUSTED"
    VERIFIER_CONFIRMED = "VERIFIER_CONFIRMED"
    VERIFIER_REFUTED = "VERIFIER_REFUTED"
    VERIFIER_DISAGREES_WITH_HIGH = "VERIFIER_DISAGREES_WITH_HIGH"
    VERIFIER_UNDETERMINED = "VERIFIER_UNDETERMINED"


class ScannerStatus(StrEnum):
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    INVALID_OUTPUT = "INVALID_OUTPUT"
    NOT_RUN = "NOT_RUN"


class Stage(StrEnum):
    INTAKE = "INTAKE"
    MANIFEST = "MANIFEST"
    SCANNING = "SCANNING"
    EVIDENCE = "EVIDENCE"
    DEDUPLICATION = "DEDUPLICATION"
    VERDICTS = "VERDICTS"
    REPORTING = "REPORTING"


STAGE_ORDER: tuple[Stage, ...] = tuple(Stage)


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class PullRequestRef(_Frozen):
    """What was audited. For fixtures the SHAs are content hashes of the trees, not Git SHAs.

    For GitHub, ``base_sha`` is the tip of the base branch and ``merge_base_sha`` is the commit
    the changes are measured from, so later commits on the base branch never look like the PR's.
    """

    source: str  # "FIXTURE" or "GITHUB"
    fixture_id: str | None = None
    repository: str
    number: int
    title: str  # untrusted text
    author: str
    base_ref: str
    head_ref: str
    base_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    head_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    merge_base_sha: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}$")


class ChangedFile(_Frozen):
    path: str
    status: str  # added | modified | removed | renamed | unknown (content not read)
    previous_path: str | None = None  # renamed files: the path at the merge base
    additions: int
    deletions: int
    is_python: bool
    added_lines: tuple[int, ...] = ()
    content_sha256: str | None = None  # head content; None when removed
    excluded_reason: str | None = None
    diff: str = ""  # unified diff text (untrusted)


class Manifest(_Frozen):
    files: tuple[ChangedFile, ...]
    total_additions: int
    total_deletions: int
    head_file_count: int
    limits: dict[str, int]
    within_limits: bool
    notes: tuple[str, ...] = ()


class RawScannerResult(_Frozen):
    """One tool's raw run inside the scanner container, before any parsing."""

    tool: str
    version: str
    exit_code: int | None
    timed_out: bool
    duration_ms: int
    stdout: str
    stdout_truncated: bool
    stderr: str


class ScannerFinding(_Frozen):
    """A scanner result after schema validation and mapping to PRISM's scales."""

    tool: str
    rule_id: str
    severity: Severity
    confidence: Confidence
    cwe: str | None
    category: str
    path: str
    start_line: int
    end_line: int
    message: str
    quoted: str | None = None  # the tool's own copy of the flagged line, when it gives one
    # Values the tool revealed, used only to redact them. Never dumped, printed or stored.
    secret_values: tuple[str, ...] = Field(default=(), exclude=True, repr=False)


class ScannerRun(_Frozen):
    tool: str
    version: str
    status: ScannerStatus
    exit_code: int | None
    duration_ms: int
    findings: int
    error: str | None = None
    # Files the tool said it could not read. Its silence about them proves nothing.
    unreadable: tuple[str, ...] = ()


class EvidenceResult(_Frozen):
    valid: bool
    error: str | None = None
    start_line: int
    end_line: int
    # Lines shown as evidence (with a little context), secrets redacted.
    lines: tuple[tuple[int, str], ...] = ()


class Finding(_Frozen):
    public_id: str
    fingerprint: str
    category: str
    cwe: str | None
    title: str
    severity: Severity
    confidence: Confidence
    path: str
    start_line: int
    end_line: int
    introduced: bool  # True when a scanner result in this finding touches a line the PR added
    sources: tuple[str, ...]  # "tool:rule_id"
    messages: tuple[str, ...]  # scanner messages (tool text, not repository text)
    evidence: EvidenceResult
    status: VerificationStatus
    status_reason: StatusReason
    rule_trace: tuple[str, ...]


class StageEvent(_Frozen):
    seq: int
    stage: Stage
    state: str  # STARTED | DONE | PARTIAL | FAILED
    at: str  # ISO 8601 UTC
    detail: str = ""


class Toolchain(_Frozen):
    scanner_mode: str  # DOCKER | RECORDED
    image: str
    tools: dict[str, str]  # tool -> version
    recorded_at: str | None = None  # RECORDED mode: when the replayed run happened
    rules: str = "PRISM-owned Opengrep rules (MIT); no Semgrep registry rules"


class ReviewResult(_Frozen):
    pr: PullRequestRef
    manifest: Manifest
    toolchain: Toolchain
    scanner_runs: tuple[ScannerRun, ...]
    findings: tuple[Finding, ...]
    events: tuple[StageEvent, ...]
    is_partial: bool
    partial_reasons: tuple[str, ...]
    not_checked: tuple[str, ...]
    # Attempts in the repository to silence a scanner. All were ignored; listed for people.
    ignored_suppressions: tuple[str, ...] = ()
    engine_version: str
