"""Plain-Python orchestration of one review (TECH_STACK D-03): fixed stage order, no framework.

INTAKE -> MANIFEST -> SCANNING -> EVIDENCE -> DEDUPLICATION -> VERDICTS -> REPORTING

A scanner that fails, times out or returns invalid output marks the review PARTIAL and the
review continues with what completed; the gap is listed in the result.
"""

from collections.abc import Callable
from datetime import UTC, datetime

from prism.review import dedupe, evidence, verdicts
from prism.review.manifest import added_lines_by_path, build_manifest
from prism.review.models import (
    Finding,
    ReviewResult,
    ScannerFinding,
    ScannerRun,
    ScannerStatus,
    Stage,
    StageEvent,
    Toolchain,
)
from prism.review.scanners import (
    TOOLS,
    ScannerReplayError,
    ScannerRunner,
    interpret,
    missing_tool,
)
from prism.review.source import ReviewSource

ENGINE_VERSION = "0.2.0"

NOT_CHECKED = (
    "Dependency vulnerabilities: OSV-Scanner is not part of this milestone.",
    "LLM investigation agents: disabled until decision O3 is approved.",
    "Independent verification agent: not built; verdicts use the scanner-only rules.",
    "Base commit not scanned: 'introduced' means the finding touches a line the PR added.",
    "Languages other than Python for code rules (Gitleaks scans every text file).",
)

TITLES = {
    "INJECTION_COMMAND": "Shell command built from runtime input",
    "INJECTION_SQL": "SQL query built with string formatting",
    "UNSAFE_DESERIALIZATION": "Unsafe deserialisation",
    "CRYPTO_WEAKNESS": "Weak cryptographic hash",
    "SECRET_EXPOSURE": "Possible hard-coded secret",
}
# Rules whose category title would overstate them (an import is not an injection).
RULE_TITLES = {
    "bandit:B403": "Import of the pickle module",
    "bandit:B404": "Import of the subprocess module",
    "bandit:B603": "Subprocess call without a shell; check where its input comes from",
    "bandit:B607": "Process started with a partial executable path",
}


def title_for(top: ScannerFinding) -> str:
    specific = RULE_TITLES.get(f"{top.tool}:{top.rule_id}")
    return specific or TITLES.get(top.category, top.message[:80])


EventSink = Callable[[StageEvent], None]


class _Events:
    def __init__(self, sink: EventSink | None) -> None:
        self.sink = sink
        self.items: list[StageEvent] = []

    def emit(self, stage: Stage, state: str, detail: str = "") -> None:
        event = StageEvent(
            seq=len(self.items) + 1,
            stage=stage,
            state=state,
            at=datetime.now(UTC).isoformat(timespec="milliseconds"),
            detail=detail,
        )
        self.items.append(event)
        if self.sink is not None:
            self.sink(event)


def _scan(
    source: ReviewSource, runner: ScannerRunner
) -> tuple[list[ScannerRun], list[ScannerFinding], Toolchain]:
    try:
        raws, toolchain = runner.run(source.head)
    except ScannerReplayError as exc:
        raws = [missing_tool(t, f"replay refused: {exc}") for t in TOOLS]
        toolchain = Toolchain(scanner_mode=runner.mode, image="unknown", tools={})
    by_tool = {r.tool: r for r in raws}
    runs: list[ScannerRun] = []
    findings: list[ScannerFinding] = []
    for tool in TOOLS:
        raw = by_tool.get(tool) or missing_tool(tool, "tool missing from scanner output")
        if raw.exit_code is None and not raw.timed_out:
            runs.append(
                ScannerRun(
                    tool=tool,
                    version=raw.version,
                    status=ScannerStatus.NOT_RUN,
                    exit_code=None,
                    duration_ms=raw.duration_ms,
                    findings=0,
                    error=raw.stderr[:300] or "not run",
                )
            )
            continue
        run, items = interpret(raw)
        runs.append(run)
        findings.extend(items)
    return runs, findings, toolchain


def run_review(
    source: ReviewSource, runner: ScannerRunner, on_event: EventSink | None = None
) -> ReviewResult:
    events = _Events(on_event)

    events.emit(Stage.INTAKE, "STARTED")
    events.emit(Stage.INTAKE, "DONE", f"head {source.pr.head_sha[:12]} ({source.pr.source})")

    events.emit(Stage.MANIFEST, "STARTED")
    manifest = build_manifest(source.base, source.head)
    added = added_lines_by_path(manifest)
    events.emit(
        Stage.MANIFEST,
        "DONE",
        f"{len(manifest.files)} changed files, +{manifest.total_additions} "
        f"-{manifest.total_deletions}",
    )

    events.emit(Stage.SCANNING, "STARTED", f"mode {runner.mode}")
    runs, raw_findings, toolchain = _scan(source, runner)
    failed = [r for r in runs if r.status is not ScannerStatus.SUCCEEDED]
    partial_reasons = [f"{r.tool}: {r.status.value} ({r.error})" for r in failed]
    events.emit(
        Stage.SCANNING,
        "PARTIAL" if failed else "DONE",
        f"{len(raw_findings)} scanner results; "
        + ", ".join(f"{r.tool} {r.status.value}" for r in runs),
    )

    events.emit(Stage.EVIDENCE, "STARTED")
    secret_lines: dict[str, set[int]] = {}
    for item in raw_findings:
        if item.category == "SECRET_EXPOSURE":
            secret_lines.setdefault(item.path, set()).update(
                range(item.start_line, item.end_line + 1)
            )
    checked = [
        (
            item,
            evidence.check(
                item.path,
                item.start_line,
                item.end_line,
                source.head,
                [item],
                frozenset(secret_lines.get(item.path, ())),
            ),
        )
        for item in raw_findings
    ]
    invalid = [item for item, result in checked if not result.valid]
    events.emit(
        Stage.EVIDENCE, "DONE", f"{len(checked) - len(invalid)} valid, {len(invalid)} failed"
    )

    events.emit(Stage.DEDUPLICATION, "STARTED")
    valid_items = [item for item, result in checked if result.valid]
    clusters = dedupe.deduplicate(valid_items, source.head)
    # Findings that failed the evidence gate are never merged into valid ones.
    failed_clusters = [
        dedupe.Cluster(
            dedupe.family(item),
            item.path,
            item.start_line,
            item.end_line,
            dedupe.fingerprint(item, source.head),
            [item],
        )
        for item in invalid
    ]
    events.emit(
        Stage.DEDUPLICATION,
        "DONE",
        f"{len(valid_items)} valid results merged into {len(clusters)} findings",
    )

    events.emit(Stage.VERDICTS, "STARTED")
    errors = {id(item): result.error for item, result in checked if not result.valid}
    drafts = []
    for cluster, is_valid in [(c, True) for c in clusters] + [(c, False) for c in failed_clusters]:
        members = cluster.members
        top = max(members, key=lambda m: (m.severity.rank, m.confidence.rank))
        lines = set(range(cluster.start_line, cluster.end_line + 1))
        introduced = bool(lines & added.get(cluster.path, frozenset()))
        if is_valid:
            ev = evidence.check(
                cluster.path,
                cluster.start_line,
                cluster.end_line,
                source.head,
                None,
                frozenset(secret_lines.get(cluster.path, ())),
            )
        else:
            ev = next(result for item, result in checked if item is members[0])
        verdict = verdicts.decide(
            verdicts.VerdictInput(
                severity=top.severity,
                category=top.category,
                tools=frozenset(m.tool for m in members),
                evidence_valid=ev.valid,
                evidence_error=ev.error or errors.get(id(members[0])),
                introduced=introduced,
            )
        )
        drafts.append((cluster, top, introduced, ev, verdict))
    drafts.sort(key=lambda d: (-d[1].severity.rank, d[0].path, d[0].start_line))
    findings = tuple(
        Finding(
            public_id=f"PRISM-{source.pr.head_sha[:4].upper()}-{n:03d}",
            fingerprint=cluster.fingerprint,
            category=top.category,
            cwe=top.cwe,
            title=title_for(top),
            severity=top.severity,
            confidence=max((m.confidence for m in cluster.members), key=lambda c: c.rank),
            path=cluster.path,
            start_line=cluster.start_line,
            end_line=cluster.end_line,
            introduced=introduced,
            sources=tuple(sorted({f"{m.tool}:{m.rule_id}" for m in cluster.members})),
            messages=tuple(dict.fromkeys(m.message for m in cluster.members)),
            evidence=ev,
            status=verdict.status,
            status_reason=verdict.reason,
            rule_trace=verdict.trace,
        )
        for n, (cluster, top, introduced, ev, verdict) in enumerate(drafts, start=1)
    )
    events.emit(Stage.VERDICTS, "DONE", f"{len(findings)} findings decided")

    events.emit(Stage.REPORTING, "STARTED")
    if not manifest.within_limits:
        partial_reasons.append("pull request exceeds the size limits")
    result = ReviewResult(
        pr=source.pr,
        manifest=manifest,
        toolchain=toolchain,
        scanner_runs=tuple(runs),
        findings=findings,
        events=(),
        is_partial=bool(partial_reasons),
        partial_reasons=tuple(partial_reasons),
        not_checked=NOT_CHECKED,
        engine_version=ENGINE_VERSION,
    )
    events.emit(Stage.REPORTING, "DONE", "report ready")
    return result.model_copy(update={"events": tuple(events.items)})
