"""Plain-Python orchestration of one review (TECH_STACK D-03): fixed stage order, no framework.

INTAKE -> MANIFEST -> SCANNING -> EVIDENCE -> DEDUPLICATION -> VERDICTS -> REPORTING

A scanner that fails, times out or returns invalid output marks the review PARTIAL and the
review continues with what completed; the gap is listed in the result. When no scanner completes
there is no result at all: ``run_review`` raises ``ScannersFailedError``.
"""

import codecs
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from prism.review import dedupe, evidence, suppression, verdicts
from prism.review.manifest import added_lines_by_path, build_manifest
from prism.review.models import (
    Finding,
    Manifest,
    ReviewResult,
    ScannerFinding,
    ScannerRun,
    ScannerStatus,
    Severity,
    Stage,
    StageEvent,
    Toolchain,
)
from prism.review.redaction import Redactor
from prism.review.scanners import (
    MAX_FINDINGS_PER_TOOL,
    TOOLS,
    ScannerReplayError,
    ScannerRunner,
    interpret,
    missing_tool,
    unread_files,
)
from prism.review.source import ReviewSource, Snapshot
from prism.review.verification import (
    CheckedVerification,
    Verifier,
    build_pack,
    check_outcome,
    priority,
)

ENGINE_VERSION = "0.7.0"

NOT_CHECKED = (
    "Dependency vulnerabilities: PRISM has no dependency scanner yet.",
    "LLM investigation agents: disabled until decision O3 is approved.",
    "Base commit not scanned: 'introduced' means the finding touches a line the PR added.",
    "Request data that reaches a dangerous call through another function, class or file.",
    "Missing sign-in or permission checks, and mistakes in business logic.",
    "Languages other than Python for code rules (Gitleaks scans text files).",
    "Secrets in places Gitleaks skips by default, such as lock files and node_modules.",
)
NOT_CHECKED_GITHUB = (
    "Files this pull request does not change, so a problem that spans both is not traced.",
    "Commits inside the pull request: only its final state is scanned, not its history.",
)
MAX_LISTED_PATHS = 20

TITLES = {
    "INJECTION_COMMAND": "Shell command built from runtime input",
    "INJECTION_SQL": "SQL query built with string formatting",
    "UNSAFE_DESERIALIZATION": "Unsafe deserialisation",
    "CRYPTO_WEAKNESS": "Weak cryptographic hash",
    "SECRET_EXPOSURE": "Possible hard-coded secret",
    "INJECTION_CODE": "Python code built from runtime input",
    "INJECTION_TEMPLATE": "Template built from request data",
    "PATH_TRAVERSAL": "File path that may leave its folder",
    "SSRF": "Server request to an address from request data",
    "OPEN_REDIRECT": "Redirect to an address from request data",
    "AUTHN_AUTHZ": "Token accepted without checking its signature",
    "INSECURE_CONFIG": "TLS certificate checks weakened or off",
}
# Rules whose category title would overstate or misname them (an import is not an injection).
RULE_TITLES = {
    "bandit:B102": "Use of exec; check where the code comes from",
    "bandit:B202": "Archive unpacked without checking the paths inside it",
    "bandit:B304": "Weak cipher",
    "bandit:B305": "Weak cipher mode",
    "bandit:B307": "Use of eval; check where the expression comes from",
    "bandit:B310": "URL opened with urllib; check who controls the address",
    "bandit:B403": "Import of the pickle module",
    "bandit:B404": "Import of the subprocess module",
    "bandit:B413": "Import of the unmaintained PyCrypto library",
    "bandit:B502": "Outdated TLS or SSL version",
    "bandit:B503": "Outdated TLS or SSL version as a default",
    "bandit:B504": "TLS version not set",
    "bandit:B601": "Command run over SSH; check where it comes from",
    "bandit:B603": "Subprocess call without a shell; check where its input comes from",
    "bandit:B604": "Function called with shell=True; check where the command comes from",
    "bandit:B606": "Process started without a shell; check where its input comes from",
    "bandit:B607": "Process started with a partial executable path",
    "bandit:B609": "Shell command with a wildcard",
    "bandit:B610": "Django extra() query; check where its parts come from",
    "bandit:B611": "Django RawSQL query; check where its parts come from",
}
# Bandit gives these LOW when the command is a fixed text.
FIXED_COMMAND_RULES = frozenset({"bandit:B602", "bandit:B605"})


def title_for(top: ScannerFinding) -> str:
    rule = f"{top.tool}:{top.rule_id}"
    if rule in FIXED_COMMAND_RULES and top.severity is Severity.LOW:
        return "Shell command with fixed text"
    specific = RULE_TITLES.get(rule)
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
    source: ReviewSource, runner: ScannerRunner, added: dict[str, frozenset[int]]
) -> tuple[list[ScannerRun], list[ScannerFinding], Toolchain, int]:
    try:
        raws, toolchain = runner.run(source.head)
    except ScannerReplayError as exc:
        raws = [missing_tool(t, f"replay refused: {exc}") for t in TOOLS]
        toolchain = Toolchain(scanner_mode=runner.mode, image="unknown", tools={})
    by_tool = {r.tool: r for r in raws}
    runs: list[ScannerRun] = []
    findings: list[ScannerFinding] = []
    test_asserts = 0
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
        if run.status is ScannerStatus.SUCCEEDED and (
            unread := unread_files(tool, raw.stdout, source.head)
        ):
            both = tuple(sorted({*run.unreadable, *unread}))
            run = run.model_copy(update={"unreadable": both})
        items, dropped = _without_test_asserts(items)
        test_asserts += dropped
        if len(items) > MAX_FINDINGS_PER_TOOL:
            run = run.model_copy(
                update={
                    "error": f"{len(items)} results; only the {MAX_FINDINGS_PER_TOOL} most "
                    "important are in this report"
                }
            )
            items = _most_important(items, added)
        runs.append(run)
        findings.extend(items)
    return runs, findings, toolchain, test_asserts


def _is_test_file(path: str) -> bool:
    *folders, name = path.split("/")
    return (
        bool({"test", "tests"} & set(folders))
        or name == "conftest.py"
        or (name.startswith("test_") and name.endswith(".py"))
        or name.endswith("_test.py")
    )


def _without_test_asserts(
    items: list[ScannerFinding],
) -> tuple[list[ScannerFinding], int]:
    """Drop Bandit's "assert used" note (B101) in test files, and say how many were dropped.

    ``assert`` is how tests are written. A real pull request to Flask produced about 300 of
    these and buried everything else. Only this one rule is dropped, so nothing is hidden by
    placing code in a folder called tests.
    """
    kept = [
        f
        for f in items
        if not (f.tool == "bandit" and f.rule_id == "B101" and _is_test_file(f.path))
    ]
    return kept, len(items) - len(kept)


def _most_important(
    items: list[ScannerFinding], added: dict[str, frozenset[int]]
) -> list[ScannerFinding]:
    """The results to keep when a tool reports too many: the PR's own lines, then severity."""
    ranked = sorted(
        items,
        key=lambda f: (not dedupe.touches(f, added), -f.severity.rank, f.path, f.start_line),
    )
    return ranked[:MAX_FINDINGS_PER_TOOL]


_CODING = re.compile(r"[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")  # as in PEP 263
_ONE_BYTE = ("ascii", "iso8859", "cp125", "koi8", "mac")


def _misread(text: str) -> str | None:
    """The encoding a Python file declares, when Python reads other code there than PRISM does.

    PRISM reads files as UTF-8. Under another encoding, such as UTF-7, a comment can hide code.
    """
    for line in text.removeprefix("\ufeff").split("\n")[:2]:
        if match := _CODING.match(line):
            try:
                codec = codecs.lookup(match.group(1)).name
            except LookupError:
                return None  # Python refuses such a file, and the scanners report it unread
            if codec in ("utf-8", "utf-8-sig"):
                return None
            harmless = codec.startswith(_ONE_BYTE) and text.isascii()
            return None if harmless else codec
        if line.strip() and not line.lstrip().startswith("#"):
            return None
    return None


def _paths(items: Sequence[str]) -> str:
    more = len(items) - MAX_LISTED_PATHS
    return ", ".join(items[:MAX_LISTED_PATHS]) + (f" and {more} more" if more > 0 else "")


def _not_python(manifest: Manifest) -> tuple[str, ...]:
    """Say how much of the change only the secret scan covers."""
    read = [f for f in manifest.files if f.excluded_reason is None and f.status != "removed"]
    others = [f.path for f in read if not f.is_python]
    stubs = [f.path for f in read if f.path.endswith(".pyi")]
    notes = (f"Bandit does not read type stubs: {_paths(stubs)}",) if stubs else ()
    if not others:
        return notes
    if len(others) == len(read):
        return (
            "This pull request changes no Python file that PRISM could read, so the code rules had "
            f"nothing to check. Only the secret scan covers: {_paths(others)}",
        )
    return (
        *notes,
        f"{len(others)} of {len(read)} changed files are not Python, so only the secret scan "
        f"covers them: {_paths(others)}",
    )


def _coverage_gaps(manifest: Manifest, runs: list[ScannerRun], head: Snapshot) -> list[str]:
    """Changed files nobody checked properly. Each makes the review PARTIAL."""
    changed = {f.path for f in manifest.files}
    gaps = []
    for run in runs:
        unread = [p for p in run.unreadable if p in changed]
        if unread:
            shown = ", ".join(unread[:MAX_LISTED_PATHS])
            more = len(unread) - MAX_LISTED_PATHS
            gaps.append(
                f"{run.tool} could not read {len(unread)} changed file(s), so it found nothing "
                f"in them: {shown}" + (f" and {more} more" if more > 0 else "")
            )
        if run.status is ScannerStatus.SUCCEEDED and run.error:
            gaps.append(f"{run.tool}: {run.error}")
    for file in manifest.files:
        text = head.files.get(file.path) if file.is_python else None
        if text is not None and (codec := _misread(text)):
            gaps.append(
                f"{file.path} declares the encoding {codec}, so its code may differ from what was "
                "scanned and shown"
            )
    for reason, text in (
        ("TOO_LARGE", "are too large to scan"),
        ("UNSAFE_PATH", "have names PRISM cannot store safely"),
    ):
        paths = [f.path for f in manifest.files if f.excluded_reason == reason]
        if paths:
            gaps.append(
                f"{len(paths)} changed file(s) {text}: " + ", ".join(paths[:MAX_LISTED_PATHS])
            )
    return gaps


def _top(cluster: dedupe.Cluster) -> ScannerFinding:
    """The result that names the finding. An import only does so when nothing else is as serious."""
    return max(
        cluster.members,
        key=lambda m: (m.severity.rank, not dedupe.is_import_note(m), m.confidence.rank),
    )


def _messages(cluster: dedupe.Cluster) -> tuple[str, ...]:
    """What the tools said. An import may be far away, so its line is given, too."""
    said = [m.message for m in cluster.members]
    said += [f"Line {m.start_line}: {m.message}" for m in cluster.imports]
    return tuple(dict.fromkeys(said))


def _verify(
    verifier: Verifier | None,
    clusters: list[dedupe.Cluster],
    source: ReviewSource,
    redactor: Redactor,
) -> dict[int, CheckedVerification]:
    """Ask the verifier about each finding that needs a judgement, most important first."""
    if verifier is None:
        return {}
    # Secrets are decided by rule, and a verifier has no business seeing one.
    open_ones = [c for c in clusters if _top(c).category != "SECRET_EXPOSURE"]
    open_ones.sort(key=lambda c: priority(_top(c).severity, c.introduced))
    out = {}
    for cluster in open_ones:
        top = _top(cluster)
        pack = build_pack(
            category=top.category,
            cwe=top.cwe,
            title=title_for(top),
            path=cluster.path,
            start_line=cluster.start_line,
            end_line=cluster.end_line,
            source=source,
            redactor=redactor,
        )
        out[id(cluster)] = check_outcome(verifier.verify(pack), pack)
    return out


class ScannersFailedError(Exception):
    """No scanner finished, so nothing was checked. There is no result to trust or to report."""

    def __init__(self, runs: Sequence[ScannerRun], toolchain: Toolchain) -> None:
        super().__init__("none of the scanners could finish, so nothing was checked")
        self.runs = tuple(runs)
        self.toolchain = toolchain

    @property
    def statuses(self) -> str:
        """Names and outcomes only: a scanner's own error text can quote the repository."""
        return ", ".join(f"{r.tool} {r.status.value}" for r in self.runs)


NO_VERIFIER = "Independent verification agent: not run; verdicts use the scanner-only rules."


def run_review(
    source: ReviewSource,
    runner: ScannerRunner,
    on_event: EventSink | None = None,
    verifier: Verifier | None = None,
) -> ReviewResult:
    """``verifier`` is None in every deployment until decision O3 (see ``prism.llm``).

    Raises ``ScannersFailedError`` when no scanner finished: a report without a single scan
    behind it would look like a review that found nothing.
    """
    events = _Events(on_event)

    events.emit(Stage.INTAKE, "STARTED")
    events.emit(Stage.INTAKE, "DONE", f"head {source.pr.head_sha[:12]} ({source.pr.source})")

    events.emit(Stage.MANIFEST, "STARTED")
    manifest = build_manifest(source.base, source.head, source.renames)
    added = added_lines_by_path(manifest)
    ignored = suppression.find(source.head, added)
    events.emit(
        Stage.MANIFEST,
        "DONE",
        f"{len(manifest.files)} changed files, +{manifest.total_additions} "
        f"-{manifest.total_deletions}",
    )

    events.emit(Stage.SCANNING, "STARTED", f"mode {runner.mode}")
    runs, raw_findings, toolchain, test_asserts = _scan(source, runner, added)
    # From here on, nothing a tool or the repository wrote is kept without passing this.
    redactor = Redactor(raw_findings, source.head)
    raw_findings = [
        f.model_copy(update={"message": redactor.text(f.message)}) for f in raw_findings
    ]
    runs = [r.model_copy(update={"error": redactor.text(r.error)}) if r.error else r for r in runs]
    failed = [r for r in runs if r.status is not ScannerStatus.SUCCEEDED]
    if len(failed) == len(runs):
        failure = ScannersFailedError(runs, toolchain)
        events.emit(Stage.SCANNING, "FAILED", failure.statuses)
        raise failure
    partial_reasons = [f"{r.tool}: {r.status.value} ({r.error})" for r in failed]
    partial_reasons += [redactor.text(gap) for gap in _coverage_gaps(manifest, runs, source.head)]
    events.emit(
        Stage.SCANNING,
        "PARTIAL" if partial_reasons else "DONE",
        f"{len(raw_findings)} scanner results; "
        + ", ".join(f"{r.tool} {r.status.value}" for r in runs),
    )

    events.emit(Stage.EVIDENCE, "STARTED")
    checked = [
        (
            item,
            evidence.check(
                item.path,
                item.start_line,
                item.end_line,
                source.head,
                [item],
                redactor=redactor,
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
    clusters = dedupe.deduplicate(valid_items, source.head, added, redactor)
    clusters = dedupe.fold_imports(clusters, source.head)
    # Findings that failed the evidence gate are never merged into valid ones.
    failed_clusters = [
        dedupe.Cluster(
            dedupe.family(item),
            item.path,
            item.start_line,
            item.end_line,
            dedupe.fingerprint(item, source.head, redactor),
            dedupe.touches(item, added),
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
    verified = _verify(verifier, clusters, source, redactor)
    drafts = []
    for cluster, is_valid in [(c, True) for c in clusters] + [(c, False) for c in failed_clusters]:
        members = cluster.members
        top = _top(cluster)
        if is_valid:
            ev = evidence.check(
                cluster.path,
                cluster.start_line,
                cluster.end_line,
                source.head,
                redactor=redactor,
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
                secret_on_added_line=any(
                    m.tool == "gitleaks" and dedupe.touches(m, added) for m in members
                ),
                introduced=cluster.introduced,
                verification=verified.get(id(cluster)),
            )
        )
        drafts.append((cluster, top, ev, verdict))
    # What this pull request adds comes first: that is what its reviewer has to decide about.
    drafts.sort(
        key=lambda d: (not d[0].introduced, -d[1].severity.rank, d[0].path, d[0].start_line)
    )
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
            introduced=cluster.introduced,
            sources=tuple(
                sorted({f"{m.tool}:{m.rule_id}" for m in cluster.members + cluster.imports})
            ),
            messages=_messages(cluster),
            evidence=ev,
            status=verdict.status,
            status_reason=verdict.reason,
            rule_trace=verdict.trace,
        )
        for n, (cluster, top, ev, verdict) in enumerate(drafts, start=1)
    )
    events.emit(Stage.VERDICTS, "DONE", f"{len(findings)} findings decided")

    events.emit(Stage.REPORTING, "STARTED")
    if not manifest.within_limits:
        changed = manifest.total_additions + manifest.total_deletions
        partial_reasons.append(
            f"pull request exceeds the size limits: {len(manifest.files)} files and {changed} "
            f"changed lines; the limits are {manifest.limits['max_files']} and "
            f"{manifest.limits['max_changed_lines']}"
        )
    result = ReviewResult(
        pr=source.pr,
        # Diffs are source code and may hold secrets; nothing after this stage needs them.
        manifest=manifest.model_copy(
            update={"files": tuple(f.model_copy(update={"diff": ""}) for f in manifest.files)}
        ),
        toolchain=toolchain,
        scanner_runs=tuple(runs),
        findings=findings,
        events=(),
        is_partial=bool(partial_reasons),
        partial_reasons=tuple(partial_reasons),
        not_checked=tuple(redactor.text(note) for note in _not_python(manifest))
        + NOT_CHECKED
        + ((NO_VERIFIER,) if verifier is None else ())
        + (NOT_CHECKED_GITHUB if source.pr.source == "GITHUB" else ())
        + (
            (f"{test_asserts} plain 'assert' notes in test files were left out (Bandit B101).",)
            if test_asserts
            else ()
        ),
        ignored_suppressions=ignored,
        engine_version=ENGINE_VERSION,
    )
    events.emit(Stage.REPORTING, "DONE", "report ready")
    return result.model_copy(update={"events": tuple(events.items)})
