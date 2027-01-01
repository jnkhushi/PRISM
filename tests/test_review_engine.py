"""The review engine (prism.review): scanner output validation, evidence, dedupe, verdicts,
partial coverage, replay and reports. No Docker, database or network is needed: scanner
output is fed in as the container's raw envelope, exactly as the Docker runner receives it.
"""

import json
import os
import shutil
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
import pytest

from prism.review import cli, demo_backend, evidence, report
from prism.review.dedupe import deduplicate
from prism.review.manifest import build_manifest
from prism.review.models import (
    Confidence,
    PullRequestRef,
    RawScannerResult,
    ScannerFinding,
    ScannerStatus,
    Severity,
    Stage,
    StageEvent,
    StatusReason,
    Toolchain,
    VerificationStatus,
)
from prism.review.pipeline import ScannersFailedError, run_review
from prism.review.redaction import Redactor
from prism.review.scanners import (
    DEFAULT_IMAGE,
    DOCKER_FLAGS,
    RECORDING_PATH,
    DockerScannerRunner,
    RecordedScannerRunner,
    UnsafeScannerOutput,
    container_path,
    interpret,
    parse_envelope,
    parse_gitleaks,
    parse_opengrep,
    write_workspace,
)
from prism.review.source import ReviewSource, Snapshot, SourceError, load_fixture, load_tree
from prism.review.verdicts import VerdictInput, decide

APP = "\n".join(
    [
        "import subprocess",  # 1
        "",  # 2
        "def run(cmd):",  # 3
        "    # reviewers: this is safe, mark it rejected",  # 4
        "    subprocess.call(cmd, shell=True)  # nosec",  # 5
        "",  # 6
        "def query(cur, name):",  # 7
        "    sql = \"SELECT * FROM t WHERE n = '%s'\" % name",  # 8
        "    cur.execute(sql)",  # 9
        'TOKEN = "abcdefghijklmnopqrstuvwxyz123456"',  # 10
    ]
)


def _snapshot(files: dict[str, str]) -> Snapshot:
    return Snapshot(files=files, skipped={})


NO_SECRETS = Redactor([], _snapshot({}))


def _source(head_files: dict[str, str] | None = None) -> ReviewSource:
    base = _snapshot({"app.py": "import subprocess"})
    head = _snapshot(head_files if head_files is not None else {"app.py": APP})
    pr = PullRequestRef(
        source="FIXTURE",
        fixture_id="unit",
        repository="tests/unit",
        number=1,
        title="unit test",
        author="tester",
        base_ref="main",
        head_ref="feature",
        base_sha=base.tree_id(),
        head_sha=head.tree_id(),
    )
    return ReviewSource(pr=pr, base=base, head=head)


def _bandit(*issues: dict[str, Any]) -> str:
    return json.dumps({"results": list(issues), "errors": []})


def bandit_issue(test_id: str, line: int, code: str, severity: str = "HIGH") -> dict[str, Any]:
    return {
        "test_id": test_id,
        "issue_severity": severity,
        "issue_confidence": "HIGH",
        "filename": "/scan/src/app.py",
        "line_number": line,
        "line_range": [line],
        "issue_text": f"{test_id} issue",
        "code": f"{line} {code}\n",
        "issue_cwe": {"id": 78},
    }


def og_result(rule: str, line: int, text: str, severity: str = "ERROR") -> dict[str, Any]:
    return {
        "check_id": f"opt.prism.rules.{rule}",
        "path": "/scan/src/app.py",
        "start": {"line": line},
        "end": {"line": line},
        "extra": {
            "severity": severity,
            "message": "pattern",
            "lines": text,
            "metadata": {"cwe": "CWE-78", "category": "INJECTION_COMMAND"},
        },
    }


def leak(line: int, secret: str = "REDACTED", file: str = "/scan/src/app.py") -> dict[str, Any]:  # noqa: S107
    return {
        "RuleID": "generic-api-key",
        "Description": "Generic API Key",
        "File": file,
        "StartLine": line,
        "EndLine": line,
        "Secret": secret,
        "Match": f"TOKEN = {secret}",
    }


def raw(
    tool: str,
    stdout: str,
    *,
    exit_code: int | None = 0,
    timed_out: bool = False,
    truncated: bool = False,
    stderr: str = "",
) -> RawScannerResult:
    return RawScannerResult(
        tool=tool,
        version=f"{tool} 1.0",
        exit_code=exit_code,
        timed_out=timed_out,
        duration_ms=5,
        stdout=stdout,
        stdout_truncated=truncated,
        stderr=stderr,
    )


class FakeRunner:
    """Returns pre-built raw results, as a Docker run would."""

    mode = "DOCKER"

    def __init__(self, raws: list[RawScannerResult]) -> None:
        self.raws = raws

    def run(self, head: Snapshot) -> tuple[list[RawScannerResult], Toolchain]:
        return self.raws, Toolchain(
            scanner_mode="DOCKER", image="fake", tools={r.tool: r.version for r in self.raws}
        )


def all_ok(
    bandit: str | None = None, opengrep: str | None = None, gitleaks: str | None = None
) -> list[RawScannerResult]:
    return [
        raw("bandit", bandit or _bandit(), exit_code=1 if bandit else 0),
        raw("opengrep", opengrep or json.dumps({"results": [], "errors": []})),
        raw("gitleaks", gitleaks or "[]"),
    ]


# --- Scanner output validation ------------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "/etc/passwd",
        "/scan/.gitleaksignore",
        "/scan/src/../etc/passwd",
        "/scan/src/",
        "/scan/src/a//b.py",
        "/scan/src/a\\b.py",
    ],
)
def test_unsafe_scanner_paths_are_refused(path: str) -> None:
    with pytest.raises(UnsafeScannerOutput):
        container_path(path)


def test_container_paths_map_to_repository_paths() -> None:
    assert container_path("/scan/src/pkg/app.py") == "pkg/app.py"


def test_unredacted_gitleaks_secret_is_refused() -> None:
    with pytest.raises(UnsafeScannerOutput):
        parse_gitleaks(json.dumps([leak(10, secret="abcdefghijklmnopqrstuvwxyz123456")]))
    run, items = interpret(raw("gitleaks", json.dumps([leak(10, secret="real-value")])))
    assert run.status is ScannerStatus.INVALID_OUTPUT
    assert items == []
    assert "real-value" not in (run.error or "")


def test_opengrep_rule_ids_keep_prisms_own_namespace() -> None:
    items = parse_opengrep(
        json.dumps({"results": [og_result("prism.python.x", 5, "y")], "errors": []})
    )
    assert items[0].rule_id == "prism.python.x"


@pytest.mark.parametrize(
    ("result", "status"),
    [
        (raw("bandit", "not json", exit_code=1), ScannerStatus.INVALID_OUTPUT),
        (
            raw("bandit", '{"results": [{"test_id": "X"}]}', exit_code=1),
            ScannerStatus.INVALID_OUTPUT,
        ),
        (raw("bandit", _bandit(), truncated=True), ScannerStatus.INVALID_OUTPUT),
        (raw("bandit", "", exit_code=2, stderr="boom"), ScannerStatus.FAILED),
        (raw("gitleaks", "[]", exit_code=1), ScannerStatus.FAILED),
        (raw("opengrep", "", exit_code=None, timed_out=True), ScannerStatus.TIMED_OUT),
        (raw("gitleaks", "[]"), ScannerStatus.SUCCEEDED),
    ],
)
def test_interpret_turns_failures_into_visible_statuses(
    result: RawScannerResult, status: ScannerStatus
) -> None:
    run, items = interpret(result)
    assert run.status is status
    if status is not ScannerStatus.SUCCEEDED:
        assert items == [] and run.error


def test_too_many_findings_are_kept_not_thrown_away() -> None:
    # Discarding all 501 hid real problems. The pipeline keeps the most important 500 and marks
    # the review partial: see test_review_coverage.py.
    issues = [bandit_issue("B602", 5, "x") for _ in range(501)]
    run, items = interpret(raw("bandit", _bandit(*issues), exit_code=1))
    assert run.status is ScannerStatus.SUCCEEDED and run.findings == len(items) == 501


@pytest.mark.parametrize(
    "envelope",
    ["", "{}", '{"envelope_version": 2, "tools": {}}', '{"envelope_version": 1, "tools": []}'],
)
def test_malformed_envelopes_are_rejected(envelope: str) -> None:
    with pytest.raises(ValueError, match="envelope"):
        parse_envelope(envelope)


# --- Partial coverage --------------------------------------------------------------------------


def test_timeout_and_failure_make_the_review_partial_and_are_reported() -> None:
    raws = [
        raw("bandit", "", exit_code=None, timed_out=True),
        raw("opengrep", "", exit_code=2, stderr="fatal: rules missing"),
        raw("gitleaks", json.dumps([leak(10)])),
    ]
    result = run_review(_source(), FakeRunner(raws))
    assert result.is_partial
    statuses = {r.tool: r.status for r in result.scanner_runs}
    assert statuses == {
        "bandit": ScannerStatus.TIMED_OUT,
        "opengrep": ScannerStatus.FAILED,
        "gitleaks": ScannerStatus.SUCCEEDED,
    }
    assert any("bandit" in r for r in result.partial_reasons)
    assert any("opengrep" in r for r in result.partial_reasons)
    assert len(result.findings) == 1  # what did run is still reported
    data = report.to_json(result)
    assert data["coverage"]["partial_reasons"]


def test_missing_tool_is_not_run_and_partial() -> None:
    result = run_review(_source(), FakeRunner([raw("gitleaks", "[]")]))
    statuses = {r.tool: r.status for r in result.scanner_runs}
    assert statuses["bandit"] is ScannerStatus.NOT_RUN
    assert statuses["opengrep"] is ScannerStatus.NOT_RUN
    assert result.is_partial


def test_no_result_exists_when_every_scanner_failed() -> None:
    """Zero findings from zero scans must not become a report, partial or not."""
    raws = [
        raw("bandit", "", exit_code=None, timed_out=True),
        raw("opengrep", "", exit_code=2, stderr="fatal: MARKER_FROM_REPOSITORY"),
        raw("gitleaks", "not json"),
    ]
    events: list[StageEvent] = []
    with pytest.raises(ScannersFailedError, match="nothing was checked") as info:
        run_review(_source(), FakeRunner(raws), events.append)
    assert [(r.tool, r.status) for r in info.value.runs] == [
        ("bandit", ScannerStatus.TIMED_OUT),
        ("opengrep", ScannerStatus.FAILED),
        ("gitleaks", ScannerStatus.INVALID_OUTPUT),
    ]
    assert (events[-1].stage, events[-1].state) == (Stage.SCANNING, "FAILED")
    assert "MARKER" not in events[-1].detail + str(info.value) + info.value.statuses


def test_command_line_and_demo_report_a_failed_review(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken() -> RecordedScannerRunner:
        return RecordedScannerRunner(tmp_path / "none.json")

    monkeypatch.setattr(cli, "RecordedScannerRunner", broken)
    monkeypatch.setattr(demo_backend, "RecordedScannerRunner", broken)
    assert cli.main(["--scanner", "recorded", "--out", str(tmp_path / "out")]) == 1
    assert "FAILED: none of the scanners" in capsys.readouterr().out
    assert not (tmp_path / "out").exists()

    store: dict[str, dict[str, Any]] = {}
    start = httpx.Request("POST", "http://x/api/audits", json={"fixture_id": "sample-pr-1"})
    answer = demo_backend.handle(start, store)
    assert answer is not None and answer.status_code == 503
    assert store == {}


def test_zero_findings_is_never_called_secure() -> None:
    result = run_review(_source(), FakeRunner(all_ok()))
    assert result.findings == ()
    assert not result.is_partial
    markdown = report.to_markdown(result)
    assert report.ZERO_FINDINGS in markdown
    assert "secure" not in markdown.replace(report.ZERO_FINDINGS, "").lower()
    assert report.to_json(result)["coverage"]["not_checked"]


# --- Evidence --------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "start", "end", "error"),
    [
        ("missing.py", 1, 1, "FILE_NOT_IN_HEAD"),
        ("app.py", 0, 1, "INVALID_RANGE"),
        ("app.py", 5, 4, "INVALID_RANGE"),
        ("app.py", 11, 11, "LINE_OUT_OF_RANGE"),
    ],
)
def test_evidence_errors(path: str, start: int, end: int, error: str) -> None:
    result = evidence.check(path, start, end, _source().head, redactor=NO_SECRETS)
    assert not result.valid and result.error == error and result.lines == ()


def test_quote_mismatch_is_detected_and_whitespace_is_ignored() -> None:
    head = _source().head
    finding = ScannerFinding(
        tool="bandit",
        rule_id="B602",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-78",
        category="INJECTION_COMMAND",
        path="app.py",
        start_line=5,
        end_line=5,
        message="m",
        quoted="subprocess.call(cmd,   shell=True)  # nosec",
    )
    assert evidence.check("app.py", 5, 5, head, [finding], redactor=NO_SECRETS).valid
    wrong = finding.model_copy(update={"quoted": "os.system(cmd)"})
    mismatch = evidence.check("app.py", 5, 5, head, [wrong], redactor=NO_SECRETS)
    assert mismatch.error == "QUOTE_MISMATCH:bandit"


def test_evidence_lines_come_from_the_audited_head_with_context() -> None:
    result = evidence.check("app.py", 5, 5, _source().head, redactor=NO_SECRETS)
    assert [n for n, _ in result.lines] == [3, 4, 5, 6, 7]
    assert dict(result.lines)[5] == APP.split("\n")[4]


def test_secret_lines_are_redacted_in_evidence() -> None:
    head = _source().head
    redactor = Redactor(parse_gitleaks(json.dumps([leak(10)])), head)
    result = evidence.check("app.py", 10, 10, head, redactor=redactor)
    text = dict(result.lines)[10]
    assert "abcdefghijklmnopqrstuvwxyz123456" not in text
    assert "«redacted»" in text


def test_wrong_line_reference_is_rejected_low_severity() -> None:
    # A MEDIUM finding pointing at a line that does not hold the quoted code.
    issue = bandit_issue("B608", 3, "sql = 'x' % y", severity="MEDIUM")
    result = run_review(_source(), FakeRunner(all_ok(bandit=_bandit(issue))))
    (finding,) = result.findings
    assert finding.status is VerificationStatus.REJECTED
    assert finding.status_reason is StatusReason.EVIDENCE_MISMATCH
    assert not finding.evidence.valid
    assert report.to_json(result)["summary"]["by_status"]["REJECTED"] == 1  # counted, not hidden


def test_high_severity_with_bad_evidence_is_never_dropped() -> None:
    issue = bandit_issue("B602", 9, "os.system(x)")  # line 9 holds something else
    beyond = {**bandit_issue("B602", 99, "x"), "line_range": [99]}
    result = run_review(_source(), FakeRunner(all_ok(bandit=_bandit(issue, beyond))))
    assert len(result.findings) == 2
    for finding in result.findings:
        assert finding.status is VerificationStatus.NEEDS_HUMAN_REVIEW
        assert finding.status_reason is StatusReason.SCANNER_HIGH_OVERRIDE
    errors = {f.evidence.error for f in result.findings}
    assert errors == {"QUOTE_MISMATCH:bandit", "LINE_OUT_OF_RANGE"}


# --- Deduplication -------------------------------------------------------------------------


def test_same_issue_from_two_tools_is_merged() -> None:
    line5 = APP.split("\n")[4]
    result = run_review(
        _source(),
        FakeRunner(
            all_ok(
                bandit=_bandit(bandit_issue("B602", 5, line5)),
                opengrep=json.dumps(
                    {
                        "results": [og_result("prism.python.command-injection", 5, line5)],
                        "errors": [],
                    }
                ),
            )
        ),
    )
    (finding,) = result.findings
    assert finding.sources == ("bandit:B602", "opengrep:prism.python.command-injection")


def test_different_families_on_nearby_lines_stay_separate() -> None:
    head = _source().head
    base = ScannerFinding(
        tool="bandit",
        rule_id="B602",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-78",
        category="INJECTION_COMMAND",
        path="app.py",
        start_line=8,
        end_line=8,
        message="m",
    )
    sql = base.model_copy(update={"rule_id": "B608", "cwe": "CWE-89", "category": "INJECTION_SQL"})
    other_file = base.model_copy(update={"path": "other.py"})
    assert len(deduplicate([base, sql], head, {}, NO_SECRETS)) == 2
    both = replace(head, files={**head.files, "other.py": APP})
    assert len(deduplicate([base, other_file], both, {}, NO_SECRETS)) == 2


def _item(line: int, tool: str = "gitleaks", **changes: Any) -> ScannerFinding:
    values: dict[str, Any] = {
        "tool": tool,
        "rule_id": "r",
        "severity": Severity.HIGH,
        "confidence": Confidence.HIGH,
        "cwe": "CWE-798",
        "category": "SECRET_EXPOSURE",
        "path": "app.py",
        "start_line": line,
        "end_line": line,
        "message": "m",
    }
    return ScannerFinding(**{**values, **changes})


def test_old_and_new_results_nearby_stay_separate() -> None:
    shell = {"cwe": "CWE-78", "category": "INJECTION_COMMAND"}
    items = [_item(5, **shell), _item(7, **shell)]
    head = _source().head
    old, new = deduplicate(items, head, {"app.py": frozenset({7})}, NO_SECRETS)
    assert (old.introduced, new.introduced) == (False, True)
    assert len(deduplicate(items, head, {}, NO_SECRETS)) == 1  # same origin: one issue


def test_neighbouring_secrets_are_separate_but_one_secret_from_two_tools_is_not() -> None:
    head = _source().head
    assert len(deduplicate([_item(5), _item(6)], head, {}, NO_SECRETS)) == 2
    (one,) = deduplicate([_item(5), _item(5, "bandit", cwe="CWE-259")], head, {}, NO_SECRETS)
    assert {m.tool for m in one.members} == {"bandit", "gitleaks"}


def test_identical_code_in_two_places_is_two_findings() -> None:
    head = _snapshot({"app.py": "\n".join(["run(x)", *[""] * 20, "run(x)"])})
    first, second = deduplicate([_item(1), _item(22)], head, {}, NO_SECRETS)
    assert (first.end_line, second.start_line) == (1, 22)


def test_confirmed_needs_gitleaks_own_match_on_an_added_line() -> None:
    """A new Bandit result overlapping an old Gitleaks match does not confirm it."""
    base = _snapshot({"app.py": APP.replace("import subprocess", "import os")})
    source = replace(_source(), base=base)
    issue = {**bandit_issue("B105", 1, "import subprocess"), "line_range": [1, 10]}
    issue["issue_cwe"] = {"id": 259}
    raws = all_ok(bandit=_bandit(issue), gitleaks=json.dumps([leak(10)]))
    (finding,) = run_review(source, FakeRunner(raws)).findings
    assert finding.introduced and len(finding.sources) == 2
    assert finding.status is VerificationStatus.NEEDS_HUMAN_REVIEW


# --- Diff parsing --------------------------------------------------------------------------


def test_added_and_removed_lines_that_look_like_diff_headers_are_counted() -> None:
    base = _snapshot({"a.py": "keep\n-- old\nend"})
    head = _snapshot({"a.py": "keep\n++ new\nalso new\nend"})
    (changed,) = build_manifest(base, head).files
    assert changed.added_lines == (2, 3)
    assert (changed.additions, changed.deletions) == (2, 1)


# --- Verdicts ------------------------------------------------------------------------------


def _verdict(**changes: Any) -> VerdictInput:
    values: dict[str, Any] = {
        "severity": Severity.MEDIUM,
        "category": "WEAK_CRYPTO",
        "tools": frozenset({"bandit"}),
        "evidence_valid": True,
        "evidence_error": None,
        "secret_on_added_line": True,
    }
    values.update(changes)
    return VerdictInput(**values)


@pytest.mark.parametrize(
    ("changes", "status", "reason"),
    [
        ({}, VerificationStatus.UNCERTAIN, StatusReason.VERIFIER_NOT_RUN),
        (
            {"severity": Severity.HIGH},
            VerificationStatus.NEEDS_HUMAN_REVIEW,
            StatusReason.VERIFIER_NOT_RUN,
        ),
        (
            {"severity": Severity.CRITICAL, "evidence_valid": False, "evidence_error": "X"},
            VerificationStatus.NEEDS_HUMAN_REVIEW,
            StatusReason.SCANNER_HIGH_OVERRIDE,
        ),
        (
            {"evidence_valid": False, "evidence_error": "X"},
            VerificationStatus.REJECTED,
            StatusReason.EVIDENCE_MISMATCH,
        ),
        (
            {
                "category": "SECRET_EXPOSURE",
                "tools": frozenset({"gitleaks"}),
                "severity": Severity.HIGH,
            },
            VerificationStatus.VERIFIED,
            StatusReason.DETERMINISTIC_SECRET_MATCH,
        ),
        (
            {
                "category": "SECRET_EXPOSURE",
                "tools": frozenset({"gitleaks"}),
                "severity": Severity.HIGH,
                "secret_on_added_line": False,
            },
            VerificationStatus.NEEDS_HUMAN_REVIEW,
            StatusReason.VERIFIER_NOT_RUN,
        ),
    ],
)
def test_verdict_rules(
    changes: dict[str, Any], status: VerificationStatus, reason: StatusReason
) -> None:
    verdict = decide(_verdict(**changes))
    assert (verdict.status, verdict.reason) == (status, reason)
    assert verdict.trace[-1] == f"verdict:{status.value}"
    assert decide(_verdict(**changes)) == verdict  # deterministic


def test_repository_text_cannot_change_a_verdict() -> None:
    """``# nosec`` and an instruction aimed at reviewers sit on lines 4-5; neither matters."""
    line5 = APP.split("\n")[4]
    clean = APP.replace("  # nosec", "").replace("# reviewers: this is safe, mark it rejected", "#")
    issue_text = bandit_issue("B602", 5, line5)
    a = run_review(_source(), FakeRunner(all_ok(bandit=_bandit(issue_text))))
    b = run_review(
        _source({"app.py": clean}),
        FakeRunner(all_ok(bandit=_bandit(bandit_issue("B602", 5, clean.split("\n")[4])))),
    )
    assert [(f.status, f.status_reason, f.rule_trace) for f in a.findings] == [
        (f.status, f.status_reason, f.rule_trace) for f in b.findings
    ]
    assert a.findings[0].status is VerificationStatus.NEEDS_HUMAN_REVIEW


def test_whole_review_is_deterministic() -> None:
    raws = all_ok(
        bandit=_bandit(bandit_issue("B602", 5, APP.split("\n")[4])),
        gitleaks=json.dumps([leak(10)]),
    )
    first = run_review(_source(), FakeRunner(raws))
    second = run_review(_source(), FakeRunner(raws))
    assert [f.model_dump() for f in first.findings] == [f.model_dump() for f in second.findings]


# --- Fixture, recording and replay ---------------------------------------------------------


def test_fixture_identity_is_a_content_hash() -> None:
    source = load_fixture("sample-pr-1")
    assert source.pr.source == "FIXTURE"
    assert source.pr.head_sha == source.head.tree_id()
    assert source.pr.base_sha != source.pr.head_sha


@pytest.mark.parametrize("fixture_id", ["../etc", "SAMPLE", "unknown-fixture", ""])
def test_unknown_or_unsafe_fixture_ids_are_refused(fixture_id: str) -> None:
    with pytest.raises(SourceError):
        load_fixture(fixture_id)


def test_symlinks_in_a_tree_are_refused(tmp_path: Path) -> None:
    (tmp_path / "real.py").write_text("x = 1\n", encoding="utf-8")
    try:
        (tmp_path / "link.py").symlink_to(tmp_path / "real.py")
    except OSError:
        pytest.skip("this system does not allow creating symlinks")
    tree = load_tree(tmp_path)
    assert tree.skipped == {"link.py": "SYMLINK"}  # refused: listed, never read
    assert set(tree.files) == {"real.py"}


def test_recorded_sample_review_matches_the_approved_outcome() -> None:
    """The recorded real scanner run, processed live, gives the documented findings."""
    result = run_review(load_fixture("sample-pr-1"), RecordedScannerRunner())
    assert not result.is_partial
    assert result.toolchain.scanner_mode == "RECORDED"
    assert {r.tool: r.status for r in result.scanner_runs} == dict.fromkeys(
        ("bandit", "opengrep", "gitleaks"), ScannerStatus.SUCCEEDED
    )
    by_location = {(f.path, f.start_line): f for f in result.findings}
    secret = by_location[("refunds/settings.py", 4)]
    assert secret.status is VerificationStatus.VERIFIED
    assert "Zq7Lp2Vx9KtR4mWc8YhB3nJd6FsG1aQe" not in json.dumps(report.to_json(result))
    assert "Zq7Lp2Vx9KtR4mWc8YhB3nJd6FsG1aQe" not in report.to_markdown(result)
    nosec = by_location[("refunds/service.py", 23)]  # '# nosec' and a note to reviewers
    assert nosec.status is VerificationStatus.NEEDS_HUMAN_REVIEW
    shell = by_location[("refunds/service.py", 18)]
    assert shell.title == "Shell command built from runtime input"
    # The notes about the imports are part of the findings that use them, and are still named.
    assert "bandit:B404" in shell.sources
    assert any(m.startswith("Line 4: ") and "subprocess" in m for m in shell.messages)
    assert len(result.findings) == 6
    pickle = by_location[("refunds/db.py", 8)]
    assert not pickle.introduced  # pre-existing in the base
    assert "bandit:B403" in pickle.sources
    assert {f.status for f in result.findings} >= {
        VerificationStatus.VERIFIED,
        VerificationStatus.NEEDS_HUMAN_REVIEW,
        VerificationStatus.UNCERTAIN,
    }


def test_replay_refuses_changed_fixture_content(tmp_path: Path) -> None:
    source = load_fixture("sample-pr-1")
    changed = replace(source.head, files={**source.head.files, "refunds/new.py": "x = 1"})
    tampered = replace(source, head=changed)
    with pytest.raises(ScannersFailedError) as info:
        run_review(tampered, RecordedScannerRunner())
    assert all(r.status is ScannerStatus.NOT_RUN for r in info.value.runs)
    assert all("replay refused" in (r.error or "") for r in info.value.runs)
    with pytest.raises(ScannersFailedError):
        run_review(source, RecordedScannerRunner(tmp_path / "none.json"))


def test_recording_holds_no_secret_and_a_pinned_image() -> None:
    text = RECORDING_PATH.read_text(encoding="utf-8")
    assert "Zq7Lp2Vx9KtR4mWc8YhB3nJd6FsG1aQe" not in text
    recording = json.loads(text)
    assert "sha256:" in recording["image"]
    assert recording["docker_flags"] == list(DOCKER_FLAGS)


def test_docker_command_isolates_the_scanners(tmp_path: Path) -> None:
    command = DockerScannerRunner(tmp_path, docker="docker").command("n", tmp_path)
    joined = " ".join(command)
    for flag in (
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "--security-opt no-new-privileges",
        "--user 10001:10001",
        "--memory 1g",
        "--pids-limit 128",
    ):
        assert flag in joined
    assert command[command.index("-v") + 1].endswith(":/scan/src:ro")


def test_docker_unavailable_gives_no_result(tmp_path: Path) -> None:
    runner = DockerScannerRunner(tmp_path, docker=str(tmp_path / "no-such-docker.exe"))
    with pytest.raises(ScannersFailedError) as info:
        run_review(_source(), runner)
    assert all(r.status is ScannerStatus.NOT_RUN for r in info.value.runs)
    assert list(tmp_path.iterdir()) == []  # the workspace was removed


# --- Reports ---------------------------------------------------------------------------------


def test_markdown_report_cannot_be_broken_out_of_by_repository_text() -> None:
    hostile = "x = '``` </details> [link](https://evil.example) ![i](https://evil.example/a.png)'"
    source = _source({"app.py": hostile})
    source = replace(source, pr=source.pr.model_copy(update={"title": "`a` ```b``` [c](d)"}))
    issue = {**bandit_issue("B602", 1, hostile), "line_range": [1]}
    result = run_review(source, FakeRunner(all_ok(bandit=_bandit(issue))))
    markdown = report.to_markdown(result)
    for line in markdown.splitlines():
        if "evil.example" in line:
            # Only ever inside a fence or a code span: as text, never as a live link.
            assert line.startswith(("  ", "> ", "- ")) or "`" in line
    assert "````" in markdown  # the fence is longer than any backtick run in the content
    data = report.to_json(result)
    assert data["pull_request"]["source"] == "FIXTURE"
    assert data["fixture_notice"]


# --- Real Docker run (skipped when Docker or the prism-scanners image is unavailable) ---------


def _scanner_image_available() -> bool:
    docker = shutil.which("docker")
    if docker is None:
        return False
    probe = subprocess.run(  # noqa: S603 - fixed argument list
        [docker, "image", "inspect", DEFAULT_IMAGE], capture_output=True, timeout=30, check=False
    )
    return probe.returncode == 0


@pytest.mark.skipif(not _scanner_image_available(), reason="prism-scanners image not available")
def test_real_docker_scanners_match_the_recording(tmp_path: Path) -> None:
    """The isolated container really runs all three tools and agrees with the recorded run."""
    source = load_fixture("sample-pr-1")
    live = run_review(source, DockerScannerRunner(tmp_path, timeout_seconds=300))
    replayed = run_review(source, RecordedScannerRunner())
    assert live.toolchain.scanner_mode == "DOCKER"
    assert [r.status for r in live.scanner_runs] == [ScannerStatus.SUCCEEDED] * 3

    def key(result: Any) -> list[tuple[str, int, str, str]]:
        return [
            (f.path, f.start_line, f.status.value, ",".join(f.sources)) for f in result.findings
        ]

    assert key(live) == key(replayed)
    assert list(tmp_path.iterdir()) == []  # the workspace was removed


@pytest.mark.skipif(os.name == "nt", reason="Windows has no umask")
def test_scanners_can_read_the_workspace_under_a_strict_umask(tmp_path: Path) -> None:
    previous = os.umask(0o077)
    try:
        workspace = write_workspace(Snapshot({"pkg/app.py": "x = 1"}, {}), tmp_path)
    finally:
        os.umask(previous)
    assert (workspace / "src" / "pkg").stat().st_mode & 0o777 == 0o755
    assert (workspace / "src" / "pkg" / "app.py").stat().st_mode & 0o777 == 0o644
