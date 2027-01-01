"""Coverage honesty: what a review could not read or show is reported, never silent.

A clean-looking result is only useful if the reader can tell "checked and found nothing" from
"not checked". Each test here is a way those two used to look the same.
"""

import json
import time

import pytest
from test_review_engine import (
    APP,
    FakeRunner,
    _bandit,
    _snapshot,
    _source,
    all_ok,
    bandit_issue,
    raw,
)

from prism.review import report
from prism.review.evidence import MAX_LINE_CHARS
from prism.review.manifest import build_manifest
from prism.review.models import Severity
from prism.review.pipeline import ScannersFailedError, run_review
from prism.review.scanners import (
    MAX_FINDINGS_PER_TOOL,
    RecordedScannerRunner,
    interpret,
    unread_files,
)
from prism.review.source import ReviewSource, Snapshot, load_fixture


def _bandit_errors(*paths: str) -> str:
    return json.dumps({"results": [], "errors": [{"filename": p, "reason": "x"} for p in paths]})


def test_changed_file_a_scanner_could_not_parse_makes_the_review_partial() -> None:
    source = _source({"app.py": "def broken(:\n"})
    result = run_review(source, FakeRunner(all_ok(_bandit_errors("/scan/src/app.py"))))
    assert result.is_partial
    (reason,) = result.partial_reasons
    assert "bandit could not read 1 changed file" in reason and "app.py" in reason
    assert "app.py" in report.to_markdown(result)


def test_unparsed_file_outside_the_pull_request_does_not_make_it_partial() -> None:
    result = run_review(_source(), FakeRunner(all_ok(_bandit_errors("/scan/src/other.py"))))
    assert not result.is_partial
    assert result.scanner_runs[0].unreadable == ("other.py",)


def test_opengrep_errors_are_counted_even_without_a_file_name() -> None:
    out = json.dumps({"results": [], "errors": [{"message": "rule failed"}]})
    result = run_review(_source(), FakeRunner(all_ok(opengrep=out)))
    assert result.is_partial and "without naming a file" in result.partial_reasons[0]


def test_unreadable_path_outside_the_tree_is_refused() -> None:
    run, _ = interpret(raw("bandit", _bandit_errors("/etc/passwd")))
    assert run.status.value == "INVALID_OUTPUT"


def test_too_many_results_keep_the_important_ones_and_say_so() -> None:
    quiet = [bandit_issue("B101", 1, "import subprocess", "LOW")] * MAX_FINDINGS_PER_TOOL
    loud = bandit_issue("B602", 5, "    subprocess.call(cmd, shell=True)  # nosec")
    result = run_review(_source(), FakeRunner(all_ok(_bandit(*quiet, loud))))
    assert result.is_partial
    assert f"{MAX_FINDINGS_PER_TOOL + 1} results" in result.partial_reasons[0]
    assert result.scanner_runs[0].findings == MAX_FINDINGS_PER_TOOL + 1
    assert any(f.severity is Severity.HIGH and f.start_line == 5 for f in result.findings)


def test_oversized_changed_file_makes_the_review_partial() -> None:
    source = _source()
    head = Snapshot(files=source.head.files, skipped={"big.py": "TOO_LARGE", "logo.png": "BINARY"})
    result = run_review(ReviewSource(source.pr, source.base, head), FakeRunner(all_ok()))
    (reason,) = result.partial_reasons
    assert "big.py" in reason and "logo.png" not in reason
    excluded = {e["path"] for e in report.to_json(result)["coverage"]["excluded"]}
    assert excluded == {"big.py", "logo.png"}


def test_file_whose_head_was_skipped_is_not_listed_as_removed() -> None:
    manifest = build_manifest(_snapshot({"a.py": "x"}), Snapshot({}, {"a.py": "TOO_LARGE"}))
    (only,) = manifest.files
    assert (only.status, only.deletions) == ("unknown", 0)


def test_renamed_file_counts_only_its_real_changes() -> None:
    body = "\n".join(f"line_{n} = {n}" for n in range(20))
    base = _snapshot({"old.py": body})
    head = _snapshot({"new.py": body + "\nadded = 1"})
    (moved,) = build_manifest(base, head, {"new.py": "old.py"}).files
    assert (moved.status, moved.path, moved.previous_path) == ("renamed", "new.py", "old.py")
    assert moved.added_lines == (21,) and moved.deletions == 0
    # A rename claim that does not match the content on both sides is ignored.
    assert len(build_manifest(base, head, {"new.py": "nowhere.py"}).files) == 2


def test_very_long_evidence_lines_are_cut_after_redaction() -> None:
    long_call = "subprocess.call(cmd, shell=True)  #" + "x" * 5000
    issue = bandit_issue("B602", 1, long_call)
    result = run_review(_source({"app.py": long_call}), FakeRunner(all_ok(_bandit(issue))))
    ((_, shown),) = result.findings[0].evidence.lines
    assert len(shown) < MAX_LINE_CHARS + 60 and "more characters" in shown


@pytest.mark.parametrize("lines", [5000, 120_000])
def test_hostile_diffs_finish_quickly(lines: int) -> None:
    """Untrusted input must not tie up the worker: difflib alone can take hours on this."""
    base = "\n".join(str(n % 130) for n in range(lines))
    head = "\n".join(str((n * 7) % 130) for n in range(lines))
    started = time.monotonic()
    build_manifest(_snapshot({"a.py": base}), _snapshot({"a.py": head}))
    assert time.monotonic() - started < 20


def test_large_diff_fallback_marks_new_lines_as_added() -> None:
    old = [f"a{n}" for n in range(6000)]
    new = [f"b{n}" for n in range(3)] + list(reversed(old))
    (f,) = build_manifest(
        _snapshot({"a.py": "\n".join(old)}), _snapshot({"a.py": "\n".join(new)})
    ).files
    assert f.added_lines == (1, 2, 3)


def test_github_reviews_state_that_unchanged_files_were_not_read() -> None:
    source = _source({"app.py": APP})
    pr = source.pr.model_copy(update={"source": "GITHUB", "merge_base_sha": "c" * 40})
    result = run_review(ReviewSource(pr, source.base, source.head), FakeRunner(all_ok()))
    assert any("does not change" in item for item in result.not_checked)
    assert f"Merge base: `{'c' * 40}`" in report.to_markdown(result)
    assert "Fixture review" not in report.to_markdown(result)


# --- Signal: what a reviewer sees first -----------------------------------------------------------


def _at(path: str, test_id: str, line: int, code: str, severity: str = "LOW") -> dict[str, object]:
    return {**bandit_issue(test_id, line, code, severity), "filename": f"/scan/src/{path}"}


def test_asserts_in_test_files_are_left_out_and_counted() -> None:
    files = {
        "tests/test_app.py": "assert 1\npickle.loads(x)",
        "app.py": "assert user",
        "latest.py": "assert 1",
    }
    issues = [
        _at("tests/test_app.py", "B101", 1, "assert 1"),
        _at("tests/test_app.py", "B301", 2, "pickle.loads(x)"),  # every other rule still counts
        _at("app.py", "B101", 1, "assert user"),  # outside tests, assert can be a real problem
        _at("latest.py", "B101", 1, "assert 1"),
    ]
    result = run_review(_source(files), FakeRunner(all_ok(_bandit(*issues))))
    assert {(f.path, f.sources[0]) for f in result.findings} == {
        ("tests/test_app.py", "bandit:B301"),
        ("app.py", "bandit:B101"),
        ("latest.py", "bandit:B101"),
    }
    assert any(item.startswith("1 plain 'assert'") for item in result.not_checked)
    assert result.scanner_runs[0].findings == 4  # what the tool itself reported is unchanged


def test_findings_the_pull_request_adds_come_first() -> None:
    files = {"app.py": "import subprocess\nnew = 1"}
    issues = [
        bandit_issue("B404", 1, "import subprocess", "HIGH"),  # already there before
        bandit_issue("B105", 2, "new = 1", "LOW"),
    ]
    result = run_review(_source(files), FakeRunner(all_ok(_bandit(*issues))))
    assert [f.introduced for f in result.findings] == [True, False]
    text = report.to_markdown(result)
    assert text.index("this pull request adds: 1") < text.index("Already there before: 1")


# --- A scanner's silence counts only for the files it read ----------------------------------------


def _bandit_read(*paths: str) -> str:
    read = {f"/scan/src/{p}": {"loc": 1} for p in paths}
    return json.dumps({"results": [], "errors": [], "metrics": {**read, "_totals": {"loc": 1}}})


def _opengrep_read(*paths: str, **extra: object) -> str:
    scanned = [f"/scan/src/{p}" for p in paths]
    return json.dumps({"results": [], "errors": [], "paths": {"scanned": scanned}, **extra})


def test_tools_that_name_every_file_are_complete() -> None:
    files = {"app.py": "x = 1", "pkg/__init__.py": "", "notes.md": "text"}
    read = ("app.py", "pkg/__init__.py")
    result = run_review(
        _source(files), FakeRunner(all_ok(_bandit_read(*read), _opengrep_read(*read)))
    )
    assert not result.is_partial


@pytest.mark.parametrize("tool", ["bandit", "opengrep"])
def test_a_scan_that_read_nothing_does_not_look_clean(tool: str) -> None:
    """For example when the scanner's user may not open the folder: no error, and no results."""
    bandit = _bandit_read() if tool == "bandit" else _bandit_read("app.py")
    opengrep = _opengrep_read() if tool == "opengrep" else _opengrep_read("app.py")
    result = run_review(_source(), FakeRunner(all_ok(bandit, opengrep)))
    (reason,) = result.partial_reasons
    assert reason == (
        f"{tool} could not read 1 changed file(s), so it found nothing in them: app.py"
    )


def test_type_stubs_are_only_expected_from_the_tool_that_reads_them() -> None:
    files = {"app.pyi": "x: int"}
    result = run_review(_source(files), FakeRunner(all_ok(_bandit_read(), _opengrep_read())))
    (reason,) = result.partial_reasons
    assert reason.startswith("opengrep could not read 1")
    assert "Bandit does not read type stubs: app.pyi" in result.not_checked


def test_rules_that_did_not_run_make_the_review_partial() -> None:
    out = _opengrep_read("app.py", skipped_rules=[{"rule_id": "a"}, {"rule_id": "b"}])
    result = run_review(_source(), FakeRunner(all_ok(opengrep=out)))
    assert result.partial_reasons == ("opengrep: the tool did not run 2 of its rules",)


@pytest.mark.parametrize("out", ["", "null", "{}"])
def test_a_missing_secret_report_is_not_a_clean_one(out: str) -> None:
    """Gitleaks writes ``[]`` when it finds nothing. ``null`` used to stop the whole review."""
    raws = [*all_ok()[:2], raw("gitleaks", out)]
    result = run_review(_source(), FakeRunner(raws))
    assert result.is_partial
    assert result.scanner_runs[2].status.value == "INVALID_OUTPUT"
    with pytest.raises(ScannersFailedError):
        run_review(_source(), FakeRunner([raw(t, out) for t in ("bandit", "opengrep", "gitleaks")]))


def test_the_recorded_real_scan_names_every_file() -> None:
    """The check reads the real tools' own lists, as they were recorded."""
    head = load_fixture("sample-pr-1").head
    raws, _ = RecordedScannerRunner().run(head)
    for one in raws:
        assert unread_files(one.tool, one.stdout, head) == ()
        more = Snapshot({**head.files, "late.py": "x = 1"}, {})
        expected = () if one.tool == "gitleaks" else ("late.py",)
        assert unread_files(one.tool, one.stdout, more) == expected
