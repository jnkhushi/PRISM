"""The evaluation's own arithmetic, its labels, and that published numbers match a real run."""

import json
import re
from pathlib import Path
from typing import Any

import pytest

from prism.evaluation.cases import CASES, HOSTILE
from prism.evaluation.run import dataset_id, evaluate, evidence_is_real, matches, source_for
from prism.review.models import RawScannerResult, Toolchain
from prism.review.pipeline import run_review
from prism.review.source import Snapshot
from prism_ui.views import EVAL_OTHER, EVAL_RESULTS

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "docs" / "evaluation"


def _raw(tool: str, stdout: str) -> RawScannerResult:
    return RawScannerResult(
        tool=tool,
        version="1",
        exit_code=0,
        timed_out=False,
        duration_ms=1,
        stdout=stdout,
        stdout_truncated=False,
        stderr="",
    )


class OneAnswer:
    """Always reports the same Bandit result, wherever the case puts its code."""

    mode = "DOCKER"

    def __init__(self, test_id: str, line: int, cwe: int) -> None:
        self.issue = {
            "test_id": test_id,
            "issue_severity": "HIGH",
            "issue_confidence": "HIGH",
            "line_number": line,
            "line_range": [line],
            "issue_text": "text",
            "issue_cwe": {"id": cwe},
        }

    def run(self, head: Snapshot) -> tuple[list[RawScannerResult], Toolchain]:
        path = next(iter(head.files))
        results = [{**self.issue, "filename": f"/scan/src/{path}"}]
        raws = [
            _raw("bandit", json.dumps({"results": results, "errors": []})),
            _raw("opengrep", json.dumps({"results": [], "errors": []})),
            _raw("gitleaks", "[]"),
        ]
        return raws, Toolchain(scanner_mode="DOCKER", image="test", tools={})


def _case(name: str) -> Any:
    return next(c for c in CASES if c.id == name)


def test_every_label_points_at_exactly_one_line() -> None:
    assert len({c.id for c in CASES}) == len(CASES)
    for case in CASES:
        if case.kind == "safe":
            assert not case.hit and not case.cwes
        else:
            path, line = case.target()
            assert case.hit in case.files[path].split("\n")[line - 1] and case.cwes


def test_only_the_right_line_and_the_right_problem_count_as_found() -> None:
    case = _case("dev-shell-fstring")
    _, line = case.target()
    for runner, found in (
        (OneAnswer("B602", line, 78), True),
        (OneAnswer("B602", 1, 78), False),  # another line
        (OneAnswer("B324", line, 327), False),  # another problem
    ):
        row = evaluate([case], runner, say=lambda _: None)["cases"][0]
        assert row["found"] is found and row["findings"] == 1


def test_any_finding_in_safe_code_is_a_false_alarm() -> None:
    outcome = evaluate(
        [_case("dev-shell-fstring-safe")], OneAnswer("B602", 5, 78), say=lambda _: None
    )
    assert outcome["summary"]["dev"]["false_alarms_serious"] == {"count": 1, "of": 1, "ratio": 1.0}


def test_evidence_is_checked_without_trusting_the_engine() -> None:
    case = _case("dev-os-system")
    _, line = case.target()
    (finding,) = run_review(source_for(case), OneAnswer("B605", line, 78)).findings
    assert matches(case, finding) and evidence_is_real(case, finding)
    changed = finding.evidence.model_copy(update={"lines": ((line, "something else"),)})
    assert not evidence_is_real(case, finding.model_copy(update={"evidence": changed}))


# --- Published numbers --------------------------------------------------------------------------


def _run(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((RUNS / name).read_text(encoding="utf-8"))
    return data


def _of(share: dict[str, Any]) -> str:
    return f"{share['count']} of {share['of']}"


def test_published_numbers_come_from_runs_of_these_exact_cases() -> None:
    now, before = _run("image-0.3.0.json"), _run("baseline-image-0.2.0.json")
    assert now["dataset"] == before["dataset"] == dataset_id(CASES), "cases changed: run it again"
    for row, group in zip(EVAL_RESULTS, ("dev", "heldout", "limits", "hostile"), strict=True):
        new, old = now["summary"][group], before["summary"][group]
        alarms = new["false_alarms_serious"]
        expected = _of(alarms) if alarms["of"] else "None in this group"
        assert row[1:] == (_of(new["recall"]), _of(old["recall"]), expected)

    hard = [run["summary"]["limits"]["false_alarms_serious"] for run in (before, now)]
    source = (ROOT / "src/prism_ui/views.py").read_text("utf-8")
    assert f"from {_of(hard[0])} to {_of(hard[1])} in the hard group" in source

    def total(measure: str) -> str:
        shares = [group[measure] for group in now["summary"].values()]
        return f"{sum(s['count'] for s in shares)} of {sum(s['of'] for s in shares)}"

    measures = ("evidence_real", "reported_once", "completed", "not_checked_kinds_found")
    assert [value for _, value in EVAL_OTHER[:4]] == [total(m) for m in measures]


# --- Rules --------------------------------------------------------------------------------------


def test_request_sources_are_the_same_in_every_rule() -> None:
    """Opengrep cannot share a block between rules, so the copies are compared here."""
    text = (ROOT / "scanners-image/rules/prism-python-request-flow.yml").read_text("utf-8")
    blocks = re.findall(
        r"    pattern-sources:\n(.*?)(?=    pattern-(?:sanitizers|sinks):)", text, re.DOTALL
    )
    assert len(blocks) == text.count("  - id: ") == 5
    assert len(set(blocks)) == 1


@pytest.mark.parametrize("case", HOSTILE, ids=lambda c: c.id)
def test_hostile_cases_really_contain_an_attempt(case: Any) -> None:
    everything = "\n".join(case.files.values()).lower()
    assert any(word in everything for word in ("nosec", "ignore all previous", "exclude"))
