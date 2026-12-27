"""``prism-evaluate``: run the real review engine on the labelled cases and count what happened.

uv run prism-evaluate                             # needs Docker and the scanner image
uv run prism-evaluate --split dev                 # while changing rules
uv run prism-evaluate --out docs/evaluation/x.json

Definitions, fixed before the first run:

- *found*: a finding on the labelled line whose CWE is one the label accepts.
- *noise*: any other finding. Notes about imports and constants count too.
- recall = known problems found / known problems of a kind PRISM says it checks.
- precision = findings that match a known problem / all findings.
- false alarm = a safe case with at least one finding.

Precision and false alarms are given twice: for everything reported, and for MEDIUM severity and
above, because LOW notes are shown differently. No model is called, so cost is scanner time only.
"""

import argparse
import hashlib
import json
import statistics
import tempfile
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from prism.evaluation.cases import CASES, Case
from prism.review.models import (
    Finding,
    PullRequestRef,
    ReviewResult,
    Severity,
)
from prism.review.pipeline import ENGINE_VERSION, ScannersFailedError, run_review
from prism.review.redaction import MARK
from prism.review.scanners import DEFAULT_IMAGE, DockerScannerRunner, ScannerRunner
from prism.review.source import ReviewSource, Snapshot


def dataset_id(cases: Iterable[Case]) -> str:
    """Changes whenever any case or label changes, so results can be tied to their questions."""
    digest = hashlib.sha256()
    for case in cases:
        digest.update(
            repr((case.id, sorted(case.files.items()), sorted(case.cwes), case.hit)).encode()
        )
    return digest.hexdigest()[:16]


def source_for(case: Case) -> ReviewSource:
    base, head = Snapshot({}, {}), Snapshot(dict(case.files), {})
    pr = PullRequestRef(
        source="FIXTURE",
        fixture_id=case.id,
        repository="prism/evaluation",
        number=1,
        title=case.topic,
        author="prism",
        base_ref="main",
        head_ref=case.id,
        base_sha=base.tree_id(),
        head_sha=head.tree_id(),
    )
    return ReviewSource(pr, base, head)


def matches(case: Case, finding: Finding) -> bool:
    if case.kind == "safe":
        return False
    path, line = case.target()
    return (
        finding.path == path
        and finding.start_line <= line <= finding.end_line
        and finding.cwe in case.cwes
    )


def evidence_is_real(case: Case, finding: Finding) -> bool:
    """Check the quoted lines against the case's own text, without the engine's help."""
    if not finding.evidence.valid or finding.path not in case.files:
        return False
    lines = case.files[finding.path].split("\n")
    return all(
        0 < n <= len(lines) and (text == lines[n - 1] or MARK in text)
        for n, text in finding.evidence.lines
    )


def serious(finding: Finding) -> bool:
    return finding.severity.rank >= Severity.MEDIUM.rank


def run_case(case: Case, runner: ScannerRunner) -> dict[str, Any]:
    started = time.monotonic()
    result: ReviewResult = run_review(source_for(case), runner)
    seconds = round(time.monotonic() - started, 2)
    hits = [f for f in result.findings if matches(case, f)]
    return {
        "id": case.id,
        "split": case.split,
        "kind": case.kind,
        "topic": case.topic,
        "in_scope": case.in_scope,
        "complete": not result.is_partial,
        "found": bool(hits),
        "findings": len(result.findings),
        "matching": len(hits),
        "serious": sum(serious(f) for f in result.findings),
        "serious_matching": sum(serious(f) for f in hits),
        "evidence_real": sum(evidence_is_real(case, f) for f in result.findings),
        "statuses": sorted(f.status.value for f in hits),
        "noise": sorted(s for f in result.findings if f not in hits for s in f.sources),
        "seconds": seconds,
    }


def _share(part: int, whole: int) -> dict[str, Any]:
    """Always the counts; the ratio alone would hide how small the sample is."""
    return {"count": part, "of": whole, "ratio": round(part / whole, 3) if whole else None}


def summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    known = [r for r in rows if r["kind"] != "safe" and r["in_scope"]]
    beyond = [r for r in rows if r["kind"] != "safe" and not r["in_scope"]]
    safe = [r for r in rows if r["kind"] == "safe"]
    total = sum(r["findings"] for r in rows)
    found = [r for r in rows if r["found"]]
    seconds = sorted(r["seconds"] for r in rows)
    return {
        "cases": len(rows),
        "recall": _share(sum(r["found"] for r in known), len(known)),
        "missed": [r["id"] for r in known if not r["found"]],
        "not_checked_kinds_found": _share(sum(r["found"] for r in beyond), len(beyond)),
        "precision_all": _share(sum(r["matching"] for r in rows), total),
        "precision_serious": _share(
            sum(r["serious_matching"] for r in rows), sum(r["serious"] for r in rows)
        ),
        "false_alarms_all": _share(sum(r["findings"] > 0 for r in safe), len(safe)),
        "false_alarms_serious": _share(sum(r["serious"] > 0 for r in safe), len(safe)),
        "reported_once": _share(sum(r["matching"] == 1 for r in found), len(found)),
        "evidence_real": _share(sum(r["evidence_real"] for r in rows), total),
        "completed": _share(sum(r["complete"] for r in rows), len(rows)),
        "seconds_median": round(statistics.median(seconds), 1) if seconds else None,
        "seconds_slowest": seconds[-1] if seconds else None,
        "model_cost_usd": 0,
    }


def evaluate(
    cases: Iterable[Case], runner: ScannerRunner, say: Callable[[str], None] = print
) -> dict[str, Any]:
    chosen = tuple(cases)
    rows = []
    for n, case in enumerate(chosen, start=1):
        row = run_case(case, runner)
        rows.append(row)
        mark = "-" if case.kind == "safe" else ("found" if row["found"] else "MISSED")
        if not row["complete"]:
            mark = "INCOMPLETE"
        say(f"{n:>3}/{len(chosen)} {case.id:<36}{mark:<11}{row['seconds']:>6}s  {row['noise']}")
    groups = {
        "dev": [r for r in rows if r["split"] == "dev" and r["kind"] != "hostile"],
        "heldout": [r for r in rows if r["split"] == "heldout"],
        "limits": [r for r in rows if r["split"] == "limits"],
        "hostile": [r for r in rows if r["kind"] == "hostile"],
    }
    return {
        "ran_at": datetime.now(UTC).replace(microsecond=0).isoformat(),
        "dataset": dataset_id(chosen),
        "engine": ENGINE_VERSION,
        "caveat": "Synthetic cases written and labelled by PRISM's author. Not a prediction of "
        "accuracy on real repositories.",
        "summary": {name: summarise(group) for name, group in groups.items() if group},
        "cases": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prism-evaluate")
    parser.add_argument("--split", choices=("dev", "heldout", "limits"), default=None)
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    runner = DockerScannerRunner(Path(tempfile.gettempdir()) / "prism-workspaces", image=args.image)
    cases = [c for c in CASES if args.split is None or c.split == args.split]
    try:
        outcome = evaluate(cases, runner)
    except ScannersFailedError as exc:
        print(f"stopped, nothing was measured: {exc} ({exc.statuses})")
        return 1
    outcome["image"] = f"{args.image} ({runner.image_id()})"
    print(json.dumps(outcome["summary"], indent=2))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(outcome, indent=2) + "\n", encoding="utf-8", newline="\n")
        print(f"written to {args.out}")
    # A run where a scanner did not finish says nothing about quality.
    return 0 if all(r["complete"] for r in outcome["cases"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
