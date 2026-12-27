"""``prism-review-fixture``: run the review engine on a fixture from the command line.

uv run prism-review-fixture                       # Docker scanners (needs prism-scanners)
uv run prism-review-fixture --scanner recorded    # replay the recorded scanner run
uv run prism-review-fixture --record              # re-record fixtures/.../scanners.json
uv run prism-review-fixture --out reports/        # also write report.json and report.md
"""

import argparse
import json
import tempfile
from pathlib import Path

from prism.review import report
from prism.review.pipeline import ScannersFailedError, run_review
from prism.review.scanners import (
    DEFAULT_IMAGE,
    RECORDING_PATH,
    DockerScannerRunner,
    RecordedScannerRunner,
    ScannerRunner,
    make_recording,
)
from prism.review.source import load_fixture


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prism-review-fixture")
    parser.add_argument("--fixture", default="sample-pr-1")
    parser.add_argument("--scanner", choices=("docker", "recorded"), default="docker")
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument("--workspace", type=Path, default=None)
    parser.add_argument("--record", action="store_true", help="re-record the scanner run")
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    source = load_fixture(args.fixture)
    workspace = args.workspace or Path(tempfile.gettempdir()) / "prism-workspaces"
    docker = DockerScannerRunner(workspace, image=args.image)

    if args.record:
        recording = make_recording(source.head, docker)
        RECORDING_PATH.parent.mkdir(parents=True, exist_ok=True)
        RECORDING_PATH.write_text(
            json.dumps(recording, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        print(f"recorded scanner run for head {recording['head_sha']} -> {RECORDING_PATH}")
        return 0

    runner: ScannerRunner = docker if args.scanner == "docker" else RecordedScannerRunner()
    try:
        result = run_review(
            source, runner, on_event=lambda e: print(f"{e.stage.value:<14}{e.state:<8}{e.detail}")
        )
    except ScannersFailedError as exc:
        print(f"\nFAILED: {exc}")
        for run in exc.runs:
            print(f"  {run.tool}: {run.status.value} ({run.error})")
        return 1
    print()
    for f in result.findings:
        print(
            f"{f.public_id}  {report.DISPLAY[f.status]:<13}{f.severity.value:<7}"
            f"{f.path}:{f.start_line}  {', '.join(f.sources)}"
        )
    if result.is_partial:
        print("\nPARTIAL:", "; ".join(result.partial_reasons))
    if args.out:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / "report.json").write_text(
            json.dumps(report.to_json(result), indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        (args.out / "report.md").write_text(
            report.to_markdown(result), encoding="utf-8", newline="\n"
        )
        print(f"\nreports written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
