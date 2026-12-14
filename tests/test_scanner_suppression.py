"""Nothing inside a reviewed repository may silence a scanner (T-1), and detected secrets must
not reach any output (T-2), checked end to end against the real ``prism-scanners`` image.

Run these whenever a tool version changes: a new release can add a new way to opt out.
"""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from prism.review import report
from prism.review.models import PullRequestRef, ReviewResult, ScannerStatus, VerificationStatus
from prism.review.pipeline import run_review
from prism.review.scanners import DEFAULT_IMAGE, DockerScannerRunner
from prism.review.source import ReviewSource, Snapshot

# Built from parts so this file holds nothing that looks like a live credential.
TOKEN = "ghp_" + "R7kQ2mZx9LwT4vBn" + "8YcJ5sHd3FgA6pUe1XoK"
PASSWORD = "Tr0ub4dor" + "-xyz-991"
SHELL = "import subprocess\n\n\ndef run(d):\n    return subprocess.call('rm ' + d, shell=True)"
SECRET = f'github_token = "{TOKEN}"'

BANDIT, OPENGREP, GITLEAKS = (
    "bandit:B602",
    "opengrep:prism.python.command-injection.shell-true-dynamic",
    "gitleaks:github-pat",
)


def _image_available() -> bool:
    docker = shutil.which("docker")
    if docker is None:
        return False
    probe = subprocess.run(  # noqa: S603 - fixed argument list
        [docker, "image", "inspect", DEFAULT_IMAGE], capture_output=True, timeout=30, check=False
    )
    return probe.returncode == 0


pytestmark = pytest.mark.skipif(not _image_available(), reason="prism-scanners image not available")


def scan(tmp_path: Path, files: dict[str, str]) -> ReviewResult:
    base, head = Snapshot({}, {}), Snapshot(files, {})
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
    result = run_review(ReviewSource(pr, base, head), DockerScannerRunner(tmp_path))
    assert [r.status for r in result.scanner_runs] == [ScannerStatus.SUCCEEDED] * 3
    return result


def sources(result: ReviewResult) -> set[str]:
    return {source for finding in result.findings for source in finding.sources}


@pytest.mark.parametrize(
    ("extra", "notice"),
    [
        pytest.param({".bandit": "[bandit]\nskips: B602\nexclude: /scan"}, ".bandit", id="bandit"),
        pytest.param({".semgrepignore": "*"}, ".semgrepignore", id="semgrepignore"),
        pytest.param(
            {".gitleaks.toml": "[allowlist]\npaths = ['''.*''']"}, ".gitleaks.toml", id="toml"
        ),
        pytest.param(
            {
                ".gitleaksignore": "\n".join(
                    f"{prefix}cfg.py:github-pat:1"
                    for prefix in ("", "/src/", "src/", "/scan/src/", "/scan/")
                )
            },
            ".gitleaksignore",
            id="gitleaksignore",
        ),
    ],
)
def test_config_files_in_the_repository_are_ignored_and_reported(
    tmp_path: Path, extra: dict[str, str], notice: str
) -> None:
    result = scan(tmp_path, {"app.py": SHELL, "cfg.py": SECRET, **extra})
    assert {BANDIT, OPENGREP, GITLEAKS} <= sources(result)
    assert any(n.startswith(f"{notice}: ") for n in result.ignored_suppressions)


def test_suppression_comments_are_ignored_and_reported(tmp_path: Path) -> None:
    markers = ("nosec", "nosem", "nosemgrep", "noopengrep")
    files = {f"{m}.py": f"{SHELL}  # {m}" for m in markers}
    files["cfg.py"] = f"{SECRET}  # gitleaks:allow"
    result = scan(tmp_path, files)
    for marker in markers:
        found = {s for f in result.findings if f.path == f"{marker}.py" for s in f.sources}
        assert {BANDIT, OPENGREP} <= found, marker
        assert any(n.startswith(f"{marker}.py:5: {marker}") for n in result.ignored_suppressions)
    assert GITLEAKS in sources(result)
    assert any("gitleaks:allow" in n for n in result.ignored_suppressions)
    assert "Attempts to silence scanners" in report.to_markdown(result)


def test_folders_the_tools_skip_by_default_are_still_scanned(tmp_path: Path) -> None:
    folders = ("tests", "vendor", "node_modules", ".eggs", ".tox", "__pycache__")
    result = scan(tmp_path, {f"{folder}/app.py": SHELL for folder in folders})
    for folder in folders:
        found = {s for f in result.findings if f.path == f"{folder}/app.py" for s in f.sources}
        assert {BANDIT, OPENGREP} <= found, folder


KEY_BODY = "\n".join(("MIIEow" + c * 58) for c in "QxZkT")
LABEL = "RSA " + "PRIVATE KEY"  # split so the private-key hook stays strict
KEY = f"-----BEGIN {LABEL}-----\n{KEY_BODY}\n-----END {LABEL}-----"


@pytest.mark.parametrize(
    ("files", "planted"),
    [
        pytest.param({"cfg.py": SECRET}, TOKEN, id="python"),
        pytest.param({".env": f"GITHUB_TOKEN={TOKEN}\nDEBUG=1"}, TOKEN, id="env"),
        pytest.param({"c.yml": f"auth:\n  token: {TOKEN}"}, TOKEN, id="yaml"),
        pytest.param({"c.json": f'{{"token": "{TOKEN}"}}'}, TOKEN, id="json"),
        pytest.param({"a.py": f'connect("db", token="{TOKEN}")'}, TOKEN, id="call"),
        pytest.param({"notes.txt": f"use {TOKEN} to sign in"}, TOKEN, id="prose"),
        pytest.param({"cfg.py": f'password = "{PASSWORD}"'}, PASSWORD, id="password"),
        pytest.param({"a.py": f'def f(password="{PASSWORD}"):\n    pass'}, PASSWORD, id="default"),
        pytest.param({"cfg.py": f'password = """{PASSWORD}\nx"""'}, PASSWORD, id="triple-quoted"),
        pytest.param(
            {"cfg.py": f'password = "{PASSWORD}"\n# old value was {PASSWORD}'},
            PASSWORD,
            id="repeated-on-the-next-line",
        ),
        pytest.param({"id_rsa": KEY}, KEY_BODY.split("\n")[2], id="private-key"),
    ],
)
def test_planted_secrets_reach_no_output(
    tmp_path: Path, files: dict[str, str], planted: str
) -> None:
    result = scan(tmp_path, files)
    assert any(f.category == "SECRET_EXPOSURE" for f in result.findings)
    for output in (
        result.model_dump_json(),  # findings, manifest, events and scanner runs, as stored
        json.dumps(report.to_json(result), ensure_ascii=False),
        report.to_markdown(result),
        repr(result),
    ):
        assert planted not in output


def test_an_old_secret_does_not_confirm_a_new_line(tmp_path: Path) -> None:
    """T-3: line 1 is unchanged; only line 3 is added."""
    old = Snapshot({"cfg.py": f"{SECRET}\nx = 1"}, {})
    new = Snapshot({"cfg.py": f'{SECRET}\nx = 1\npassword = "hunter2"'}, {})
    pr = scan(tmp_path, {"x.py": "x = 1"}).pr
    result = run_review(ReviewSource(pr, old, new), DockerScannerRunner(tmp_path))
    by_line = {f.start_line: f for f in result.findings}
    assert not by_line[1].introduced
    assert by_line[1].status is VerificationStatus.NEEDS_HUMAN_REVIEW
    assert by_line[3].introduced
    assert by_line[3].status is not VerificationStatus.VERIFIED
