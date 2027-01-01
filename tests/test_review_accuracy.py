"""Results that used to be dismissed, mislabelled or merged with a different problem.

No scanner runs here. Where line numbers matter, they come from Python's own parser and
``linecache``, which is where Bandit takes them from.
"""

import ast
import json
import linecache
from pathlib import Path
from typing import Any

import pytest
from test_review_engine import FakeRunner, _bandit, _snapshot, _source, all_ok, bandit_issue

from prism.review import report
from prism.review.models import Finding, ReviewResult, VerificationStatus
from prism.review.pipeline import run_review
from prism.review.scanners import write_workspace
from prism.review.source import Snapshot, normalise_text

LOAD = b"import pickle\n\n\ndef load(body):\n    return pickle.loads(body)\n"
OPENGREP_SSRF = "prism.python.ssrf.request-data"


def _review(files: dict[str, str], *issues: dict[str, Any], opengrep: str | None = None) -> Any:
    return run_review(_source(files), FakeRunner(all_ok(_bandit(*issues), opengrep)))


def _issue(test_id: str, line: int, code: str, cwe: int, severity: str = "MEDIUM") -> Any:
    return {**bandit_issue(test_id, line, code, severity), "issue_cwe": {"id": cwe}}


# --- A file's own bytes must not get a real result dismissed ------------------------------------


def _pickle_call(data: bytes, root: Path) -> tuple[ReviewResult, Finding]:
    """Review ``data`` with the line and the quote that Bandit's own code would report."""
    text = normalise_text(data)
    assert text is not None
    path = write_workspace(_snapshot({"app.py": text}), root) / "src" / "app.py"
    (call,) = [n for n in ast.walk(ast.parse(path.read_bytes())) if isinstance(n, ast.Call)]
    quoted = linecache.getline(str(path), call.lineno).rstrip("\n")
    result = _review({"app.py": text}, _issue("B301", call.lineno, quoted, 502))
    (finding,) = result.findings
    return result, finding


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(LOAD, id="plain"),
        pytest.param(b"# note\r" + LOAD, id="lone-carriage-return-in-a-comment"),
        pytest.param(LOAD.replace(b"\n", b"\r"), id="old-mac-line-endings"),
        pytest.param(LOAD.replace(b"\n", b"\r\n"), id="windows-line-endings"),
        pytest.param(b"\xef\xbb\xbfimport pickle; pickle.loads(b'')\n", id="byte-order-mark"),
    ],
)
def test_line_endings_cannot_get_a_result_rejected(data: bytes, tmp_path: Path) -> None:
    """A lone carriage return ends a line for Python. PRISM used to count it as part of one, so
    every medium result below it failed the evidence check and was shown as REJECTED."""
    _, finding = _pickle_call(data, tmp_path)
    assert finding.evidence.valid
    assert finding.status is VerificationStatus.UNCERTAIN
    shown = dict(finding.evidence.lines)[finding.start_line]
    assert "pickle.loads" in shown


@pytest.mark.parametrize(
    ("first_line", "rest", "partial"),
    [
        ("# -*- coding: utf-7 -*-", "# +AAo-import os", True),
        ("#!/usr/bin/env python\n# vim: set fileencoding=utf-7 :", "x = 1", True),
        ("# -*- coding: latin-1 -*-", "name = 'caf\ufffd'", True),
        ("# -*- coding: latin-1 -*-", "name = 'cafe'", False),  # reads the same either way
        ("# -*- coding: UTF8 -*-", "name = 'café'", False),
        ("x = 1", "# coding: utf-7", False),  # Python looks at comments before any code only
        ("# coding: no-such-codec", "x = 1", False),  # Python refuses it; scanners report that
    ],
)
def test_encoding_that_hides_code_makes_the_review_partial(
    first_line: str, rest: str, partial: bool
) -> None:
    result = _review({"app.py": f"{first_line}\n{rest}"})
    assert result.is_partial is partial
    if partial:
        assert "app.py declares the encoding" in result.partial_reasons[0]


def test_hidden_characters_are_spelled_out_in_evidence() -> None:
    """A right-to-left override can make a comment look like code, and the reverse."""
    line = "if level != 'user\u202e \u2066# check admin\u2069 \u2066':  # a\u200bb"
    result = _review({"app.py": line}, _issue("B613", 1, line, 838, "HIGH"))
    (finding,) = result.findings
    assert finding.evidence.valid  # the scanner's quote is still compared with the real line
    ((_, shown),) = finding.evidence.lines
    assert "user<U+202E> <U+2066># check admin<U+2069>" in shown and "a<U+200B>b" in shown
    assert not {"\u202e", "\u2066", "\u200b"} & set(report.to_markdown(result))


# --- Different problems stay apart, one problem is reported once ---------------------------------


@pytest.mark.parametrize(
    ("one", "other"),
    [
        pytest.param(("B502", 327), ("B324", 327), id="tls-version-and-weak-hash"),
        pytest.param(("B701", 94), ("B102", 78), id="template-escaping-and-exec"),
        pytest.param(("B310", 22), ("B202", 22), id="url-opened-and-archive-unpacked"),
        pytest.param(("B101", 703), ("B110", 703), id="assert-and-ignored-exception"),
    ],
)
def test_problems_that_share_a_cwe_are_not_merged(
    one: tuple[str, int], other: tuple[str, int]
) -> None:
    files = {"app.py": "first()\nsecond()"}
    result = _review(
        files, _issue(one[0], 1, "first()", one[1]), _issue(other[0], 2, "second()", other[1])
    )
    assert {f.sources for f in result.findings} == {(f"bandit:{one[0]}",), (f"bandit:{other[0]}",)}


def test_same_request_from_two_scanners_is_one_finding() -> None:
    code = "urllib.request.urlopen(request.args['url'])"
    opengrep = {
        "check_id": f"opt.prism.rules.{OPENGREP_SSRF}",
        "path": "/scan/src/app.py",
        "start": {"line": 1},
        "end": {"line": 1},
        "extra": {
            "severity": "ERROR",
            "message": "m",
            "lines": code,
            "metadata": {"cwe": "CWE-918", "category": "SSRF"},
        },
    }
    out = json.dumps({"results": [opengrep], "errors": []})
    result = _review({"app.py": code}, _issue("B310", 1, code, 22), opengrep=out)
    (finding,) = result.findings
    assert finding.sources == ("bandit:B310", f"opengrep:{OPENGREP_SSRF}")
    assert (finding.cwe, finding.category) == ("CWE-918", "SSRF")


# --- A title says no more than the rule found ----------------------------------------------------


@pytest.mark.parametrize(
    ("test_id", "cwe", "severity", "title", "category"),
    [
        ("B602", 78, "LOW", "Shell command with fixed text", "INJECTION_COMMAND"),
        ("B602", 78, "HIGH", "Shell command built from runtime input", "INJECTION_COMMAND"),
        ("B304", 327, "HIGH", "Weak cipher", "CRYPTO_WEAKNESS"),
        ("B324", 327, "HIGH", "Weak cryptographic hash", "CRYPTO_WEAKNESS"),
        ("B502", 327, "HIGH", "Outdated TLS or SSL version", "INSECURE_CONFIG"),
        (
            "B307",
            78,
            "MEDIUM",
            "Use of eval; check where the expression comes from",
            "INJECTION_CODE",
        ),
        (
            "B611",
            89,
            "MEDIUM",
            "Django RawSQL query; check where its parts come from",
            "INJECTION_SQL",
        ),
        (
            "B310",
            22,
            "MEDIUM",
            "URL opened with urllib; check who controls the address",
            "SSRF",
        ),
    ],
)
def test_titles_and_categories_match_what_the_rule_found(
    test_id: str, cwe: int, severity: str, title: str, category: str
) -> None:
    (finding,) = _review({"app.py": "call()"}, _issue(test_id, 1, "call()", cwe, severity)).findings
    assert (finding.title, finding.category) == (title, category)


# --- Coverage ------------------------------------------------------------------------------------


def test_files_that_only_the_secret_scan_covers_are_named() -> None:
    result = _review({"app.py": "x = 1", "web/app.js": "eval(x)", "notes.ipynb": "{}"})
    assert result.not_checked[0] == (
        "2 of 3 changed files are not Python, so only the secret scan covers them: "
        "notes.ipynb, web/app.js"
    )
    assert not result.is_partial


def test_a_change_without_python_says_the_code_rules_had_nothing_to_check() -> None:
    result = _review({"web/app.js": "eval(x)"})
    assert "changes no Python file that PRISM could read" in result.not_checked[0]
    assert not any("are not Python" in note for note in _review({"app.py": "x"}).not_checked)


def test_size_limit_reason_gives_the_numbers() -> None:
    files = {f"m{n}.py": "x = 1" for n in range(60)}
    result = run_review(_source(files), FakeRunner(all_ok()))
    assert result.partial_reasons == (
        "pull request exceeds the size limits: 61 files and 61 changed lines; "
        "the limits are 50 and 3000",
    )


def test_skipped_files_are_not_counted_as_covered() -> None:
    source = _source({"app.py": "x = 1"})
    head = Snapshot(source.head.files, {"logo.png": "BINARY"})
    result = run_review(type(source)(source.pr, source.base, head), FakeRunner(all_ok()))
    assert not any("logo.png" in note for note in result.not_checked)
