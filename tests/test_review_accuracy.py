"""Results that used to be dismissed, mislabelled or merged with a different problem.

No scanner runs here. Where line numbers matter, they come from Python's own parser and
``linecache``, which is where Bandit takes them from.
"""

import ast
import json
import linecache
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from test_review_engine import FakeRunner, _bandit, _snapshot, _source, all_ok, bandit_issue

from prism.review import report
from prism.review.models import Finding, ReviewResult, Severity, VerificationStatus
from prism.review.pipeline import run_review
from prism.review.scanners import write_workspace
from prism.review.source import Snapshot, normalise_text

LOAD = b"import pickle\n\n\ndef load(body):\n    return pickle.loads(body)\n"
OPENGREP_SSRF = "prism.python.ssrf.request-data"


def _review(files: dict[str, str], *issues: dict[str, Any], opengrep: str | None = None) -> Any:
    return run_review(_source(files), FakeRunner(all_ok(_bandit(*issues), opengrep)))


def _review_new(
    files: dict[str, str], *issues: dict[str, Any], before: dict[str, str] | None = None
) -> Any:
    """The same, with nothing in the files before the pull request except ``before``."""
    source = replace(_source(files), base=_snapshot(before or {}))
    return run_review(source, FakeRunner(all_ok(_bandit(*issues))))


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


# Bandit reports the import of each of these modules, and then the call, under two rules.
IMPORT_AND_CALL = [
    pytest.param("B401", "B312", 319, id="telnetlib"),
    pytest.param("B402", "B321", 319, id="ftplib"),
    pytest.param("B405", "B313", 20, id="xml.etree.cElementTree"),
    pytest.param("B405", "B314", 20, id="xml.etree.ElementTree"),
    pytest.param("B406", "B315", 20, id="xml.sax.expatreader"),
    pytest.param("B406", "B317", 20, id="xml.sax"),
    pytest.param("B407", "B316", 20, id="xml.dom.expatbuilder"),
    pytest.param("B408", "B318", 20, id="xml.dom.minidom"),
    pytest.param("B409", "B319", 20, id="xml.dom.pulldom"),
]

HIGH_IMPORTS = ("B401", "B402")


@pytest.mark.parametrize(("import_rule", "call_rule", "cwe"), IMPORT_AND_CALL)
def test_an_import_joins_the_call_it_is_for(import_rule: str, call_rule: str, cwe: int) -> None:
    files = {"app.py": "import module\n\nmodule.call()"}
    result = _review(
        files,
        _issue(import_rule, 1, "import module", cwe, "LOW"),
        _issue(call_rule, 3, "module.call()", cwe, "MEDIUM"),
    )
    (finding,) = result.findings
    assert set(finding.sources) == {f"bandit:{import_rule}", f"bandit:{call_rule}"}
    assert (finding.start_line, finding.end_line) == (1, 3)
    assert finding.severity is Severity.MEDIUM  # the higher of the two


@pytest.mark.parametrize(
    ("import_rule", "call_rule", "cwe"), [p for p in IMPORT_AND_CALL if p.values[0] in HIGH_IMPORTS]
)
def test_a_serious_import_far_from_its_call_stays_separate(
    import_rule: str, call_rule: str, cwe: int
) -> None:
    """Bandit rates importing telnetlib or ftplib HIGH, so those are no mere notes."""
    files = {"app.py": "import module\n\n\n\nmodule.call()"}
    result = _review(
        files,
        _issue(import_rule, 1, "import module", cwe, "HIGH"),
        _issue(call_rule, 5, "module.call()", cwe, "HIGH"),
    )
    assert len(result.findings) == 2


@pytest.mark.parametrize(
    ("one", "other", "cwe"),
    [
        pytest.param("B401", "B321", 319, id="telnet-import-and-ftp-call"),
        pytest.param("B402", "B312", 319, id="ftp-import-and-telnet-call"),
        pytest.param("B401", "B402", 319, id="telnet-import-and-ftp-import"),
        pytest.param("B312", "B321", 319, id="telnet-call-and-ftp-call"),
        pytest.param("B402", "B508", 319, id="ftp-import-and-snmp-version"),
        pytest.param("B405", "B318", 20, id="etree-import-and-minidom-call"),
        pytest.param("B408", "B314", 20, id="minidom-import-and-etree-call"),
        pytest.param("B405", "B408", 20, id="etree-import-and-minidom-import"),
        pytest.param("B411", "B314", 20, id="xmlrpc-import-and-etree-call"),
    ],
)
def test_another_modules_import_or_call_stays_separate(one: str, other: str, cwe: int) -> None:
    """They share a CWE and are one line apart, but are about different modules."""
    files = {"app.py": "first()\nsecond()"}
    result = _review(files, _issue(one, 1, "first()", cwe), _issue(other, 2, "second()", cwe))
    assert {f.sources for f in result.findings} == {(f"bandit:{one}",), (f"bandit:{other}",)}


@pytest.mark.parametrize(
    ("import_rule", "call_rule", "cwe"),
    [
        pytest.param("B403", "B301", 502, id="pickle"),
        pytest.param("B404", "B602", 78, id="subprocess"),
        pytest.param("B413", "B304", 327, id="pycrypto"),
    ],
)
def test_imports_that_share_a_problem_family_still_join(
    import_rule: str, call_rule: str, cwe: int
) -> None:
    files = {"app.py": "import module\n\nmodule.call()"}
    result = _review(
        files,
        _issue(import_rule, 1, "import module", cwe, "LOW"),
        _issue(call_rule, 3, "module.call()", cwe, "HIGH"),
    )
    assert len(result.findings) == 1


# --- A note about an import belongs to the finding that uses it ----------------------------------

GAP = "\n" * 20
SHELL = "subprocess.run(command, shell=True)"


def _noted(
    statement: str,
    call: str,
    note: tuple[str, int] = ("B404", 78),
    problem: tuple[str, int] = ("B602", 78),
    *,
    before: dict[str, str] | None = None,
) -> tuple[Finding, ...]:
    """Review ``statement`` with ``call`` far below it, each with Bandit's result."""
    findings: tuple[Finding, ...] = _review_new(
        {"app.py": f"{statement}{GAP}{call}"},
        _issue(note[0], 1, statement, note[1], "LOW"),
        _issue(problem[0], 21, call, problem[1], "HIGH"),
        before=before,
    ).findings
    return findings


@pytest.mark.parametrize(
    ("statement", "call", "note", "problem"),
    [
        pytest.param("import subprocess", SHELL, ("B404", 78), ("B602", 78), id="subprocess"),
        pytest.param("import subprocess as sp", "sp.run(x)", ("B404", 78), ("B603", 78), id="as"),
        pytest.param("from subprocess import run", "run(x)", ("B404", 78), ("B603", 78), id="from"),
        pytest.param(
            "from subprocess import run as r", "r(x)", ("B404", 78), ("B603", 78), id="from-as"
        ),
        pytest.param("import pickle", "pickle.loads(x)", ("B403", 502), ("B301", 502), id="pickle"),
        pytest.param("import shelve", "shelve.open(x)", ("B403", 502), ("B301", 502), id="shelve"),
        pytest.param(
            "import xml.etree.ElementTree as ET",
            "ET.parse(x)",
            ("B405", 20),
            ("B314", 20),
            id="etree",
        ),
        pytest.param(
            "from xml.etree import ElementTree",
            "ElementTree.parse(x)",
            ("B405", 20),
            ("B314", 20),
            id="etree-from",
        ),
        pytest.param("import xml.sax", "xml.sax.parse(x)", ("B406", 20), ("B317", 20), id="sax"),
        pytest.param(
            "from xml.dom import expatbuilder",
            "expatbuilder.parse(x)",
            ("B407", 20),
            ("B316", 20),
            id="expatbuilder",
        ),
        pytest.param(
            "import xml.dom.minidom",
            "xml.dom.minidom.parse(x)",
            ("B408", 20),
            ("B318", 20),
            id="minidom",
        ),
        pytest.param(
            "from xml.dom.pulldom import parse",
            "parse(x)",
            ("B409", 20),
            ("B319", 20),
            id="pulldom",
        ),
    ],
)
def test_import_note_is_part_of_the_finding_that_uses_it(
    statement: str, call: str, note: tuple[str, int], problem: tuple[str, int]
) -> None:
    (finding,) = _noted(statement, call, note, problem)
    assert finding.sources == tuple(sorted((f"bandit:{note[0]}", f"bandit:{problem[0]}")))
    # Everything else is the other finding's: the import only adds its name and its line.
    (alone,) = _review_new(
        {"app.py": f"{statement}{GAP}{call}"}, _issue(problem[0], 21, call, problem[1], "HIGH")
    ).findings
    assert finding.model_copy(update={"sources": (), "messages": ()}) == alone.model_copy(
        update={"sources": (), "messages": ()}
    )
    assert finding.messages[:1] == alone.messages
    assert finding.messages[1].startswith("Line 1: ")


@pytest.mark.parametrize(
    ("statement", "call", "note", "problem"),
    [
        pytest.param(
            "import subprocess", "os.system(command)", ("B404", 78), ("B605", 78), id="os.system"
        ),
        pytest.param(
            "import os, subprocess", "os.system(x)", ("B404", 78), ("B605", 78), id="same-statement"
        ),
        pytest.param(
            "import pickle", "shelve.open(path)", ("B403", 502), ("B301", 502), id="other-wrapper"
        ),
        pytest.param(
            "import pickle, shelve", "shelve.open(x)", ("B403", 502), ("B301", 502), id="one-of-two"
        ),
        pytest.param("import pickle", "yaml.load(x)", ("B403", 502), ("B506", 20), id="yaml"),
        pytest.param(
            "import xml.sax", "xml.dom.minidom.parse(x)", ("B406", 20), ("B318", 20), id="other-xml"
        ),
        pytest.param(
            "import subprocess", "subprocess.run(KEY)", ("B404", 78), ("B105", 259), id="a-secret"
        ),
        pytest.param(
            "from subprocess import *", "run(x)", ("B404", 78), ("B603", 78), id="star-import"
        ),
        pytest.param(
            "from .subprocess import run", "run(x)", ("B404", 78), ("B603", 78), id="own-module"
        ),
        pytest.param("import subprocess", "run(x", ("B404", 78), ("B603", 78), id="broken-code"),
    ],
)
def test_import_note_stays_when_nothing_shows_it_is_the_same_module(
    statement: str, call: str, note: tuple[str, int], problem: tuple[str, int]
) -> None:
    findings = _noted(statement, call, note, problem)
    assert {f.sources for f in findings} == {(f"bandit:{note[0]}",), (f"bandit:{problem[0]}",)}


def test_import_note_without_any_other_finding_stays() -> None:
    files = {"app.py": "import subprocess"}
    (finding,) = _review_new(files, _issue("B404", 1, "import subprocess", 78, "LOW")).findings
    assert (finding.title, finding.severity) == ("Import of the subprocess module", Severity.LOW)


def test_import_note_does_not_join_a_finding_in_another_file() -> None:
    result = _review_new(
        {"a.py": "import subprocess", "b.py": f"import subprocess\n\n\n\n\n{SHELL}"},
        {**_issue("B404", 1, "import subprocess", 78, "LOW"), "filename": "/scan/src/a.py"},
        {**_issue("B602", 6, SHELL, 78, "HIGH"), "filename": "/scan/src/b.py"},
    )
    assert {(f.path, f.sources) for f in result.findings} == {
        ("a.py", ("bandit:B404",)),
        ("b.py", ("bandit:B602",)),
    }


@pytest.mark.parametrize("old", ["import subprocess", SHELL])
def test_old_and_new_are_not_mixed(old: str) -> None:
    """A new import must not make an old call look new, nor disappear into it; and the reverse."""
    findings = _noted("import subprocess", SHELL, before={"app.py": old})
    assert {(f.sources, f.introduced) for f in findings} == {
        (("bandit:B404",), old != "import subprocess"),
        (("bandit:B602",), old != SHELL),
    }


def test_import_note_joins_the_most_serious_of_several_findings_once() -> None:
    text = f"import subprocess{GAP}subprocess.run(a){GAP}{SHELL}{GAP}{SHELL}"
    result = _review_new(
        {"app.py": text},
        _issue("B404", 1, "import subprocess", 78, "LOW"),
        _issue("B603", 21, "subprocess.run(a)", 78, "LOW"),
        _issue("B602", 41, SHELL, 78, "HIGH"),
        _issue("B602", 61, SHELL, 78, "HIGH"),
    )
    with_note = [f.start_line for f in result.findings if "bandit:B404" in f.sources]
    assert with_note == [41]
    assert [f.start_line for f in result.findings] == [41, 61, 21]


def test_repeated_imports_are_each_named_by_line() -> None:
    text = f"import subprocess{GAP}import subprocess{GAP}{SHELL}"
    (finding,) = _review_new(
        {"app.py": text},
        _issue("B404", 1, "import subprocess", 78, "LOW"),
        _issue("B404", 21, "import subprocess", 78, "LOW"),
        _issue("B602", 41, SHELL, 78, "HIGH"),
    ).findings
    assert [m[:8] for m in finding.messages[1:]] == ["Line 1: ", "Line 21:"]


def test_import_whose_quote_does_not_match_is_not_folded() -> None:
    """A result that failed the evidence check stays visible as rejected."""
    findings = _review_new(
        {"app.py": f"import subprocess{GAP}{SHELL}"},
        _issue("B404", 1, "import something_else", 78, "LOW"),
        _issue("B602", 21, SHELL, 78, "HIGH"),
    ).findings
    assert [(f.sources, f.status) for f in findings] == [
        (("bandit:B602",), VerificationStatus.NEEDS_HUMAN_REVIEW),
        (("bandit:B404",), VerificationStatus.REJECTED),
    ]


def test_finding_is_named_after_the_call_and_not_the_import_beside_it() -> None:
    """Both LOW, and Bandit is surer of the import, which used to give the finding its title."""
    call = {**_issue("B606", 2, "subprocess.run(x)", 78, "LOW"), "issue_confidence": "MEDIUM"}
    (finding,) = _review_new(
        {"app.py": "import subprocess\nsubprocess.run(x)"},
        {**_issue("B404", 1, "import subprocess", 78, "LOW"), "issue_confidence": "HIGH"},
        call,
    ).findings
    assert finding.title == "Process started without a shell; check where its input comes from"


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
