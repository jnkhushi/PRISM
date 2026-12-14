"""Redaction and suppression notices (prism.review), without Docker.

``tests/test_scanner_suppression.py`` covers the same promises against the real scanners.
"""

import pytest

from prism.review import suppression
from prism.review.models import Confidence, ScannerFinding, Severity
from prism.review.redaction import MARK, Redactor, bandit_secret_values, mask_line
from prism.review.source import Snapshot

BEGIN = "-----BEGIN " + "PRIVATE KEY-----"  # split so the private-key hook stays strict
END = "-----END " + "PRIVATE KEY-----"
VALUE = "Zq7Lp2Vx9KtR4mWc" + "8YhB3nJd6FsG1aQe"


def _finding(tool: str, start: int, end: int, *values: str) -> ScannerFinding:
    return ScannerFinding(
        tool=tool,
        rule_id="r",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        cwe="CWE-798",
        category="SECRET_EXPOSURE",
        path="f",
        start_line=start,
        end_line=end,
        message="m",
        secret_values=values,
    )


def _shown(text: str, *findings: ScannerFinding) -> str:
    head = Snapshot({"f": text}, {})
    redactor = Redactor(findings, head)
    return "\n".join(redactor.line("f", n, t) for n, t in enumerate(head.lines("f"), start=1))


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f'api_key = "{VALUE}"', f'api_key = "{MARK}"'),
        (f"export API_KEY={VALUE}", f'export API_KEY= "{MARK}"'),
        (f"  token: {VALUE}", f'  token: "{MARK}"'),
        (f'  "token": "{VALUE}",', f'  "token": "{MARK}"'),
        (f'config["key"] = "{VALUE}"', f'config["key"] = "{MARK}"'),
        # Ambiguous: nothing is kept.
        (f'connect("{VALUE}", retries=3)', f'"{MARK}"'),
        (f"{VALUE}: value", f'"{MARK}"'),
        (f"{VALUE}==", f'"{MARK}"'),
        (f"    bare {VALUE}", f'    "{MARK}"'),
        ("", ""),
    ],
)
def test_mask_line_keeps_only_a_plain_name(text: str, expected: str) -> None:
    assert mask_line(text) == expected


def test_a_value_is_removed_wherever_it_is_repeated() -> None:
    text = f"key={VALUE}\nprint('{VALUE}')"
    assert VALUE not in _shown(text, _finding("gitleaks", 1, 1))


def test_a_short_value_is_removed_only_as_a_whole_word() -> None:
    shown = _shown('password = "test"\ntest\ntest_case()', _finding("bandit", 1, 1, "test"))
    assert shown.split("\n")[1:] == [MARK, "test_case()"]


def test_a_flagged_function_keeps_its_code_but_not_its_literals() -> None:
    shown = _shown(
        'def f(\n    password="hunter2",\n):\n    return run()', _finding("bandit", 1, 4)
    )
    assert "hunter2" not in shown and "return run()" in shown


def test_an_unclosed_string_is_masked_to_the_end_of_the_line() -> None:
    assert "hunter2" not in _shown('password = """hunter2\nmore"""', _finding("bandit", 1, 2))


def test_private_keys_are_masked_even_when_no_scanner_ran() -> None:
    body = "MIIEow" + "Q" * 58
    shown = _shown(f"{BEGIN}\n{body}\n{END}\nafter()")
    assert body not in shown and "after()" in shown


def test_mentioning_a_private_key_does_not_hide_the_code_after_it() -> None:
    shown = _shown(f'if "{BEGIN}" in text:\n    raise ValueError(text)\nrun(x)')
    assert shown.split("\n")[1:] == ["    raise ValueError(text)", "run(x)"]


@pytest.mark.parametrize(
    "secret",
    [
        "ghp_" + VALUE + "abcd",
        "AKIA" + "QWERTYUIOPASDFGH",
        "xoxb-" + "123456789012-abcdef",
        "sk-ant-" + VALUE,
        "eyJhbGciOiJI." + "eyJzdWIiOiIx." + "c2lnbmF0dXJl",
        "admin:" + "s3cr3t-pw",
    ],
)
def test_known_token_formats_are_removed_without_a_finding(secret: str) -> None:
    assert secret not in _shown(f"x = 'https://{secret}@host/'")


@pytest.mark.parametrize(
    ("message", "values"),
    [
        ("Possible hardcoded password: 'hunter2'", ("hunter2",)),
        ('Possible hardcoded password: "it\'s"', ("it's",)),
        ("Possible hardcoded password: 'a1b2\\nc3d4'", ("a1b2", "c3d4")),
        ("Possible hardcoded password: ''", ()),
        ("Something else", ()),
    ],
)
def test_bandit_messages_give_up_their_value(message: str, values: tuple[str, ...]) -> None:
    assert bandit_secret_values(message) == values


def test_secret_values_never_leave_the_finding_object() -> None:
    finding = _finding("bandit", 1, 1, VALUE)
    assert VALUE not in finding.model_dump_json() and VALUE not in repr(finding)


def test_suppression_notices_name_the_place_and_never_quote_the_code() -> None:
    head = Snapshot(
        {
            "a.py": "run()  # nosec because <b>reasons</b>\nrun()  # NOSEMGREP: x",
            "notes.md": "We never write # nosec here.",
            "sub/.semgrepignore": "*",
        },
        {},
    )
    assert suppression.find(head, {"a.py": frozenset({2})}) == (
        "a.py:2: nosemgrep comment (added or changed by this pull request)",
        "a.py:1: nosec comment",
        "sub/.semgrepignore: scanner configuration file",
    )


def test_suppression_notices_are_capped_and_say_so() -> None:
    head = Snapshot({"a.py": "\n".join(["x()  # nosec"] * 60)}, {})
    notices = suppression.find(head, {})
    assert len(notices) == suppression.MAX_NOTICES + 1
    assert notices[-1] == "and 10 more"
