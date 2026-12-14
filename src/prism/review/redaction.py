"""Keeps detected secrets out of everything a review stores, shows or exports.

Three layers, because each one alone misses cases:

1. Lines a scanner flagged as holding a secret, and private-key blocks, are masked. Only a
   leading name such as ``api_key =`` is kept. When a line is ambiguous, all of it is masked.
2. The secret values found on those lines are then removed wherever else they appear.
3. Well-known token formats are removed even if no scanner flagged them.

Limit: a secret that no scanner detects and that has no known format cannot be recognised.
"""

import ast
import re
from collections.abc import Iterable

from prism.review.models import ScannerFinding
from prism.review.source import Snapshot

MARK = "«redacted»"
MIN_VALUE_CHARS = 4
# Shorter values are removed only as whole words, so a weak password like "test" does not
# blank out every identifier containing it.
MIN_SUBSTRING_CHARS = 8

_LITERAL = re.compile(r"""(['"])((?:\\.|(?!\1).)*)\1""")
# Only plain shapes keep their name: `key =`, `key:`, `"key":`, `- key:`, `export KEY=`,
# `config["key"] =`. Anything else, such as a call, is ambiguous and is masked completely.
_NAME_PREFIX = re.compile(
    r"""^(\s*(?:[-{]\s*)?(?:export\s+)?
        (?:["'][A-Za-z_][\w.\-]{0,40}["']
          |[A-Za-z_][\w.\-]{0,40}(?:\[["'][\w.\-]{1,40}["']\])?)
        \s*[=:])\s*[^\s=]""",
    re.VERBOSE,
)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_\-]{16,}")
_VALUE_TOKEN = re.compile(r"""[^\s"'`,;(){}\[\]]{8,}""")
# Formats specific enough to remove on sight. The engine may not import the application's log
# scrubber (tests/test_ui_boundary.py), so it keeps its own list.
_KNOWN_TOKENS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9_.\-]{20,}"),  # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{10,}"),  # Anthropic
    re.compile(r"\bA(?:KIA|SIA)[A-Z0-9]{16}\b"),  # AWS access key ID
    re.compile(r"\bxox[abeoprs]-[A-Za-z0-9\-]{10,}"),  # Slack
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),  # JWT
    re.compile(r"(?i)(?<=\bbearer )[A-Za-z0-9\-._~+/]{16,}=*"),
    re.compile(r"(?<=://)[^/@\s'\"]+:[^/@\s'\"]+(?=@)"),  # user:password in a URL
)
_KEY_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY")
_KEY_END = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY")
# A line that can belong to a key's body: base64, possibly quoted or joined, or a header.
_KEY_BODY = re.compile(
    r"""^[\s"'#+>|]*(?:[A-Za-z0-9+/=]*|(?:Proc-Type|DEK-Info):.*)(?:\\[nr])*["',+\s\\)]*$"""
)
_BANDIT_VALUE = re.compile(r"^Possible hardcoded password: (.+)$", re.DOTALL)


def bandit_secret_values(message: str) -> tuple[str, ...]:
    """The password Bandit repeats in its B105-B107 messages, one entry per line."""
    match = _BANDIT_VALUE.match(message)
    if match is None:
        return ()
    quoted = match.group(1).strip()
    try:
        value = ast.literal_eval(quoted)
    except SyntaxError, ValueError:
        value = quoted.strip("'\"")
    return tuple(line.strip() for line in str(value).splitlines() if line.strip())


def _name_prefix(text: str) -> str:
    """The plain name a line assigns to, or "" when there is none that is safe to keep."""
    match = _NAME_PREFIX.match(text)
    if match is None:
        return ""
    name = match.group(1)
    looks_secret = any(re.search(r"\d", token) for token in _LONG_TOKEN.findall(name))
    return "" if looks_secret else name


def mask_line(text: str) -> str:
    """Mask a line that holds a secret, keeping only a plain leading name."""
    if not text.strip():
        return text
    if name := _name_prefix(text):
        return f'{name} "{MARK}"'
    indent = text[: len(text) - len(text.lstrip())]
    return f'{indent}"{MARK}"'


def _mask_literals(text: str) -> str:
    """Mask the string literals on a line; mask the whole line if a quote stays open."""
    masked = _LITERAL.sub(f'"{MARK}"', text)
    rest = masked.replace(f'"{MARK}"', "")
    return mask_line(text) if "'" in rest or '"' in rest else masked


def _values_on(text: str) -> list[str]:
    rest = text[len(_name_prefix(text)) :]
    return [m.group(2) for m in _LITERAL.finditer(rest)] or _VALUE_TOKEN.findall(rest)


class Redactor:
    """Built once per review from its scanner results and head snapshot."""

    def __init__(self, findings: Iterable[ScannerFinding], head: Snapshot) -> None:
        self._whole: dict[str, set[int]] = {}  # the line is a secret, or holds one anywhere
        self._literals: dict[str, set[int]] = {}  # the secret is one of the string literals
        values: set[str] = set()
        for path, text in head.files.items():
            lines = text.split("\n")
            key_lines = _private_key_lines(lines)
            self._whole[path] = key_lines
            for n in key_lines:
                values.update(_LONG_TOKEN.findall(lines[n - 1]))
        for item in findings:
            if item.category != "SECRET_EXPOSURE":
                continue
            values.update(item.secret_values)
            if item.path not in head.files:
                continue
            lines = head.lines(item.path)
            numbers = range(max(1, item.start_line), min(item.end_line, len(lines)) + 1)
            kind = self._literals if item.tool == "bandit" else self._whole
            kind.setdefault(item.path, set()).update(numbers)
            for n in numbers:
                # Bandit can flag a whole function, so only its literals count as values.
                if item.tool != "bandit":
                    values.update(_values_on(lines[n - 1]))
        self._patterns = [
            re.compile(re.escape(v) if len(v) >= MIN_SUBSTRING_CHARS else rf"\b{re.escape(v)}\b")
            for v in sorted(values, key=lambda v: (-len(v), v))
            if len(v) >= MIN_VALUE_CHARS
        ]

    def text(self, value: str) -> str:
        """Remove known secret values and known token formats from any text."""
        for pattern in self._patterns:
            value = pattern.sub(MARK, value)
        for pattern in _KNOWN_TOKENS:
            value = pattern.sub(MARK, value)
        return value

    def line(self, path: str, number: int, value: str) -> str:
        """A line of the head snapshot, safe to store and show."""
        if number in self._whole.get(path, ()):
            value = mask_line(value)
        elif number in self._literals.get(path, ()):
            value = _mask_literals(value)
        return self.text(value)


def _private_key_lines(lines: list[str]) -> set[int]:
    found: set[int] = set()
    inside = False
    for number, line in enumerate(lines, start=1):
        if _KEY_BEGIN.search(line):
            inside = True
        elif inside and not _KEY_END.search(line) and not _KEY_BODY.match(line):
            inside = False  # only a mention of a key, or an unfinished one
        if inside:
            found.add(number)
        if _KEY_END.search(line):
            inside = False
    return found
