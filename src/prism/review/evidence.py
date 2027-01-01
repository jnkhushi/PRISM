"""Evidence gate: every finding must point at real lines in the audited head commit.

Checks, in order: the file exists in the head snapshot; the line range is inside the file;
and, when the scanner quoted the line it flagged, that quote matches the head content
(a stale or mislocated report fails here). Evidence lines pass through the review's Redactor.
Characters that are invisible or reorder text are spelled out, so the shown code cannot mislead.
"""

import re

from prism.review.models import EvidenceResult, ScannerFinding
from prism.review.redaction import Redactor
from prism.review.source import Snapshot

CONTEXT_LINES = 2
MAX_EVIDENCE_LINES = 40
MAX_LINE_CHARS = 400  # minified files have lines of any length
# Zero-width characters, and those that change the direction in which text is displayed.
_HIDDEN = re.compile("[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")


def _squash(text: str) -> str:
    """Without whitespace or a byte order mark, which the scanners do not quote."""
    return "".join(text.replace("\ufeff", "").split())


def _visible(text: str) -> str:
    return _HIDDEN.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


def _short(text: str) -> str:
    if len(text) <= MAX_LINE_CHARS:
        return text
    return f"{text[:MAX_LINE_CHARS]} … ({len(text) - MAX_LINE_CHARS} more characters)"


def check(
    path: str,
    start_line: int,
    end_line: int,
    head: Snapshot,
    quotes: list[ScannerFinding] | None = None,
    *,
    redactor: Redactor,
) -> EvidenceResult:
    """Validate a location against the head snapshot and collect its evidence lines."""

    def fail(error: str) -> EvidenceResult:
        return EvidenceResult(valid=False, error=error, start_line=start_line, end_line=end_line)

    if path not in head.files:
        return fail("FILE_NOT_IN_HEAD")
    lines = head.lines(path)
    if start_line < 1 or end_line < start_line:
        return fail("INVALID_RANGE")
    if end_line > len(lines):
        return fail("LINE_OUT_OF_RANGE")
    for source in quotes or []:
        if source.quoted is None:
            continue
        actual = lines[source.start_line - 1] if source.start_line <= len(lines) else ""
        if _squash(source.quoted) != _squash(actual):
            return fail(f"QUOTE_MISMATCH:{source.tool}")
    first = max(1, start_line - CONTEXT_LINES)
    last = min(len(lines), end_line + CONTEXT_LINES, first + MAX_EVIDENCE_LINES - 1)
    # Redact the whole line first: cutting it could split a secret so it is not recognised.
    shown = tuple(
        (n, _short(_visible(redactor.line(path, n, lines[n - 1])))) for n in range(first, last + 1)
    )
    return EvidenceResult(valid=True, start_line=start_line, end_line=end_line, lines=shown)
