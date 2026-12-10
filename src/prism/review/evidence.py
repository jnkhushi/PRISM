"""Evidence gate: every finding must point at real lines in the audited head commit.

Checks, in order: the file exists in the head snapshot; the line range is inside the file;
and, when the scanner quoted the line it flagged, that quote matches the head content
(a stale or mislocated report fails here). Evidence shown to people has secrets redacted.
"""

import re

from prism.review.models import EvidenceResult, ScannerFinding
from prism.review.source import Snapshot

CONTEXT_LINES = 2
MAX_EVIDENCE_LINES = 40
_QUOTED_STRING = re.compile(r"""(['"])(?:(?!\1).)*\1""")


def _squash(text: str) -> str:
    return "".join(text.split())


def redact_line(text: str) -> str:
    """Replace string literals on a line that holds a secret with a fixed marker."""
    return _QUOTED_STRING.sub('"«redacted»"', text)


def check(
    path: str,
    start_line: int,
    end_line: int,
    head: Snapshot,
    quotes: list[ScannerFinding] | None = None,
    secret_lines: frozenset[int] = frozenset(),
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
    shown = tuple(
        (n, redact_line(lines[n - 1]) if n in secret_lines else lines[n - 1])
        for n in range(first, last + 1)
    )
    return EvidenceResult(valid=True, start_line=start_line, end_line=end_line, lines=shown)
