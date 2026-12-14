"""Changed-file and diff manifest (SYSTEM_ARCHITECTURE Q5).

Fixture diffs are computed from base and head contents with difflib (``diff_source=computed``).
Line numbers are 1-based head lines, the canonical coordinate system for findings.
"""

import difflib
import hashlib
import re

from prism.review.models import ChangedFile, Manifest
from prism.review.source import Snapshot

MAX_FILES = 50
MAX_CHANGED_LINES = 3000
_HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def _body(diff_lines: list[str]) -> list[str]:
    """The diff without its file header. Only the header may be skipped by its ``---``/``+++``
    prefix: inside a hunk, ``+++ x`` is an added line that starts with ``++``."""
    first = next((i for i, line in enumerate(diff_lines) if _HUNK.match(line)), len(diff_lines))
    return diff_lines[first:]


def added_lines_from_diff(diff_lines: list[str]) -> tuple[int, ...]:
    """Head line numbers that the unified diff adds."""
    added: list[int] = []
    head_line = 0
    for line in _body(diff_lines):
        match = _HUNK.match(line)
        if match:
            head_line = int(match.group(1))
            continue
        if line.startswith("+"):
            added.append(head_line)
            head_line += 1
        elif line.startswith(" "):
            head_line += 1
        # "-" lines exist only in base; "\ No newline" lines are markers.
    return tuple(added)


def _diff(path: str, before: str | None, after: str | None) -> list[str]:
    a = before.split("\n") if before else []
    b = after.split("\n") if after else []
    return list(
        difflib.unified_diff(a, b, fromfile=f"a/{path}", tofile=f"b/{path}", lineterm="", n=3)
    )


def build_manifest(base: Snapshot, head: Snapshot) -> Manifest:
    files: list[ChangedFile] = []
    for path in sorted(set(base.files) | set(head.files)):
        before = base.files.get(path)
        after = head.files.get(path)
        if before == after:
            continue
        status = "added" if before is None else "removed" if after is None else "modified"
        diff = _diff(path, before, after)
        added = added_lines_from_diff(diff)
        removed = sum(1 for d in _body(diff) if d.startswith("-"))
        files.append(
            ChangedFile(
                path=path,
                status=status,
                additions=len(added),
                deletions=removed,
                is_python=path.endswith((".py", ".pyi")),
                added_lines=added,
                content_sha256=(
                    hashlib.sha256(after.encode("utf-8")).hexdigest() if after is not None else None
                ),
                diff="\n".join(diff),
            )
        )
    for path, reason in sorted(head.skipped.items()):
        files.append(
            ChangedFile(
                path=path,
                status="unknown",
                additions=0,
                deletions=0,
                is_python=path.endswith(".py"),
                excluded_reason=reason,
            )
        )
    adds = sum(f.additions for f in files)
    dels = sum(f.deletions for f in files)
    within = len(files) <= MAX_FILES and adds + dels <= MAX_CHANGED_LINES
    notes = ["Diffs computed from base and head contents (fixture; no GitHub patch)."]
    if head.skipped:
        notes.append(f"{len(head.skipped)} head file(s) were not read; see excluded_reason.")
    return Manifest(
        files=tuple(files),
        total_additions=adds,
        total_deletions=dels,
        head_file_count=len(head.files),
        limits={"max_files": MAX_FILES, "max_changed_lines": MAX_CHANGED_LINES},
        within_limits=within,
        notes=tuple(notes),
    )


def added_lines_by_path(manifest: Manifest) -> dict[str, frozenset[int]]:
    return {f.path: frozenset(f.added_lines) for f in manifest.files}
