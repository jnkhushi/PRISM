"""Changed-file and diff manifest (SYSTEM_ARCHITECTURE Q5).

Diffs are computed from base and head contents with difflib, never taken from GitHub.
Line numbers are 1-based head lines, the canonical coordinate system for findings.
"""

import difflib
import hashlib
import re
from collections import Counter

from prism.review.models import ChangedFile, Manifest
from prism.review.source import Snapshot

MAX_FILES = 50
MAX_CHANGED_LINES = 3000
# difflib's worst case grows much faster than its input, and the input is untrusted. Files that
# still differ over more lines than this after trimming are compared by line content instead.
MAX_DIFF_LINES = 5000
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


def _changes(path: str, before: str | None, after: str | None) -> tuple[list[str], list[int], int]:
    """(diff lines, added head line numbers, removed line count) for one file."""
    a = before.split("\n") if before else []
    b = after.split("\n") if after else []
    start = 0
    while start < min(len(a), len(b)) and a[start] == b[start]:
        start += 1
    end = 0
    while end < min(len(a), len(b)) - start and a[-1 - end] == b[-1 - end]:
        end += 1
    if max(len(a), len(b)) - start - end <= MAX_DIFF_LINES:
        diff = _diff(path, before, after)
        removed = sum(1 for d in _body(diff) if d.startswith("-"))
        return diff, list(added_lines_from_diff(diff)), removed
    old = Counter(a[start : len(a) - end])
    new = Counter(b[start : len(b) - end])
    budget = old.copy()
    added = []
    for n in range(start, len(b) - end):
        if budget[b[n]] > 0:
            budget[b[n]] -= 1
        else:
            added.append(n + 1)
    return ["(diff too large to show)"], added, sum((old - new).values())


def build_manifest(
    base: Snapshot, head: Snapshot, renames: dict[str, str] | None = None
) -> Manifest:
    """``renames`` maps a head path to its merge-base path, so a moved file is not "all new"."""
    moved = {
        new: old
        for new, old in (renames or {}).items()
        if new in head.files and old in base.files and old not in head.files
    }
    files: list[ChangedFile] = []
    for path in sorted((set(base.files) | set(head.files)) - set(moved.values())):
        before = base.files.get(moved.get(path, path))
        after = head.files.get(path)
        if before == after and path not in moved:
            continue
        if path not in head.files and path in head.skipped:
            continue  # listed below with the reason its head content was not read
        status = "added" if before is None else "removed" if after is None else "modified"
        diff, added, removed = _changes(path, before, after)
        files.append(
            ChangedFile(
                path=path,
                status="renamed" if path in moved else status,
                previous_path=moved.get(path),
                additions=len(added),
                deletions=removed,
                is_python=path.endswith((".py", ".pyi")),
                added_lines=tuple(added),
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
                is_python=path.endswith((".py", ".pyi")),
                excluded_reason=reason,
            )
        )
    adds = sum(f.additions for f in files)
    dels = sum(f.deletions for f in files)
    within = len(files) <= MAX_FILES and adds + dels <= MAX_CHANGED_LINES
    notes = ["Diffs computed by PRISM from base and head contents."]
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
