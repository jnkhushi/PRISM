"""Finds attempts to silence scanners from inside the repository being reviewed.

The scanner image ignores all of these (see ``scanners-image/run_scanners.py``). They are
listed in the review so that a person can see someone asked for a result to be hidden.
Notices name the marker and its place only; they never repeat the repository's text.
"""

import re

from prism.review.source import Snapshot

CONFIG_FILES = frozenset({".bandit", ".gitleaks.toml", ".gitleaksignore", ".semgrepignore"})
MAX_NOTICES = 50
_PYTHON_MARKER = re.compile(r"#.*?\b(nosec|nosemgrep|nosem|noopengrep)\b", re.IGNORECASE)
_ANY_MARKER = re.compile(r"gitleaks:allow")


def find(head: Snapshot, added: dict[str, frozenset[int]]) -> tuple[str, ...]:
    """One notice per marker, the pull request's own additions first."""
    new: list[str] = []
    old: list[str] = []
    for path in sorted(head.files):
        added_here = added.get(path, frozenset())
        if path.rsplit("/", 1)[-1] in CONFIG_FILES:
            (new if added_here else old).append(f"{path}: scanner configuration file")
            continue
        is_python = path.endswith((".py", ".pyi"))
        for number, line in enumerate(head.lines(path), start=1):
            markers = [m.group(0) for m in _ANY_MARKER.finditer(line)]
            if is_python and (match := _PYTHON_MARKER.search(line)):
                markers.append(match.group(1).lower())
            for marker in markers:
                (new if number in added_here else old).append(f"{path}:{number}: {marker} comment")
    notices = [f"{n} (added or changed by this pull request)" for n in new] + old
    if len(notices) > MAX_NOTICES:
        hidden = len(notices) - MAX_NOTICES
        notices = [*notices[:MAX_NOTICES], f"and {hidden} more"]
    return tuple(notices)
