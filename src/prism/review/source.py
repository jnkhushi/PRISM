"""Review intake: a pull request's base and head content as untrusted, read-only data.

Fixtures are loaded here. GitHub pull requests are fetched by the worker (``prism.github.fetch``)
and arrive as the same ``ReviewSource``. Repository content is read as bytes and never imported,
executed or installed.
"""

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from prism.review.models import PullRequestRef

FIXTURES_ROOT = Path(__file__).resolve().parents[3] / "fixtures"
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 2000
_FIXTURE_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


class SourceError(Exception):
    """The source cannot be reviewed (missing, unsafe or too large)."""


@dataclass(frozen=True)
class Snapshot:
    """Files of one commit: relative POSIX path -> text, plus files skipped and why.

    Fixtures hold the whole tree; GitHub pull requests hold only the files they change.
    """

    files: dict[str, str]
    skipped: dict[str, str]

    def tree_id(self) -> str:
        """Content identity of the tree (40 hex). Same files, same bytes -> same ID."""
        digest = hashlib.sha256()
        for path in sorted(self.files):
            content = hashlib.sha256(self.files[path].encode("utf-8")).hexdigest()
            digest.update(f"{path}\0{content}\n".encode())
        return digest.hexdigest()[:40]

    def lines(self, path: str) -> list[str]:
        return self.files[path].split("\n")


@dataclass(frozen=True)
class ReviewSource:
    pr: PullRequestRef
    base: Snapshot
    head: Snapshot
    renames: dict[str, str] = field(default_factory=dict)  # head path -> merge-base path


def normalise_text(data: bytes) -> str | None:
    """Decode a file with the line numbers Python and the scanners use; None for binary content.

    Python ends a line at a lone carriage return too. Counting it as part of the line would shift
    every scanner result below it, so its evidence check would fail and the result be dismissed.
    """
    if b"\0" in data:
        return None
    text = data.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return text[:-1] if text.endswith("\n") else text


def load_tree(root: Path) -> Snapshot:
    """Read every regular file under ``root``. Symlinks and escapes are refused."""
    root = root.resolve()
    if not root.is_dir():
        raise SourceError(f"tree not found: {root.name}")
    files: dict[str, str] = {}
    skipped: dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        rel = item.relative_to(root).as_posix()
        if item.is_symlink():
            skipped[rel] = "SYMLINK"
            continue
        if not item.is_file():
            continue
        if not item.resolve().is_relative_to(root):
            skipped[rel] = "OUTSIDE_TREE"
            continue
        if item.suffix == ".pyc":  # local build output; other files there are read normally
            continue
        if len(files) >= MAX_FILES:
            raise SourceError(f"more than {MAX_FILES} files")
        if item.stat().st_size > MAX_FILE_BYTES:
            skipped[rel] = "TOO_LARGE"
            continue
        text = normalise_text(item.read_bytes())
        if text is None:
            skipped[rel] = "BINARY"
            continue
        files[rel] = text
    return Snapshot(files=files, skipped=skipped)


def fixture_dir(fixture_id: str, root: Path = FIXTURES_ROOT) -> Path:
    if not fixture_id or not set(fixture_id) <= _FIXTURE_ID_CHARS or len(fixture_id) > 64:
        raise SourceError("invalid fixture id")
    # Fixture IDs map to directories by a fixed table, never by joining user input.
    known = {"sample-pr-1": "sample-pr"}
    if fixture_id not in known:
        raise SourceError("unknown fixture")
    return root / known[fixture_id]


def fixture_metadata(fixture_id: str, root: Path = FIXTURES_ROOT) -> dict[str, str | int]:
    data = json.loads((fixture_dir(fixture_id, root) / "pr.json").read_text(encoding="utf-8"))
    if data.get("fixture_id") != fixture_id:
        raise SourceError("fixture metadata does not match its id")
    return {
        key: data[key]
        for key in ("fixture_id", "repository", "number", "title", "author", "base_ref")
        + ("head_ref", "description")
    }


def load_fixture(fixture_id: str, root: Path = FIXTURES_ROOT) -> ReviewSource:
    directory = fixture_dir(fixture_id, root)
    meta = fixture_metadata(fixture_id, root)
    base = load_tree(directory / "base")
    head = load_tree(directory / "head")
    pr = PullRequestRef(
        source="FIXTURE",
        fixture_id=fixture_id,
        repository=str(meta["repository"]),
        number=int(meta["number"]),
        title=str(meta["title"]),
        author=str(meta["author"]),
        base_ref=str(meta["base_ref"]),
        head_ref=str(meta["head_ref"]),
        base_sha=base.tree_id(),
        head_sha=head.tree_id(),
    )
    return ReviewSource(pr=pr, base=base, head=head)
