"""Fetch the files a GitHub pull request changes, pinned to exact commits (worker only).

Why files and not an archive of the repository: the scanners look at one file at a time, so
files the pull request does not touch cannot change the result for files it does. Fetching
only changed files keeps customer code on PRISM's machines to the minimum, needs no archive
extractor (a classic way in for path attacks) and does not grow with the repository.

1. Ask GitHub for the merge base. Comparing with the tip of the base branch instead would
   show other people's later commits as part of this pull request.
2. List the trees at the merge base and the head. A path whose Git object differs changed.
3. Download the objects that differ, by object ID. The ID is a hash of the content, so a
   wrong or changed file is detected.

Symlinks and submodules are recorded and never followed. Nothing here is executed.
"""

from collections.abc import Callable

from prism.github.rest import GitHubRestClient, PullDetail, TreeEntry
from prism.review.models import PullRequestRef
from prism.review.source import MAX_FILE_BYTES, ReviewSource, Snapshot, SourceError, normalise_text

MAX_CHANGED_FILES = 300
MAX_TOTAL_BYTES = 20 * 1024 * 1024
FILE_MODES = frozenset({"100644", "100755"})


def safe_path(path: str) -> bool:
    """Whether a repository path can be written under a workspace on any platform we use."""
    if len(path) > 1024 or path.startswith("/") or any(c in path for c in "\\:\0\r\n"):
        return False
    return all(part not in ("", ".", "..") and len(part) <= 255 for part in path.split("/"))


def _files(entries: list[TreeEntry]) -> dict[str, TreeEntry]:
    return {e.path: e for e in entries if e.type != "tree"}


def fetch_pull_source(
    client: GitHubRestClient,
    full_name: str,
    pull: PullDetail,
    *,
    on_progress: Callable[[], None] = lambda: None,
) -> ReviewSource:
    """Base and head content of every changed file. ``pull`` must carry the pinned SHAs."""
    comparison = client.compare(full_name, pull.base_sha, pull.head_sha)
    base_entries, base_cut = client.get_tree(full_name, comparison.merge_base_sha)
    head_entries, head_cut = client.get_tree(full_name, pull.head_sha)
    if base_cut or head_cut:
        # A shortened list would silently hide changed files, so it is never used.
        raise SourceError("the repository is too large: GitHub did not return its full file list")
    before, after = _files(base_entries), _files(head_entries)
    changed = sorted(
        path
        for path in before.keys() | after.keys()
        if path not in before
        or path not in after
        or (before[path].sha, before[path].mode) != (after[path].sha, after[path].mode)
    )
    if len(changed) > MAX_CHANGED_FILES:
        raise SourceError(f"{len(changed)} changed files; the limit is {MAX_CHANGED_FILES}")

    total = 0
    cache: dict[str, str | None] = {}

    def load(side: dict[str, TreeEntry]) -> Snapshot:
        nonlocal total
        files: dict[str, str] = {}
        skipped: dict[str, str] = {}
        for path in changed:
            entry = side.get(path)
            if entry is None:
                continue
            reason = _refusal(entry)
            if reason is not None:
                skipped[path] = reason
                continue
            if entry.sha not in cache:
                size = entry.size or 0
                total += size
                if total > MAX_TOTAL_BYTES:
                    raise SourceError("the changed files are too large in total to review")
                data = client.get_blob(full_name, entry.sha, max_bytes=size)
                cache[entry.sha] = normalise_text(data)
                on_progress()
            text = cache[entry.sha]
            if text is None:
                skipped[path] = "BINARY"
            else:
                files[path] = text
        return Snapshot(files=files, skipped=skipped)

    head = load(after)
    base = load(before)
    renames = {
        f.filename: f.previous_filename
        for f in comparison.files
        if f.status == "renamed" and f.previous_filename
    }
    return ReviewSource(
        pr=PullRequestRef(
            source="GITHUB",
            repository=full_name,
            number=pull.number,
            title=pull.title,
            author=pull.author or "(deleted account)",
            base_ref=pull.base_ref,
            head_ref=pull.head_ref,
            base_sha=pull.base_sha,
            head_sha=pull.head_sha,
            merge_base_sha=comparison.merge_base_sha,
        ),
        base=base,
        head=head,
        renames=renames,
    )


def _refusal(entry: TreeEntry) -> str | None:
    """Why this entry's content must not be read, or None."""
    if entry.mode == "120000":
        return "SYMLINK"
    if entry.type == "commit":
        return "SUBMODULE"
    if entry.mode not in FILE_MODES or entry.size is None:
        return "NOT_A_FILE"
    if not safe_path(entry.path):
        return "UNSAFE_PATH"
    if entry.size > MAX_FILE_BYTES:
        return "TOO_LARGE"
    return None
