"""Fetching a pull request's files from a simulated GitHub: exact commits, hostile content."""

from typing import Any

import httpx
import pytest
from github_fake import API, INSTALLATION_TOKEN, SHA_A, SHA_B, FakeGitHub
from pydantic import SecretStr

from prism.github import fetch
from prism.github.fetch import fetch_pull_source, safe_path
from prism.github.rest import GitHubApiError, GitHubRestClient, git_blob_id
from prism.review.manifest import build_manifest
from prism.review.source import MAX_FILE_BYTES, ReviewSource, SourceError

REPO = "acme/app"
SHA_C = "c" * 40


def _client(gh: FakeGitHub) -> GitHubRestClient:
    return GitHubRestClient(
        httpx.Client(transport=httpx.MockTransport(gh.handler)),
        api_url=API,
        api_version="2026-03-10",
        token=SecretStr(INSTALLATION_TOKEN),
    )


def _fetch(gh: FakeGitHub) -> ReviewSource:
    client = _client(gh)
    return fetch_pull_source(client, REPO, client.get_pull(REPO, 7))


def _gh(base: dict[str, Any], head: dict[str, Any]) -> FakeGitHub:
    gh = FakeGitHub()
    gh.add_pull(REPO, 7, base, head)
    return gh


def test_git_blob_id_matches_git() -> None:
    # `printf 'hello\n' | git hash-object --stdin`
    assert git_blob_id(b"hello\n") == "ce013625030ba8dba906f756967f9e9ca394464a"


def test_only_changed_files_are_downloaded() -> None:
    gh = _gh({"a.py": "x = 1\n", "same.py": "s\n"}, {"a.py": "x = 2\n", "same.py": "s\n"})
    source = _fetch(gh)
    assert source.head.files == {"a.py": "x = 2"} and source.base.files == {"a.py": "x = 1"}
    assert (source.pr.source, source.pr.head_sha, source.pr.merge_base_sha) == (
        "GITHUB",
        SHA_A,
        SHA_B,
    )
    assert sum("/git/blobs/" in p for p in gh.api_paths()) == 2


def test_changes_are_measured_from_the_merge_base() -> None:
    """Someone else's later commit on main must not look like part of this pull request."""
    gh = _gh({"a.py": "1\n", "other.py": "new on main\n"}, {"a.py": "2\n", "other.py": "old\n"})
    gh.commits[SHA_C] = {"a.py": "1\n", "other.py": "old\n"}
    gh.merge_bases[(SHA_B, SHA_A)] = SHA_C
    source = _fetch(gh)
    assert set(source.head.files) == {"a.py"}
    assert source.pr.base_sha == SHA_B and source.pr.merge_base_sha == SHA_C


def test_renames_come_from_github_but_content_decides() -> None:
    gh = _gh({"old.py": "a\nb\n"}, {"new.py": "a\nb\nc\n"})
    gh.compare_files = [{"filename": "new.py", "status": "renamed", "previous_filename": "old.py"}]
    source = _fetch(gh)
    (moved,) = build_manifest(source.base, source.head, source.renames).files
    assert (moved.status, moved.added_lines) == ("renamed", (3,))


@pytest.mark.parametrize(
    ("entry", "reason"),
    [
        ({"mode": "120000", "size": 11}, "SYMLINK"),
        ({"mode": "160000", "type": "commit"}, "SUBMODULE"),
        ({"size": MAX_FILE_BYTES + 1}, "TOO_LARGE"),
        ({"mode": "100600", "size": 3}, "NOT_A_FILE"),
        ({}, "NOT_A_FILE"),  # no size
    ],
)
def test_special_entries_are_recorded_and_never_downloaded(
    entry: dict[str, Any], reason: str
) -> None:
    gh = _gh({}, {"thing.py": entry})
    source = _fetch(gh)
    assert source.head.skipped == {"thing.py": reason} and source.head.files == {}
    assert not any("/git/blobs/" in p for p in gh.api_paths())


@pytest.mark.parametrize(
    "path",
    ["../x.py", "a/../../x.py", "/etc/passwd", "a\\..\\x.py", "C:/x.py", "a//b.py", "./a.py"]
    + ["a\0.py", "a\nb.py", "a/" + "x" * 300, ""],
)
def test_unsafe_paths_are_refused(path: str) -> None:
    assert not safe_path(path)


def test_a_path_that_escapes_is_skipped_not_fetched() -> None:
    source = _fetch(_gh({}, {"../../evil.py": "x\n", "ok.py": "y\n"}))
    assert source.head.skipped == {"../../evil.py": "UNSAFE_PATH"}
    assert source.head.files == {"ok.py": "y"}


def test_binary_files_are_listed_as_skipped() -> None:
    assert _fetch(_gh({}, {"logo.bin": b"\0\1\2"})).head.skipped == {"logo.bin": "BINARY"}


def test_content_that_does_not_match_its_git_id_is_refused() -> None:
    gh = _gh({}, {"a.py": "x = 1\n"})
    sha = git_blob_id(b"x = 1\n")
    gh.overrides[f"/repos/{REPO}/git/blobs/{sha}"] = httpx.Response(200, content=b"x = 9\n")
    with pytest.raises(GitHubApiError) as caught:
        _fetch(gh)
    assert caught.value.code == "malformed"


def test_more_data_than_promised_is_refused() -> None:
    gh = _gh({}, {"a.py": "x = 1\n"})
    sha = git_blob_id(b"x = 1\n")
    gh.overrides[f"/repos/{REPO}/git/blobs/{sha}"] = httpx.Response(200, content=b"x" * 10_000)
    with pytest.raises(GitHubApiError, match="more data"):
        _fetch(gh)


def test_a_shortened_file_list_is_never_used() -> None:
    gh = _gh({}, {"a.py": "x\n"})
    gh.tree_truncated = True
    with pytest.raises(SourceError, match="too large"):
        _fetch(gh)


def test_too_many_changed_files_are_refused() -> None:
    head = {f"f{n}.py": f"{n}\n" for n in range(fetch.MAX_CHANGED_FILES + 1)}
    with pytest.raises(SourceError, match="changed files"):
        _fetch(_gh({}, head))


def test_total_size_is_limited(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(fetch, "MAX_TOTAL_BYTES", 10)
    with pytest.raises(SourceError, match="in total"):
        _fetch(_gh({}, {"a.py": "x" * 8, "b.py": "y" * 8}))


def test_object_ids_are_validated_before_use_in_a_url() -> None:
    client = _client(FakeGitHub())
    for bad in ("../../user", "main", "A" * 40, ""):
        with pytest.raises(ValueError):
            client.get_blob(REPO, bad, max_bytes=10)
        with pytest.raises(ValueError):
            client.get_tree(REPO, bad)
        with pytest.raises(ValueError):
            client.compare(REPO, SHA_A, bad)
