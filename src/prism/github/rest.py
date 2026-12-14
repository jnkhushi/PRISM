"""Read-only GitHub REST client for installations, repositories and pull requests.

Everything GitHub returns is parsed into small Pydantic models; unknown fields are dropped and
malformed records fail closed. Values used to build later request paths (repository names,
SHAs) are validated against strict patterns, so a strange value can never change a URL path.

Facts checked against GitHub's documentation on 2026-12-07: ``per_page`` max 100;
pagination via the ``Link`` header (``rel="next"``); the files endpoint returns at most 3000
files; rate limits are signalled by 403/429 with ``x-ratelimit-remaining: 0`` (wait until
``x-ratelimit-reset``) or ``retry-after``.
"""

import hashlib
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field, SecretStr, ValidationError, field_validator

REQUEST_TIMEOUT_SECONDS = 20.0
USER_AGENT = "PRISM-GitHub-App"
PER_PAGE = 100
MAX_PR_FILES = 3000  # GitHub's own cap for the files endpoint

# owner: letters, digits, hyphens (max 39). repo: letters, digits, ".", "_", "-" (max 100).
FULL_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
# SHA-1 (40 hex) or SHA-256 (64 hex) object IDs.
SHA_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

ErrorCode = Literal[
    "unauthorized", "forbidden", "not_found", "rate_limited", "server", "malformed", "unreachable"
]


class GitHubApiError(Exception):
    """A GitHub request failed. The message never contains tokens or response bodies."""

    def __init__(
        self,
        message: str,
        *,
        code: ErrorCode,
        status_code: int | None = None,
        retry_at: datetime | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code
        self.retry_at = retry_at


class _Model(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class RepoPermissionFlags(_Model):
    admin: bool = False
    maintain: bool = False
    push: bool = False
    triage: bool = False
    pull: bool = False


class GitHubInstallation(_Model):
    id: int = Field(gt=0)
    account_id: int = Field(gt=0)
    account_login: str = Field(min_length=1, max_length=39)
    account_type: str
    permissions: dict[str, str] = Field(default_factory=dict)
    suspended_at: datetime | None = None


class GitHubRepo(_Model):
    id: int = Field(gt=0)
    full_name: str
    private: bool
    default_branch: str = Field(min_length=1, max_length=255)
    archived: bool = False
    permissions: RepoPermissionFlags | None = None

    @field_validator("full_name")
    @classmethod
    def _check_full_name(cls, value: str) -> str:
        return check_full_name(value)


class PullSummary(_Model):
    number: int = Field(gt=0)
    title: str = Field(max_length=1024)
    state: str
    draft: bool = False
    author: str | None = None
    head_sha: str
    base_sha: str
    head_ref: str = Field(max_length=255)
    base_ref: str = Field(max_length=255)
    updated_at: datetime
    html_url: str = Field(max_length=2048)

    @field_validator("head_sha", "base_sha")
    @classmethod
    def _check_sha(cls, value: str) -> str:
        if not SHA_RE.fullmatch(value):
            raise ValueError("not a commit SHA")
        return value


class PullDetail(PullSummary):
    changed_files: int = Field(ge=0)
    additions: int = Field(ge=0)
    deletions: int = Field(ge=0)
    commits: int = Field(ge=0)


class CompareFile(_Model):
    filename: str = Field(min_length=1, max_length=4096)
    status: str
    previous_filename: str | None = Field(default=None, max_length=4096)


class Comparison(_Model):
    """The merge base of two commits, and which files GitHub considers renamed."""

    merge_base_sha: str
    files: list[CompareFile]

    @field_validator("merge_base_sha")
    @classmethod
    def _check_sha(cls, value: str) -> str:
        if not SHA_RE.fullmatch(value):
            raise ValueError("not a commit SHA")
        return value


class TreeEntry(_Model):
    path: str = Field(min_length=1, max_length=4096)
    mode: str
    type: str
    sha: str
    size: int | None = Field(default=None, ge=0)

    @field_validator("sha")
    @classmethod
    def _check_sha(cls, value: str) -> str:
        if not SHA_RE.fullmatch(value):
            raise ValueError("not a Git object ID")
        return value


class PullFile(_Model):
    filename: str = Field(min_length=1, max_length=4096)
    status: Literal["added", "removed", "modified", "renamed", "copied", "changed", "unchanged"]
    additions: int = Field(ge=0)
    deletions: int = Field(ge=0)
    changes: int = Field(ge=0)
    patch: str | None = None
    previous_filename: str | None = Field(default=None, max_length=4096)


def check_full_name(value: str) -> str:
    """Return ``owner/name`` if it is a safe GitHub repository name, else raise ValueError."""
    if not FULL_NAME_RE.fullmatch(value) or value.split("/")[1] in {".", ".."}:
        raise ValueError("not a valid owner/name repository")
    return value


class GitHubRestClient:
    """Read-only calls made with one token (a user token or an installation token)."""

    def __init__(
        self, http: httpx.Client, *, api_url: str, api_version: str, token: SecretStr
    ) -> None:
        self._http = http
        self._base = api_url.rstrip("/")
        base_parts = urlsplit(self._base)
        self._origin = (base_parts.scheme, base_parts.netloc)
        self._headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token.get_secret_value()}",
            "X-GitHub-Api-Version": api_version,
            "User-Agent": USER_AGENT,
        }

    # --- Endpoints -----------------------------------------------------------------------------

    def list_installations(self) -> list[GitHubInstallation]:
        items, _ = self._paginate("/user/installations", key="installations", limit=1000)
        result = []
        for raw in items:
            account = raw.get("account") if isinstance(raw, dict) else None
            if not isinstance(account, dict):
                raise GitHubApiError("Installation without an account", code="malformed")
            result.append(
                self._parse(
                    GitHubInstallation,
                    {
                        "id": raw.get("id"),
                        "account_id": account.get("id"),
                        "account_login": account.get("login"),
                        "account_type": account.get("type"),
                        "permissions": raw.get("permissions") or {},
                        "suspended_at": raw.get("suspended_at"),
                    },
                )
            )
        return result

    def list_installation_repos(self, installation_id: int) -> list[GitHubRepo]:
        items, _ = self._paginate(
            f"/user/installations/{_positive(installation_id)}/repositories",
            key="repositories",
            limit=5000,
        )
        return [self._parse(GitHubRepo, raw) for raw in items]

    def list_open_pulls(self, full_name: str, *, limit: int = 100) -> list[PullSummary]:
        items, _ = self._paginate(
            f"/repos/{_repo_path(full_name)}/pulls",
            params={"state": "open", "sort": "updated", "direction": "desc"},
            key=None,
            limit=limit,
        )
        return [self._parse(PullSummary, _flatten_pull(raw)) for raw in items]

    def get_pull(self, full_name: str, number: int) -> PullDetail:
        raw = self._get_json(f"/repos/{_repo_path(full_name)}/pulls/{_positive(number)}")
        return self._parse(PullDetail, _flatten_pull(raw))

    def list_pull_files(self, full_name: str, number: int) -> tuple[list[PullFile], bool]:
        """Changed files, and whether the list was cut short at GitHub's 3000-file cap."""
        items, truncated = self._paginate(
            f"/repos/{_repo_path(full_name)}/pulls/{_positive(number)}/files",
            key=None,
            limit=MAX_PR_FILES,
        )
        return [self._parse(PullFile, raw) for raw in items], truncated

    def compare(self, full_name: str, base_sha: str, head_sha: str) -> Comparison:
        """Where the pull request branched off, and its renames (GitHub lists up to 300 files)."""
        raw = self._get_json(
            f"/repos/{_repo_path(full_name)}/compare/{_sha(base_sha)}...{_sha(head_sha)}",
            {"per_page": 1},  # commits are not needed; files always come with the first page
        )
        if not isinstance(raw, dict):
            raise GitHubApiError("GitHub returned an unexpected comparison", code="malformed")
        return self._parse(
            Comparison,
            {
                "merge_base_sha": _sub_object(raw, "merge_base_commit").get("sha"),
                "files": raw.get("files") or [],
            },
        )

    def get_tree(self, full_name: str, commit_sha: str) -> tuple[list[TreeEntry], bool]:
        """Every entry of a commit's tree, and whether GitHub cut the list short."""
        raw = self._get_json(
            f"/repos/{_repo_path(full_name)}/git/trees/{_sha(commit_sha)}", {"recursive": "1"}
        )
        if not isinstance(raw, dict) or not isinstance(raw.get("tree"), list):
            raise GitHubApiError("GitHub returned an unexpected tree", code="malformed")
        entries = [self._parse(TreeEntry, item) for item in raw["tree"]]
        return entries, raw.get("truncated") is not False

    def get_blob(self, full_name: str, sha: str, *, max_bytes: int) -> bytes:
        """One file's exact bytes. Stops reading at ``max_bytes``; checks the Git object ID."""
        url = f"{self._base}/repos/{_repo_path(full_name)}/git/blobs/{_sha(sha)}"
        headers = {**self._headers, "Accept": "application/vnd.github.raw+json"}
        data = bytearray()
        try:
            with self._http.stream(
                "GET", url, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS
            ) as response:
                if response.status_code != 200:
                    raise _error_for(response)
                for chunk in response.iter_bytes():
                    data += chunk
                    if len(data) > max_bytes:
                        raise GitHubApiError(
                            "GitHub sent more data than the file's size", code="malformed"
                        )
        except httpx.HTTPError as exc:
            raise GitHubApiError(
                f"Could not reach GitHub ({type(exc).__name__})", code="unreachable"
            ) from None
        content = bytes(data)
        if git_blob_id(content) != sha:
            raise GitHubApiError("File content does not match its Git ID", code="malformed")
        return content

    # --- Plumbing ------------------------------------------------------------------------------

    def _get(self, url: str, params: dict[str, Any] | None = None) -> httpx.Response:
        try:
            response = self._http.get(
                url, params=params, headers=self._headers, timeout=REQUEST_TIMEOUT_SECONDS
            )
        except httpx.HTTPError as exc:
            raise GitHubApiError(
                f"Could not reach GitHub ({type(exc).__name__})", code="unreachable"
            ) from None
        if response.status_code != 200:
            raise _error_for(response)
        return response

    def _get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        return _json(self._get(self._base + path, params))

    def _paginate(
        self,
        path: str,
        *,
        key: str | None,
        limit: int,
        params: dict[str, Any] | None = None,
    ) -> tuple[list[Any], bool]:
        """Collect up to ``limit`` items across pages. Returns (items, truncated)."""
        items: list[Any] = []
        for page in self._pages(path, {**(params or {}), "per_page": PER_PAGE}):
            records = page.get(key) if key and isinstance(page, dict) else page
            if not isinstance(records, list):
                raise GitHubApiError("GitHub returned an unexpected list", code="malformed")
            items.extend(records)
            if len(items) >= limit:
                return items[:limit], True
        return items, False

    def _pages(self, path: str, params: dict[str, Any]) -> Iterator[Any]:
        url: str | None = self._base + path
        first = True
        pages = 0
        while url is not None:
            pages += 1
            if pages > 200:  # hard stop: never loop forever on a broken Link header
                raise GitHubApiError("Too many pages from GitHub", code="malformed")
            response = self._get(url, params if first else None)
            first = False
            yield _json(response)
            url = self._next_link(response)

    def _next_link(self, response: httpx.Response) -> str | None:
        next_url = response.links.get("next", {}).get("url")
        if not next_url:
            return None
        parts = urlsplit(next_url)
        # Only follow pagination links back to the same API host (never elsewhere).
        if (parts.scheme, parts.netloc) != self._origin:
            raise GitHubApiError("GitHub pagination link points elsewhere", code="malformed")
        return str(next_url)

    @staticmethod
    def _parse[M: BaseModel](model: type[M], raw: Any) -> M:
        try:
            return model.model_validate(raw)
        except ValidationError:
            raise GitHubApiError(
                f"GitHub returned an unexpected {model.__name__} record", code="malformed"
            ) from None


def _json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        raise GitHubApiError(
            "GitHub returned a response that is not JSON", code="malformed"
        ) from None


def git_blob_id(content: bytes) -> str:
    """The ID Git gives this content. SHA-1 identifies it here; it is not a security boundary."""
    header = f"blob {len(content)}\0".encode()
    return hashlib.sha1(header + content, usedforsecurity=False).hexdigest()


def _sha(value: str) -> str:
    if not SHA_RE.fullmatch(value):
        raise ValueError("expected a Git object ID")
    return value


def _positive(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("expected a positive integer")
    return value


def _repo_path(full_name: str) -> str:
    owner, name = check_full_name(full_name).split("/")
    return f"{quote(owner, safe='')}/{quote(name, safe='')}"


def _flatten_pull(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise GitHubApiError("GitHub returned an unexpected pull request", code="malformed")
    head = _sub_object(raw, "head")
    base = _sub_object(raw, "base")
    user = _sub_object(raw, "user")  # null for deleted ("ghost") accounts
    return {
        **raw,
        "author": user.get("login"),
        "head_sha": head.get("sha"),
        "base_sha": base.get("sha"),
        "head_ref": head.get("ref"),
        "base_ref": base.get("ref"),
    }


def _sub_object(raw: dict[str, Any], key: str) -> dict[str, Any]:
    value = raw.get(key)
    return value if isinstance(value, dict) else {}


def _error_for(response: httpx.Response) -> GitHubApiError:
    status = response.status_code
    if status in (403, 429):
        retry_at = _retry_at(response)
        if retry_at is not None:
            return GitHubApiError(
                f"GitHub rate limit reached (HTTP {status})",
                code="rate_limited",
                status_code=status,
                retry_at=retry_at,
            )
    code: ErrorCode
    if status == 401:
        code = "unauthorized"
    elif status in (403, 429):
        code = "forbidden"
    elif status == 404:
        code = "not_found"
    elif status >= 500:
        code = "server"
    else:
        code = "malformed"
    return GitHubApiError(f"GitHub request failed (HTTP {status})", code=code, status_code=status)


def _retry_at(response: httpx.Response) -> datetime | None:
    now = datetime.now(UTC)
    retry_after = response.headers.get("retry-after", "")
    if retry_after.isdigit():
        return now + timedelta(seconds=int(retry_after))
    if response.headers.get("x-ratelimit-remaining") == "0":
        reset = response.headers.get("x-ratelimit-reset", "")
        if reset.isdigit():
            return datetime.fromtimestamp(int(reset), UTC)
        return now + timedelta(minutes=1)
    return None
