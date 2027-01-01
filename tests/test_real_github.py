"""PRISM's own GitHub code against the real GitHub. Nothing here is simulated. Reads only.

These run only when asked for: ``uv run pytest -m real_github tests/test_real_github.py``. The
usual test run and CI leave them out. They read their own variables and never ``.env``, so they
cannot use PRISM's own App by accident. A missing variable is a failure and not a skip: a run that
proved nothing must not look like a success.
"""

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pydantic import SecretStr

from prism.github.app_auth import (
    READ_ONLY_PERMISSIONS,
    GitHubAppAuthError,
    GitHubAppCredentials,
    InstallationToken,
    create_app_jwt,
    end_installation_token,
    mint_installation_token,
    mint_lookup_token,
)
from prism.github.fetch import fetch_pull_source
from prism.github.rest import GitHubApiError, GitHubRepo, GitHubRestClient, check_full_name
from prism.review.pipeline import run_review
from prism.review.scanners import DockerScannerRunner

pytestmark = pytest.mark.real_github

API = "https://api.github.com"
VERSION = "2026-03-10"
PREFIX = "PRISM_REAL_GITHUB_"


@dataclass(frozen=True)
class Real:
    """A dedicated test App, installed on one test repository with an open pull request."""

    http: httpx.Client
    credentials: GitHubAppCredentials = field(repr=False)
    repository: str
    pull: int

    def client(self, token: SecretStr) -> GitHubRestClient:
        return GitHubRestClient(self.http, api_url=API, api_version=VERSION, token=token)

    def as_app(self) -> GitHubRestClient:
        return self.client(SecretStr(create_app_jwt(self.credentials)))


def _value(name: str) -> str:
    value = os.environ.get(PREFIX + name, "").strip()
    if not value:
        pytest.fail(f"{PREFIX}{name} is not set. See docs/GITHUB_APP_SETUP.md.", pytrace=False)
    return value


@pytest.fixture(scope="session")
def real() -> Iterator[Real]:
    key_file = Path(_value("PRIVATE_KEY_FILE"))
    if not key_file.is_file():
        pytest.fail(f"{PREFIX}PRIVATE_KEY_FILE does not name a file", pytrace=False)
    credentials = GitHubAppCredentials(
        _value("CLIENT_ID"), SecretStr(key_file.read_text(encoding="ascii"))
    )
    repository, pull = check_full_name(_value("REPOSITORY")), int(_value("PULL"))
    with httpx.Client(follow_redirects=False) as http:
        yield Real(http, credentials, repository, pull)


@pytest.fixture(scope="session")
def installation_id(real: Real) -> int:
    return real.as_app().get_repo_installation(real.repository).id


@pytest.fixture(scope="session")
def repository(real: Real, installation_id: int) -> GitHubRepo:
    name = real.repository.split("/")[1]
    lookup = mint_lookup_token(real.http, real.credentials, installation_id, name)
    try:
        (repo,) = real.client(lookup.token).list_token_repos()
    finally:
        end_installation_token(real.http, lookup)
    return repo


@pytest.fixture
def token(real: Real, installation_id: int, repository: GitHubRepo) -> Iterator[InstallationToken]:
    made = mint_installation_token(real.http, real.credentials, installation_id, [repository.id])
    yield made
    end_installation_token(real.http, made)


def test_github_accepts_the_key_and_the_app_is_read_only(real: Real) -> None:
    assert dict(real.as_app().get_app().permissions) == dict(READ_ONLY_PERMISSIONS)


def test_a_key_of_someone_else_is_refused(real: Real, installation_id: int) -> None:
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    foreign = GitHubAppCredentials(real.credentials.client_id, SecretStr(pem.decode("ascii")))
    with pytest.raises(GitHubAppAuthError) as error:
        mint_installation_token(real.http, foreign, installation_id, [1])
    assert (error.value.code, error.value.problem) == ("credentials", "refused")


def test_a_token_reaches_one_repository_and_can_be_ended(
    real: Real, repository: GitHubRepo, token: InstallationToken
) -> None:
    client = real.client(token.token)
    assert [r.id for r in client.list_token_repos()] == [repository.id]
    assert token.expires_at - datetime.now(UTC) <= timedelta(minutes=61)
    assert end_installation_token(real.http, token)
    with pytest.raises(GitHubApiError) as error:
        client.list_token_repos()
    assert error.value.code == "unauthorized"


def test_no_token_for_a_repository_outside_the_installation(
    real: Real, installation_id: int
) -> None:
    with pytest.raises(GitHubAppAuthError) as error:
        mint_installation_token(real.http, real.credentials, installation_id, [1])
    assert error.value.code == "refused"


def test_the_changed_files_are_those_github_lists(
    real: Real, repository: GitHubRepo, token: InstallationToken
) -> None:
    client = real.client(token.token)
    pull = client.get_pull(repository.full_name, real.pull)
    assert pull.base_repo_id == repository.id
    source = fetch_pull_source(client, repository.full_name, pull)  # checks every Git ID
    listed, cut_short = client.list_pull_files(repository.full_name, real.pull)
    assert not cut_short
    present = {f.filename for f in listed if f.status != "removed"}
    assert present == {*source.head.files, *source.head.skipped}
    assert any(path.endswith(".py") for path in source.head.files), "change a Python file in it"


def test_the_deterministic_review_of_the_real_pull_request(
    real: Real, repository: GitHubRepo, token: InstallationToken, tmp_path: Path
) -> None:
    """Needs Docker and the scanner image. Every finding must point into the fetched files."""
    client = real.client(token.token)
    pull = client.get_pull(repository.full_name, real.pull)
    source = fetch_pull_source(client, repository.full_name, pull)
    assert end_installation_token(real.http, token)  # as the worker does, before scanning
    result = run_review(source, DockerScannerRunner(tmp_path))
    assert result.pr.head_sha == pull.head_sha
    assert not result.is_partial, result.partial_reasons
    for finding in result.findings:
        text = source.head.files[finding.path]
        assert 1 <= finding.start_line <= finding.end_line <= len(text.splitlines())


def test_a_real_webhook_about_this_repository_was_accepted(
    real: Real, repository: GitHubRepo
) -> None:
    """GitHub's own record. Needs a running PRISM that GitHub can reach, and a recent push."""
    attempts, _ = real.as_app().list_webhook_attempts(
        datetime.now(UTC) - timedelta(days=3), max_pages=3
    )
    about = [a for a in attempts if a.event == "pull_request" and a.repository_id == repository.id]
    assert about, "GitHub sent no pull_request event for this repository in the last three days"
    assert about[0].status_code == 204
