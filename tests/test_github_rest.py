"""The read-only GitHub REST client, against the simulated GitHub (no network)."""

from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from github_fake import API, FakeGitHub, installation, pull, pull_file, repo
from pydantic import SecretStr

from prism.github.rest import GitHubApiError, GitHubRestClient, check_full_name

TOKEN = "ghu_FakeAccessToken0123456789abcdefghij"


def _client(handler: Any) -> GitHubRestClient:
    return GitHubRestClient(
        httpx.Client(transport=httpx.MockTransport(handler)),
        api_url=API,
        api_version="2026-03-10",
        token=SecretStr(TOKEN),
    )


def test_headers_and_installation_parsing() -> None:
    gh = FakeGitHub()
    gh.installations = [installation(11, "acme"), installation(12, "old", suspended=True)]

    result = _client(gh.handler).list_installations()

    request = gh.requests[0]
    assert request.headers["Authorization"] == f"Bearer {TOKEN}"
    assert request.headers["X-GitHub-Api-Version"] == "2026-03-10"
    assert request.url.params["per_page"] == "100"
    assert [(i.id, i.account_login, i.account_type) for i in result] == [
        (11, "acme", "Organization"),
        (12, "old", "Organization"),
    ]
    assert result[0].suspended_at is None
    assert result[1].suspended_at == datetime(2026, 12, 1, tzinfo=UTC)


def test_pagination_follows_next_links() -> None:
    gh = FakeGitHub()
    gh.repos[11] = [repo(1000 + n, f"acme/repo{n}") for n in range(250)]

    repos = _client(gh.handler).list_installation_repos(11)

    assert len(repos) == 250
    assert len(gh.requests) == 3  # 100 + 100 + 50


def test_pagination_refuses_links_to_other_hosts() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"total_count": 2, "installations": [installation(11, "acme")]},
            headers={"link": '<https://evil.example/user/installations?page=2>; rel="next"'},
        )

    with pytest.raises(GitHubApiError) as info:
        _client(handler).list_installations()
    assert info.value.code == "malformed"


def test_open_pulls_and_detail() -> None:
    gh = FakeGitHub()
    gh.pulls["acme/app"] = [pull(7, "Fix login"), {**pull(8), "user": None}]
    gh.pull_details[("acme/app", 7)] = {
        **pull(7),
        "changed_files": 2,
        "additions": 10,
        "deletions": 3,
        "commits": 1,
    }
    client = _client(gh.handler)

    pulls = client.list_open_pulls("acme/app")
    detail = client.get_pull("acme/app", 7)

    assert gh.requests[0].url.params["state"] == "open"
    assert [(p.number, p.title, p.author) for p in pulls] == [
        (7, "Fix login", "contributor"),
        (8, "Add feature", None),  # deleted account: no author
    ]
    assert (detail.head_sha, detail.changed_files) == ("a" * 40, 2)


def test_pull_files_and_truncation_flag() -> None:
    gh = FakeGitHub()
    gh.files[("acme/app", 7)] = [pull_file("app.py"), pull_file("logo.png", patch=False)]

    files, truncated = _client(gh.handler).list_pull_files("acme/app", 7)

    assert [f.filename for f in files] == ["app.py", "logo.png"]
    assert files[1].patch is None
    assert truncated is False


@pytest.mark.parametrize(
    "bad",
    [
        {**pull(7), "head": {"sha": "not-a-sha", "ref": "x"}},
        {**pull(7), "number": -1},
        {**pull(7), "base": None},
    ],
)
def test_malformed_pull_records_fail_closed(bad: dict[str, Any]) -> None:
    gh = FakeGitHub()
    gh.pulls["acme/app"] = [bad]

    with pytest.raises(GitHubApiError) as info:
        _client(gh.handler).list_open_pulls("acme/app")
    assert info.value.code == "malformed"


@pytest.mark.parametrize("name", ["acme/app", "a-b/c.d_e-f", "Acme123/repo.name"])
def test_valid_repository_names(name: str) -> None:
    assert check_full_name(name) == name


@pytest.mark.parametrize(
    "name",
    [
        "acme",
        "acme/app/extra",
        "../etc",
        "acme/..",
        "acme/.",
        "-acme/app",
        "acme/a b",
        "acme/a%2Fb",
        "",
    ],
)
def test_unsafe_repository_names_are_rejected(name: str) -> None:
    with pytest.raises(ValueError):
        check_full_name(name)


def test_repo_with_unsafe_name_from_github_is_rejected() -> None:
    gh = FakeGitHub()
    gh.repos[11] = [repo(1000, "acme/../../admin")]

    with pytest.raises(GitHubApiError):
        _client(gh.handler).list_installation_repos(11)


@pytest.mark.parametrize(
    ("response", "code"),
    [
        (httpx.Response(401), "unauthorized"),
        (httpx.Response(404), "not_found"),
        (httpx.Response(403), "forbidden"),
        (httpx.Response(500), "server"),
        (httpx.Response(200, text="<html>"), "malformed"),
        (
            httpx.Response(
                403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "2000000000"}
            ),
            "rate_limited",
        ),
        (httpx.Response(429, headers={"retry-after": "30"}), "rate_limited"),
        (httpx.Response(429), "rate_limited"),
        (httpx.Response(403, json={"message": "Secondary rate limit exceeded"}), "rate_limited"),
        (httpx.Response(403, json={"message": "Resource not accessible"}), "forbidden"),
    ],
)
def test_error_mapping(response: httpx.Response, code: str) -> None:
    with pytest.raises(GitHubApiError) as info:
        _client(lambda _: response).list_open_pulls("acme/app")

    assert info.value.code == code
    assert TOKEN not in str(info.value)
    if code == "rate_limited":
        assert info.value.retry_at is not None


def test_a_limited_file_download_is_a_rate_limit() -> None:
    """Files are streamed, so GitHub's message has to be read before it can be understood."""
    message = b'{"message": "You have exceeded a secondary rate limit"}'

    with pytest.raises(GitHubApiError) as info:
        _client(lambda _: httpx.Response(403, content=iter([message]))).get_blob(
            "acme/app", "a" * 40, max_bytes=10
        )
    assert info.value.code == "rate_limited"


def test_one_installation_with_its_accepted_permissions() -> None:
    raw = installation(11, "acme")

    item = _client(lambda _: httpx.Response(200, json=raw)).get_installation(11)
    assert (item.id, item.permissions["pull_requests"]) == (11, "read")
    with pytest.raises(GitHubApiError, match="unexpected installation"):
        _client(lambda _: httpx.Response(200, json=raw)).get_installation(12)


def test_primary_rate_limit_uses_reset_time() -> None:
    response = httpx.Response(
        403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "2000000000"}
    )

    with pytest.raises(GitHubApiError) as info:
        _client(lambda _: response).list_open_pulls("acme/app")

    assert info.value.retry_at == datetime.fromtimestamp(2000000000, UTC)


def test_network_errors_are_wrapped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    with pytest.raises(GitHubApiError) as info:
        _client(handler).list_installations()
    assert info.value.code == "unreachable"


# --- Renamed repositories ------------------------------------------------------------------------


def test_a_renamed_repository_is_followed_to_its_id() -> None:
    gh = FakeGitHub()
    gh.add_pull("acme/app", 7, {"a.py": "x = 1\n"}, {"a.py": "x = 2\n"})
    gh.pulls["acme/app"] = [pull(n) for n in range(1, 4)]
    gh.renamed = {"acme/app": 1001}
    client = _client(gh.handler)

    detail = client.get_pull("acme/app", 7)
    entries, _ = client.get_tree("acme/app", detail.head_sha)

    assert client.get_blob("acme/app", entries[0].sha, max_bytes=100) == b"x = 2\n"
    assert len(client.list_open_pulls("acme/app")) == 3
    followed = [r for r in gh.requests if r.url.path.startswith("/repositories/1001/")]
    assert len(followed) == 4
    tree = next(r for r in followed if "/git/trees/" in r.url.path)
    assert tree.url.params["recursive"] == "1"  # the redirect did not lose the question


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.example/repositories/1/pulls/7",
        "http://api.github.com/repositories/1/pulls/7",
        "https://api.github.com.evil.example/repositories/1/pulls/7",
        "https://api.github.com@evil.example/repositories/1/pulls/7",
        "//evil.example/repositories/1/pulls/7",
    ],
)
def test_the_token_is_never_sent_along_a_redirect_elsewhere(location: str) -> None:
    asked: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request)
        return httpx.Response(301, headers={"location": location})

    client = _client(handler)
    for call in (
        lambda: client.get_pull("acme/app", 7),
        lambda: client.get_blob("acme/app", "a" * 40, max_bytes=9),
    ):
        with pytest.raises(GitHubApiError) as error:
            call()
        assert error.value.code == "malformed"
    assert [r.url.host for r in asked] == ["api.github.com"] * 2


def test_redirects_in_a_circle_end() -> None:
    asked: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        return httpx.Response(302, headers={"location": request.url.path})

    client = _client(handler)
    with pytest.raises(GitHubApiError, match="Too many redirects"):
        client.get_pull("acme/app", 7)
    with pytest.raises(GitHubApiError, match="Too many redirects"):
        client.get_blob("acme/app", "a" * 40, max_bytes=9)
    assert len(asked) == 6


def test_the_webhook_secret_is_not_kept() -> None:
    gh = FakeGitHub()
    gh.webhook_config = {
        "url": "https://prism.example/api/webhooks/github",
        "content_type": "json",
        "insecure_ssl": "0",
        "secret": "what-github-answers",
    }
    config = _client(gh.handler).get_webhook_config()
    assert (config.has_secret, config.verifies_tls, config.content_type) == (True, True, "json")
    assert "what-github-answers" not in repr(config)
