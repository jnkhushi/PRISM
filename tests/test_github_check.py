"""``prism-github-check`` against the simulated GitHub. No network, no database, no Docker."""

import json
import os
import shutil
import socket
import tempfile
import threading
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from github_fake import (
    ACCESS_TOKEN,
    CLIENT_ID,
    INSTALLATION_TOKEN,
    REFRESH_TOKEN,
    FakeGitHub,
    installation,
    pull,
    pull_file,
    repo,
    token_body,
)

from prism.github import check

REPO = "acme/app"
SECRET = "client-secret-0123456789"
CODE = "code-only-github-and-prism-know"
MARKER = "CUSTOMER_CODE_MARKER"
TITLE = "Title nobody else should read"
RENEWED = "ghu_RefreshedAccess0123456789abcdefghij"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.TraditionalOpenSSL,
    serialization.NoEncryption(),
).decode("ascii")

Run = Callable[..., tuple[int, str]]


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


@pytest.fixture
def gh() -> FakeGitHub:
    """One private repository with one open pull request, and the App installed on it."""
    fake = FakeGitHub()
    fake.installations = [installation(42, "acme")]
    fake.repos[42] = [repo(1001, REPO), repo(1002, "acme/other")]
    fake.pulls[REPO] = [pull(7, TITLE)]
    fake.add_pull(
        REPO,
        7,
        {"src/secret_plan.py": f"old = '{MARKER}'\n"},
        {"src/secret_plan.py": f"new = '{MARKER}'\n", "notes.md": "hello\n"},
        title=TITLE,
    )
    fake.files[(REPO, 7)] = [pull_file("src/secret_plan.py"), pull_file("notes.md")]
    return fake


@pytest.fixture
def temp_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "temp"
    folder.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(folder))
    return folder


@pytest.fixture
def run(
    gh: FakeGitHub,
    temp_root: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> Run:
    """Run the command with a complete set-up. No developer's .env is read."""
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    for name in list(os.environ):
        if name.upper().startswith("PRISM_"):
            monkeypatch.delenv(name)
    key_file = tmp_path / "app.pem"
    key_file.write_text(PEM, encoding="ascii")
    monkeypatch.setenv("PRISM_GITHUB_APP_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("PRISM_GITHUB_APP_PRIVATE_KEY_FILE", str(key_file))
    monkeypatch.setenv("PRISM_GITHUB_APP_CLIENT_SECRET", SECRET)
    monkeypatch.setenv("PRISM_GITHUB_APP_SLUG", "prism-test")
    monkeypatch.setenv(
        "PRISM_GITHUB_OAUTH_REDIRECT_URL", f"http://127.0.0.1:{free_port()}/api/auth/callback"
    )

    def command(*argv: str, **options: Any) -> tuple[int, str]:
        code = check.main(list(argv), transport=httpx.MockTransport(gh.handler), **options)
        captured = capsys.readouterr()
        output = captured.out + captured.err
        # Whatever happens in any test of this file, none of this may ever be shown.
        for private in (
            *(ACCESS_TOKEN, REFRESH_TOKEN, INSTALLATION_TOKEN, RENEWED, SECRET, CODE),
            *(MARKER, TITLE, "secret_plan", PEM.splitlines()[1], "Traceback", str(tmp_path)),
        ):
            assert private not in output
        assert list(temp_root.iterdir()) == []
        return code, output

    return command


def results(output: str, status: str) -> list[str]:
    start = f"[{status}] "
    return [line.removeprefix(start) for line in output.splitlines() if line.startswith(start)]


def writes(gh: FakeGitHub) -> set[str]:
    return {f"{r.method} {r.url.path}" for r in gh.requests if r.method != "GET"}


# --- The App -----------------------------------------------------------------------------------


def test_app_alone_passes_and_says_what_was_not_checked(run: Run, gh: FakeGitHub) -> None:
    code, output = run()

    assert code == 0
    assert results(output, "FAIL") == results(output, "WARN") == []
    assert "App permissions: contents, metadata and pull_requests, all read-only" in output
    assert "Installation on acme: selected repositories, read-only" in output
    assert "Not checked: reading a repository (--repo), signing a person in (--sign-in)" in output
    assert gh.api_paths() == ["/app", "/app/hook/config", "/app/installations"]
    token = gh.requests[0].headers["Authorization"].removeprefix("Bearer ")
    claims = jwt.decode(token, KEY.public_key(), algorithms=["RS256"])
    assert claims["iss"] == CLIENT_ID


def test_missing_settings_are_named_and_nothing_is_sent(
    run: Run, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRISM_GITHUB_APP_CLIENT_ID", "")
    monkeypatch.setenv("PRISM_GITHUB_APP_PRIVATE_KEY_FILE", "")

    code, output = run("--repo", REPO)

    assert code == 1
    assert "PRISM_GITHUB_APP_CLIENT_ID, PRISM_GITHUB_APP_PRIVATE_KEY_FILE" in output
    assert "[SKIP] Repository" in output
    assert gh.requests == []


@pytest.mark.parametrize(
    ("content", "message"),
    [(None, "was not found"), ("not a key", "not a usable RSA key"), ("é", "not a usable RSA key")],
)
def test_bad_key_file_is_explained_without_its_folder(
    run: Run,
    gh: FakeGitHub,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: str | None,
    message: str,
) -> None:
    path = tmp_path / "bad.pem"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    monkeypatch.setenv("PRISM_GITHUB_APP_PRIVATE_KEY_FILE", str(path))

    code, output = run()

    assert code == 1
    assert message in output
    assert gh.requests == []


def test_risky_or_wrong_settings_are_warned_about(
    run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "project" / "app.pem").write_text(PEM, encoding="ascii")
    monkeypatch.setenv("PRISM_GITHUB_APP_PRIVATE_KEY_FILE", "app.pem")
    monkeypatch.setenv("PRISM_GITHUB_APP_CLIENT_ID", "123456")
    monkeypatch.setenv("PRISM_GITHUB_APP_SLUG", "another-app")

    code, output = run()

    assert code == 0
    assert len(results(output, "WARN")) == 3
    assert "Set it to prism-test" in output


@pytest.mark.parametrize("name", ["PRISM_GITHUB_API_URL", "PRISM_GITHUB_WEB_URL"])
def test_plain_http_to_github_is_refused_before_anything_is_sent(
    run: Run, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    monkeypatch.setenv(name, "http://github.example")

    code, output = run("--repo", REPO, "--sign-in", open_browser=lambda _: pytest.fail("opened"))

    assert code == 1
    assert f"{name} must start with https://" in output
    assert gh.requests == []


def test_invalid_settings_show_names_but_no_values(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PRISM_API_PORT", "private-value")

    code, output = run()

    assert code == 1
    assert "not valid: PRISM_API_PORT" in output
    assert "private-value" not in output


def test_the_database_setting_is_not_needed_or_used(run: Run) -> None:
    assert "PRISM_DATABASE_URL" not in os.environ
    assert run()[0] == 0
    assert check.load_settings().database_url.get_secret_value() == "not-used-by-this-command"


def test_wrong_key_or_client_id_is_explained(run: Run, gh: FakeGitHub) -> None:
    gh.overrides["/app"] = httpx.Response(401, json={"message": "server text"})

    code, output = run()

    assert code == 1
    assert "do not belong to the same App" in output
    assert "server text" not in output


@pytest.mark.parametrize(
    ("permissions", "problem"),
    [
        ({"metadata": "read", "pull_requests": "read"}, "contents is missing"),
        (
            {"contents": "write", "metadata": "read", "pull_requests": "read"},
            "contents is write instead of read",
        ),
        (
            {"contents": "read", "metadata": "read", "pull_requests": "read", "issues": "write"},
            "issues (write) is not needed",
        ),
    ],
)
def test_permissions_must_be_exactly_the_three_read_only_ones(
    run: Run, gh: FakeGitHub, permissions: dict[str, str], problem: str
) -> None:
    gh.app["permissions"] = permissions

    code, output = run()

    assert code == 1
    assert results(output, "FAIL") == [f"App permissions: {problem}"]


def test_installation_problems_are_described(run: Run, gh: FakeGitHub) -> None:
    old = installation(43, "old-rights")
    old["permissions"] = {"metadata": "read"}
    everything = installation(44, "everything")
    everything["repository_selection"] = "all"
    gh.installations += [old, everything, installation(45, "paused", suspended=True)]

    code, output = run()

    warnings = "\n".join(results(output, "WARN"))
    assert code == 0
    assert "Installation on old-rights: contents is missing, pull_requests is missing" in warnings
    assert "Installation on everything: covers all repositories" in warnings
    assert "Installation on paused: suspended" in warnings


def test_webhook_events(run: Run, gh: FakeGitHub) -> None:
    gh.app["events"] = ["repository", "public", "pull_request"]
    assert "[PASS] Webhook events: pull_request, public and repository" in run()[1]
    gh.app["events"] = ["repository", "issues", "pull_request"]
    output = run()[1]
    assert "not subscribed to: public" in output
    assert "does not use: issues" in output


def test_not_installed_anywhere(run: Run, gh: FakeGitHub) -> None:
    gh.installations = []

    code, output = run()

    assert code == 1
    assert "choose Install App" in output


def test_rate_limit_says_when_to_try_again(run: Run, gh: FakeGitHub) -> None:
    gh.overrides["/app"] = httpx.Response(403, headers={"retry-after": "60"})

    code, output = run()

    assert code == 1
    assert "rate limit" in output
    assert "Try again after" in output


# --- One repository ----------------------------------------------------------------------------


def test_repository_and_changed_files(run: Run, gh: FakeGitHub) -> None:
    code, output = run("--repo", REPO)

    assert code == 0
    assert results(output, "FAIL") == results(output, "WARN") == []
    assert "pull request 7: 2 files (1 Python, " in output
    assert "[PASS] Clean-up: the temporary folder and its files are deleted" in output
    assert "the same files as GitHub's own list" in output
    # Two tokens: one that can only look the name up, then the one a real review uses.
    asked = [json.loads(r.content) for r in gh.requests if r.method == "POST"]
    assert asked == [
        {"repositories": ["app"], "permissions": {"metadata": "read"}},
        {
            "repository_ids": [1001],
            "permissions": {"contents": "read", "metadata": "read", "pull_requests": "read"},
        },
    ]
    assert writes(gh) == {"POST /app/installations/42/access_tokens"}


def test_a_chosen_pull_request_is_read(run: Run, gh: FakeGitHub) -> None:
    gh.pulls[REPO] = []  # closed since, but still readable

    assert run("--repo", REPO, "--pull", "7")[0] == 0

    code, output = run("--repo", REPO, "--pull", "8")
    assert code == 1
    assert "no pull request with this number" in output


def test_no_open_pull_request_is_a_failure_with_advice(run: Run, gh: FakeGitHub) -> None:
    gh.pulls[REPO] = []

    code, output = run("--repo", REPO)

    assert code == 1
    assert "Open one that changes a Python file" in output


def test_repository_outside_the_installation(run: Run) -> None:
    code, output = run("--repo", "acme/elsewhere")

    assert code == 1
    assert "the App is installed for this repository" in output


def test_a_token_that_reaches_more_than_asked_stops_the_check(run: Run, gh: FakeGitHub) -> None:
    gh.overrides["/installation/repositories"] = httpx.Response(
        200, json={"total_count": 2, "repositories": gh.repos[42]}
    )

    code, output = run("--repo", REPO)

    assert code == 1
    assert "but reaches 2" in output
    assert not any("/pulls" in path for path in gh.api_paths())


def test_refused_or_excessive_token(run: Run, gh: FakeGitHub) -> None:
    path = "/app/installations/42/access_tokens"
    gh.overrides[path] = httpx.Response(422, json={"message": "server text"})
    output = run("--repo", REPO)[1]
    assert "has not accepted a change" in output
    assert "server text" not in output

    gh.overrides[path] = httpx.Response(
        201,
        json={
            "token": INSTALLATION_TOKEN,
            "expires_at": "2099-01-01T00:00:00Z",
            "permissions": {"metadata": "read", "contents": "write"},
        },
    )
    code, output = run("--repo", REPO)
    assert code == 1
    assert "different permissions than requested" in output


def test_public_repository_and_unusual_files_are_warned_about(run: Run, gh: FakeGitHub) -> None:
    gh.repos[42][0]["private"] = False
    gh.add_pull(
        REPO,
        7,
        {},
        {"logo.png": b"\0binary", "link": {"mode": "120000", "size": 4}, "readme.md": "hi\n"},
    )

    code, output = run("--repo", REPO)

    warnings = "\n".join(results(output, "WARN"))
    assert code == 0
    assert "it is public" in warnings
    assert "1 BINARY, 1 SYMLINK" in warnings
    assert "no Python file is changed" in warnings
    assert "paths differ from GitHub's own list" in warnings


def test_renamed_file_matches_githubs_list(run: Run, gh: FakeGitHub) -> None:
    gh.add_pull(REPO, 7, {"old.py": "a = 1\n"}, {"new.py": "a = 1\n"})
    gh.files[(REPO, 7)] = [
        {**pull_file("new.py"), "status": "renamed", "previous_filename": "old.py"}
    ]

    assert "the same files as GitHub's own list" in run("--repo", REPO)[1]


@pytest.mark.parametrize("problem", [OSError("disk: secret_plan.py"), KeyboardInterrupt()])
def test_files_are_deleted_when_writing_goes_wrong(
    run: Run, temp_root: Path, monkeypatch: pytest.MonkeyPatch, problem: BaseException
) -> None:
    real = check.write_workspace
    seen: list[Path] = []

    def failing(head: Any, root: Path) -> Path:
        real(head, root)
        seen.extend(p for p in temp_root.rglob("*") if p.is_file())
        raise problem

    monkeypatch.setattr(check, "write_workspace", failing)

    code, _ = run("--repo", REPO)  # ``run`` asserts that the temporary folder is empty again

    assert len(seen) == 2
    assert code == (130 if isinstance(problem, KeyboardInterrupt) else 1)


def test_files_that_cannot_be_deleted_are_reported(
    gh: FakeGitHub,
    run: Run,
    temp_root: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with monkeypatch.context() as patched:
        patched.setattr(shutil, "rmtree", lambda *args, **kwargs: None)
        code = check.main(["--repo", REPO], transport=httpx.MockTransport(gh.handler))
    output = capsys.readouterr().out

    (left,) = temp_root.iterdir()
    assert code == 1
    assert f"Delete it: {left}" in output
    assert "are deleted" not in output
    shutil.rmtree(left)


def test_an_unexpected_error_shows_only_its_type(run: Run, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*args: object) -> None:
        raise RuntimeError(f"{MARKER} {INSTALLATION_TOKEN}")

    monkeypatch.setattr(check, "fetch_pull_source", broken)

    code, output = run("--repo", REPO)

    assert code == 1
    assert "[FAIL] Unexpected problem: RuntimeError" in output


def test_control_characters_from_github_do_not_reach_the_terminal(run: Run, gh: FakeGitHub) -> None:
    gh.app["events"] = ["\x1b[2J\r\nPASS"]

    output = run()[1]

    assert "\x1b" not in output
    assert "\r" not in output


# --- It cannot change anything -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("POST", "https://api.github.com/repos/acme/app/pulls/7/reviews"),
        ("PATCH", "https://api.github.com/repos/acme/app/pulls/7"),
        ("PUT", "https://api.github.com/repos/acme/app/contents/a.py"),
        ("DELETE", "https://api.github.com/repos/acme/app"),
        ("DELETE", "https://api.github.com/app/installations/42"),
        ("DELETE", f"https://api.github.com/applications/{CLIENT_ID}/grant"),
        ("POST", "https://api.github.com/app/installations/42/access_tokens/../../../repos"),
        ("GET", "https://api.github.com.evil.example/user"),
        ("POST", "https://evil.example/login/oauth/access_token"),
    ],
)
def test_the_client_refuses_anything_that_could_change_github(
    run: Run, gh: FakeGitHub, method: str, url: str
) -> None:
    client = check.make_client(check.load_settings(), httpx.MockTransport(gh.handler))

    with client, pytest.raises(check.ForbiddenRequestError):
        client.request(method, url)
    assert gh.requests == []


# --- Signing in --------------------------------------------------------------------------------


class Browser:
    """Plays the person and GitHub's pages: calls the return address the way a browser would."""

    def __init__(self, **answer: str) -> None:
        self.answer = answer or {"code": CODE}
        self.asked: dict[str, str] = {}
        self.statuses: list[int] = []
        self.thread: threading.Thread | None = None

    def __call__(self, address: str) -> bool:
        query = parse_qs(urlsplit(address).query)
        self.asked = {key: values[0] for key, values in query.items()}
        self.thread = threading.Thread(target=self._return)
        self.thread.start()
        return True

    def _return(self) -> None:
        back = self.asked["redirect_uri"]
        elsewhere = f"http://{urlsplit(back).netloc}/favicon.ico"
        good = urlencode({**self.answer, "state": self.asked["state"]})
        for url in (elsewhere, f"{back}?code=forged&state=wrong", f"{back}?{good}"):
            try:
                with urllib.request.urlopen(url, timeout=10) as response:  # noqa: S310
                    self.statuses.append(response.status)
            except urllib.error.HTTPError as exc:
                self.statuses.append(exc.code)

    def done(self) -> list[int]:
        assert self.thread is not None
        self.thread.join(timeout=10)
        return self.statuses


def test_sign_in_renews_and_ends_its_token(run: Run, gh: FakeGitHub) -> None:
    browser = Browser()

    code, output = run("--repo", REPO, "--sign-in", open_browser=browser)

    assert code == 0
    assert results(output, "FAIL") == results(output, "WARN") == []
    assert browser.done() == [404, 400, 200]  # other pages and forged returns change nothing
    assert "signed in as octo-tester" in output
    assert f"Person's access: includes {REPO}" in output
    first, second = gh.token_requests()
    assert first["code"] == [CODE]
    assert first["redirect_uri"] == [browser.asked["redirect_uri"]]
    assert browser.asked["code_challenge_method"] == "S256"
    assert second["refresh_token"] == [REFRESH_TOKEN]
    assert gh.tokens_revoked == [RENEWED]
    assert gh.grants_revoked == []  # the person's other sign-ins keep working
    for private in (browser.asked["state"], first["code_verifier"][0]):
        assert private not in output
    assert writes(gh) == {
        "POST /app/installations/42/access_tokens",
        "POST /login/oauth/access_token",
        f"DELETE /applications/{CLIENT_ID}/token",
    }


def test_sign_in_is_checked_even_when_the_app_is_not(run: Run, gh: FakeGitHub) -> None:
    gh.overrides["/app"] = httpx.Response(401)

    code, output = run("--sign-in", open_browser=Browser())

    assert code == 1
    assert "2 repositories shared with the App" in output


def test_person_without_access_to_the_repository(run: Run, gh: FakeGitHub) -> None:
    gh.overrides["/user/installations"] = httpx.Response(200, json={"installations": []})

    code, output = run("--repo", REPO, "--sign-in", open_browser=Browser())

    assert code == 1
    assert f"octo-tester cannot reach {REPO}" in output
    assert gh.tokens_revoked == [RENEWED]


def test_tokens_that_never_end_are_a_failure(run: Run, gh: FakeGitHub) -> None:
    body = token_body()
    for name in ("expires_in", "refresh_token", "refresh_token_expires_in"):
        del body[name]
    gh.token_response = httpx.Response(200, json=body)

    code, output = run("--sign-in", open_browser=Browser())

    assert code == 1
    assert "Turn on Expire user authorization tokens" in output
    assert gh.tokens_revoked == [ACCESS_TOKEN]


def test_token_is_ended_even_when_a_later_step_fails(run: Run, gh: FakeGitHub) -> None:
    gh.overrides["/user"] = httpx.Response(500)
    gh.overrides[f"/applications/{CLIENT_ID}/token"] = httpx.Response(500)

    code, output = run("--sign-in", open_browser=Browser())

    assert code == 1
    assert "did not confirm the end of the token" in output
    assert any(r.method == "DELETE" for r in gh.requests)


@pytest.mark.parametrize(
    ("answer", "shown"),
    [("access_denied", "access_denied"), ("<b>made up</b>", "(other)")],
)
def test_refused_sign_in(run: Run, gh: FakeGitHub, answer: str, shown: str) -> None:
    code, output = run("--sign-in", open_browser=Browser(error=answer))

    assert code == 1
    assert shown in output
    assert "made up" not in output
    assert gh.token_requests() == []


def test_wrong_client_secret_is_explained(run: Run, gh: FakeGitHub) -> None:
    gh.token_response = httpx.Response(200, json={"error": "incorrect_client_credentials"})

    code, output = run("--sign-in", open_browser=Browser())

    assert code == 1
    assert "Generate a new client secret" in output


def test_nobody_signs_in(run: Run) -> None:
    code, output = run("--sign-in", open_browser=lambda _: False, wait_seconds=0.1)

    assert code == 1
    assert "Open this address yourself: https://github.com/login/oauth/authorize?" in output
    assert "nobody finished the sign-in in time" in output


def test_callback_port_in_use(run: Run) -> None:
    port = urlsplit(os.environ["PRISM_GITHUB_OAUTH_REDIRECT_URL"]).port
    with socket.socket() as other:
        other.bind(("127.0.0.1", port))
        other.listen()
        code, output = run("--sign-in", open_browser=lambda _: pytest.fail("opened"))

    assert code == 1
    assert "Stop prism-api and try again" in output


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("PRISM_GITHUB_APP_CLIENT_SECRET", "", "not set: PRISM_GITHUB_APP_CLIENT_SECRET"),
        (
            "PRISM_GITHUB_OAUTH_REDIRECT_URL",
            "https://prism.example/api/auth/github/callback",
            "is not an http address on this computer",
        ),
    ],
)
def test_sign_in_needs_the_development_set_up(
    run: Run, monkeypatch: pytest.MonkeyPatch, name: str, value: str, message: str
) -> None:
    monkeypatch.setenv(name, value)

    code, output = run("--sign-in", open_browser=lambda _: pytest.fail("opened"))

    assert code == 1
    assert message in output


# --- Arguments ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["--repo", "https://github.com/acme/app"],
        ["--repo", "acme/.."],
        ["--repo", REPO, "--pull", "0"],
        ["--repo", REPO, "--pull", "-1"],
        ["--pull", "7"],
    ],
)
def test_wrong_arguments_end_with_code_2(run: Run, gh: FakeGitHub, argv: list[str]) -> None:
    with pytest.raises(SystemExit) as info:
        check.main(argv, transport=httpx.MockTransport(gh.handler))
    assert info.value.code == 2
    assert gh.requests == []


# --- Webhook settings ----------------------------------------------------------------------------

WEBHOOK = {
    "url": "https://private-server.example/api/webhooks/github",
    "content_type": "json",
    "insecure_ssl": "0",
    "secret": "********",
}


def attempt(number: int, guid: str, status: int, event: str = "pull_request") -> dict[str, Any]:
    now = datetime.now(UTC).isoformat()
    return {
        "id": number,
        "guid": guid,
        "delivered_at": now,
        "status_code": status,
        "event": event,
        "action": "opened",
        "repository_id": 1001,
    }


def test_a_webhook_that_works(run: Run, gh: FakeGitHub, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRISM_GITHUB_WEBHOOK_SECRET", "w" * 40)
    gh.webhook_config = WEBHOOK
    # Newest first: the second one was refused at first and accepted when it was sent again.
    gh.webhook_attempts = [
        attempt(3, "b", 204),
        attempt(2, "b", 502),
        attempt(1, "a", 204, "installation"),
    ]
    code, output = run()
    assert code == 0
    assert "Webhook: https, JSON and signed with a secret" in results(output, "PASS")
    assert "Webhook deliveries: 2 accepted, 1 of them about pull requests" in results(
        output, "PASS"
    )
    assert not [line for line in results(output, "WARN") if line.startswith("Webhook")]
    assert "private-server" not in output and "w" * 40 not in output


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"content_type": "form"}, "content type must be application/json"),
        ({"secret": None}, "has no secret"),
        ({"insecure_ssl": "1"}, "certificate checks are off"),
        ({"insecure_ssl": 1}, "certificate checks are off"),
        ({"url": "http://private-server.example/api/webhooks/github"}, "must start with https"),
        ({"url": "https://private-server.example/webhook"}, "end with /api/webhooks/github"),
    ],
)
def test_wrong_webhook_settings_are_named(
    run: Run, gh: FakeGitHub, change: dict[str, Any], problem: str
) -> None:
    gh.webhook_config = WEBHOOK | change
    code, output = run()
    assert code == 1
    (line,) = results(output, "FAIL")
    assert problem in line and "private-server" not in output


def test_deliveries_that_were_refused_are_counted(run: Run, gh: FakeGitHub) -> None:
    gh.webhook_config = WEBHOOK
    gh.webhook_attempts = [attempt(3, "c", 401), attempt(2, "b", 401), attempt(1, "a", 0)]
    code, output = run()
    assert code == 0
    warnings = results(output, "WARN")
    assert "Webhook deliveries: 3 not accepted (1 with HTTP 0, 2 with HTTP 401)" in warnings
    assert "Webhook: PRISM_GITHUB_WEBHOOK_SECRET is not set here" in warnings


def test_events_without_an_address_and_unreadable_settings(run: Run, gh: FakeGitHub) -> None:
    gh.app["events"] = ["repository", "public", "pull_request"]
    assert "Webhook: no address is set, so GitHub sends nothing" in results(run()[1], "WARN")
    gh.overrides["/app/hook/config"] = httpx.Response(403)
    code, output = run()
    assert code == 0
    assert any("could not be read" in line for line in results(output, "WARN"))
