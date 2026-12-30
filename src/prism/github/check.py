"""``prism-github-check``: prove that PRISM's GitHub App works with the real GitHub.

prism-github-check                                   # the App, its permissions, installations
prism-github-check --repo owner/name                 # also read one repository's newest open PR
prism-github-check --repo owner/name --pull 7        # ... or this pull request
prism-github-check --repo owner/name --sign-in       # also sign a person in, in the browser

It uses the same code as a real review and talks only to GitHub: no database, no Docker.

- **It cannot change anything.** The HTTP client refuses every request that is not a read, a
  token request, or the end of the token this command itself created.
- **It prints no secrets and no code.** Only counts and names of the App, accounts and the chosen
  repository are shown. Pull request titles and file names are left out too.
- Changed files are written to a private temporary folder and deleted before the command ends.

Exit code: 0 if nothing failed, 1 if something did, 2 for wrong arguments, 130 if interrupted.
See docs/GITHUB_APP_SETUP.md.
"""

import argparse
import hmac
import re
import shutil
import socket
import socketserver
import tempfile
import time
import webbrowser
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
from pydantic import SecretStr, ValidationError

from prism.core.config import Settings
from prism.core.crypto import new_token
from prism.core.logging import hide_values, scrub
from prism.github.app_auth import (
    READ_ONLY_PERMISSIONS,
    GitHubAppAuthError,
    GitHubAppCredentials,
    create_app_jwt,
    mint_installation_token,
    mint_lookup_token,
)
from prism.github.fetch import fetch_pull_source
from prism.github.rest import (
    GitHubApiError,
    GitHubInstallation,
    GitHubRepo,
    GitHubRestClient,
    PullFile,
    check_full_name,
)
from prism.github.user_oauth import (
    KNOWN_OAUTH_ERRORS,
    GitHubOAuthError,
    UserTokens,
    build_authorize_url,
    exchange_code,
    fetch_user,
    new_pkce_pair,
    refresh_user_token,
    revoke_token,
)
from prism.review.scanners import write_workspace
from prism.review.source import ReviewSource, SourceError

SIGN_IN_WAIT_SECONDS = 180.0
# The events PRISM acts on that an App has to subscribe to. GitHub sends the others unasked.
WEBHOOK_EVENTS = frozenset({"pull_request", "repository", "public"})
WEBHOOK_PATH = "/api/webhooks/github"
DELIVERIES_WINDOW = timedelta(days=3)  # GitHub keeps them about that long
GUIDE = "docs/GITHUB_APP_SETUP.md"

OpenBrowser = Callable[[str], bool]


class ForbiddenRequestError(RuntimeError):
    """This command tried to send something that could change data at GitHub."""


class _StopPart(Exception):
    """A step failed and was reported; the steps after it need its result."""


class Report:
    """Prints one line per step and counts them. Every line is scrubbed, as in the logs."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()

    def _line(self, text: str) -> None:
        # Names come from GitHub: no control characters may reach the terminal.
        print("".join(c if c.isprintable() else "?" for c in scrub(text)), flush=True)

    def _result(self, status: str, step: str, detail: str, hint: str) -> None:
        self.counts[status] += 1
        self._line(f"[{status}] {step}: {detail}")
        if hint:
            self._line(f"       -> {hint}")

    def part(self, title: str) -> None:
        print(flush=True)
        self._line(title)

    def note(self, text: str) -> None:
        self._line(f"       {text}")

    def passed(self, step: str, detail: str) -> None:
        self._result("PASS", step, detail, "")

    def warn(self, step: str, detail: str, hint: str = "") -> None:
        self._result("WARN", step, detail, hint)

    def fail(self, step: str, detail: str, hint: str = "") -> None:
        self._result("FAIL", step, detail, hint)

    def skip(self, step: str, detail: str) -> None:
        self._result("SKIP", step, detail, "")

    @contextmanager
    def step(self, name: str, hints: Mapping[str, str] | None = None) -> Iterator[None]:
        """Report a known failure with its hint, then stop this part.

        ``hints`` maps an error code or HTTP status to advice that fits this step.
        """
        try:
            yield
        except GitHubApiError as exc:
            hint = _hint(hints, exc.code, exc.status_code)
            if exc.code == "rate_limited" and exc.retry_at is not None:
                hint = f"Try again after {exc.retry_at.astimezone():%H:%M}."
            self.fail(name, str(exc), hint)
        except GitHubAppAuthError as exc:
            self.fail(name, str(exc), _hint(hints, None, exc.status_code))
        except GitHubOAuthError as exc:
            self.fail(name, str(exc), _hint(hints, exc.code, None))
        except SourceError as exc:
            self.fail(name, str(exc))
        except OSError as exc:
            # Its text would name a file of the pull request or a local folder.
            self.fail(name, f"the system refused ({type(exc).__name__})", _hint(hints, "os", None))
        else:
            return
        raise _StopPart from None


GENERAL_HINTS = {
    "unauthorized": "GitHub does not accept this sign-in. Check the App's settings.",
    "forbidden": "The App lacks a permission for this. It needs Contents, Metadata and Pull "
    "requests, read-only.",
    "unreachable": "Check the internet connection, a proxy or a firewall, then try again.",
    "server": "GitHub has a problem. Look at githubstatus.com and try again later.",
    "301": "The repository was renamed or moved. Use its current name.",
}
JWT_HINTS = {
    code: "PRISM_GITHUB_APP_CLIENT_ID and the private key do not belong to the same App, the key "
    "was deleted at GitHub, or this computer's clock is wrong."
    for code in ("unauthorized", "401")
}


def _hint(hints: Mapping[str, str] | None, code: str | None, status: int | None) -> str:
    for table in (hints or {}, GENERAL_HINTS):
        for key in (code, str(status)):
            if key is not None and key in table:
                return table[key]
    return ""


# --- Set-up ------------------------------------------------------------------------------------


def load_settings() -> Settings:
    """PRISM's settings without its database: this command must work, and stay, without one."""
    return Settings(database_url=SecretStr("not-used-by-this-command"))


def make_client(settings: Settings, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    """An HTTP client that cannot change a repository, whatever the code above it does."""
    api, web = settings.github_api_url.rstrip("/"), settings.github_web_url.rstrip("/")
    allowed = (
        ("POST", re.compile(re.escape(api) + r"/app/installations/\d+/access_tokens")),
        ("POST", re.compile(re.escape(web) + r"/login/oauth/access_token")),
        ("DELETE", re.compile(re.escape(api) + r"/applications/[^/?#]+/token")),
    )

    def refuse_changes(request: httpx.Request) -> None:
        url = str(request.url)
        if request.method == "GET" and url.startswith((f"{api}/", f"{web}/")):
            return
        if not any(request.method == method and rule.fullmatch(url) for method, rule in allowed):
            raise ForbiddenRequestError("a request that is not read-only was refused")

    return httpx.Client(
        transport=transport, follow_redirects=False, event_hooks={"request": [refuse_changes]}
    )


def _rest(settings: Settings, http: httpx.Client, token: SecretStr) -> GitHubRestClient:
    return GitHubRestClient(
        http,
        api_url=settings.github_api_url,
        api_version=settings.github_api_version,
        token=token,
    )


def _minutes_left(moment: datetime) -> int:
    return round((moment - datetime.now(UTC)).total_seconds() / 60)


# --- Part 1: the App ---------------------------------------------------------------------------


def check_settings(settings: Settings, out: Report) -> GitHubAppCredentials:
    step = "Settings"
    client_id, key_file = settings.github_app_client_id, settings.github_app_private_key_file
    missing = [
        name
        for name, value in (
            ("PRISM_GITHUB_APP_CLIENT_ID", client_id),
            # An empty setting becomes the path ".", which is a folder.
            ("PRISM_GITHUB_APP_PRIVATE_KEY_FILE", key_file if key_file != Path() else None),
        )
        if not value
    ]
    if missing or client_id is None or key_file is None:
        out.fail(step, f"not set: {', '.join(missing)}", f"Fill them in .env. See {GUIDE}.")
        raise _StopPart
    if not key_file.is_file():
        out.fail(
            step,
            "the private key file was not found",
            "Check PRISM_GITHUB_APP_PRIVATE_KEY_FILE. It is the .pem file GitHub downloaded.",
        )
        raise _StopPart
    try:
        credentials = GitHubAppCredentials.from_settings(settings)
        create_app_jwt(credentials)
    except GitHubAppAuthError:
        # The original message can name the local folder.
        out.fail(
            step,
            "the private key file is not a usable RSA key",
            "Generate a new private key on the App's page and use that file unchanged.",
        )
        raise _StopPart from None
    out.passed(step, "client ID and private key found")
    if key_file.resolve().is_relative_to(Path.cwd().resolve()):
        out.warn(step, "the private key is inside the project folder", "Move it outside.")
    if client_id.isdigit():
        out.warn(
            step,
            "PRISM_GITHUB_APP_CLIENT_ID looks like the numeric App ID",
            "Use the Client ID from the App's page. Sign-in does not work with the App ID.",
        )
    return credentials


def permission_problems(granted: Mapping[str, str]) -> str:
    """What differs from the three read-only permissions PRISM needs, or an empty text."""
    problems = [
        f"{name} is missing" for name in sorted(READ_ONLY_PERMISSIONS) if name not in granted
    ]
    for name, level in sorted(granted.items()):
        if name not in READ_ONLY_PERMISSIONS:
            problems.append(f"{name} ({level}) is not needed")
        elif level != "read":
            problems.append(f"{name} is {level} instead of read")
    return ", ".join(problems)


def check_app(settings: Settings, http: httpx.Client, out: Report) -> GitHubAppCredentials:
    credentials = check_settings(settings, out)
    client = _rest(settings, http, SecretStr(create_app_jwt(credentials)))

    with out.step("App sign-in", JWT_HINTS):
        app = client.get_app()
    out.passed("App sign-in", f"GitHub accepts the key of the App {app.slug or '(no name)'}")
    if app.slug != settings.github_app_slug:
        out.warn(
            "App sign-in",
            "PRISM_GITHUB_APP_SLUG does not match the App's name in its web address",
            f"Set it to {app.slug}. PRISM's install link needs it." if app.slug else "",
        )

    if problems := permission_problems(app.permissions):
        out.fail(
            "App permissions",
            problems,
            "On the App's page choose Contents, Metadata and Pull requests, all read-only, and "
            "nothing else.",
        )
    else:
        out.passed("App permissions", "contents, metadata and pull_requests, all read-only")

    events = set(app.events)
    if not events:
        out.passed("Webhook events", "none; no automatic reviews, and an hourly check for the rest")
    elif missing := sorted(WEBHOOK_EVENTS - events):
        out.warn("Webhook events", f"not subscribed to: {', '.join(missing)}")
    else:
        out.passed("Webhook events", "pull_request, public and repository")
    if unused := sorted(events - WEBHOOK_EVENTS):
        out.warn("Webhook events", f"PRISM does not use: {', '.join(unused)}")
    _check_webhook(client, settings, bool(events), out)

    with out.step("Installations", JWT_HINTS):
        installations = client.list_app_installations()
    if not installations:
        out.fail(
            "Installations",
            "the App is not installed anywhere",
            "Open the App's page, choose Install App and select one test repository.",
        )
        raise _StopPart
    out.passed("Installations", f"{len(installations)} found")
    for item in installations:
        _describe_installation(item, out)
    return credentials


def _check_webhook(
    client: GitHubRestClient, settings: Settings, has_events: bool, out: Report
) -> None:
    """The App's webhook settings and what became of its deliveries. Never stops the check."""
    step = "Webhook"
    config = None
    try:
        config = client.get_webhook_config()
    except GitHubApiError as exc:
        if exc.code != "not_found":
            out.warn(step, f"its settings could not be read: {exc}")
            return
    if config is None or not config.url:
        if has_events:
            out.warn(
                step, "no address is set, so GitHub sends nothing", "Automatic reviews need it."
            )
        else:
            out.passed(step, "none set")
        return
    # The address itself is not shown: it can name a private server.
    target = urlsplit(config.url)
    problems = {
        f"its address must start with https:// and end with {WEBHOOK_PATH}": (
            target.scheme != "https" or target.path != WEBHOOK_PATH
        ),
        "its content type must be application/json": config.content_type != "json",
        "it has no secret, so PRISM refuses every delivery": not config.has_secret,
        "certificate checks are off": not config.verifies_tls,
    }
    if found := [text for text, wrong in problems.items() if wrong]:
        out.fail(step, "; ".join(found), "Change this on the App's page, under Webhook.")
    else:
        out.passed(step, "https, JSON and signed with a secret")
    if settings.github_webhook_secret is None:
        out.warn(
            step,
            "PRISM_GITHUB_WEBHOOK_SECRET is not set here",
            "The server that receives the webhooks needs the App's secret. Without it, it refuses "
            "every delivery.",
        )
    _check_deliveries(client, out)


def _check_deliveries(client: GitHubRestClient, out: Report) -> None:
    step = "Webhook deliveries"
    try:
        attempts, _ = client.list_webhook_attempts(
            datetime.now(UTC) - DELIVERIES_WINDOW, max_pages=1
        )
    except GitHubApiError as exc:
        out.warn(step, f"they could not be read: {exc}")
        return
    if not attempts:
        out.warn(step, "GitHub sent none in the last three days, so nothing shows they arrive")
        return
    accepted = {a.guid for a in attempts if 200 <= a.status_code < 300}
    pulls = {a.guid for a in attempts if a.event == "pull_request"} & accepted
    latest = {a.guid: a.status_code for a in reversed(attempts)}  # the newest attempt comes last
    failed = Counter(code for guid, code in latest.items() if guid not in accepted)
    if accepted:
        out.passed(step, f"{len(accepted)} accepted, {len(pulls)} of them about pull requests")
    if failed:
        codes = ", ".join(f"{n} with HTTP {code}" for code, n in sorted(failed.items()))
        out.warn(
            step,
            f"{failed.total()} not accepted ({codes})",
            "401: the secret here and at GitHub differ. 404: the server has no secret. 0 or 502: "
            "GitHub could not reach the server.",
        )


def _describe_installation(item: GitHubInstallation, out: Report) -> None:
    step = f"Installation on {item.account_login}"
    if item.suspended_at is not None:
        out.warn(step, "suspended; PRISM cannot read its repositories")
        return
    if problems := permission_problems(item.permissions):
        out.warn(
            step,
            problems,
            "If you changed the App's permissions, the account's owner still has to accept them "
            "in the installation's settings.",
        )
    elif item.repository_selection == "all":
        out.warn(step, "covers all repositories", "Prefer Only select repositories.")
    else:
        out.passed(step, "selected repositories, read-only")


# --- Part 2: one repository and pull request ---------------------------------------------------


def check_repository(
    settings: Settings,
    http: httpx.Client,
    out: Report,
    credentials: GitHubAppCredentials,
    full_name: str,
    number: int | None,
) -> None:
    api_url, api_version = settings.github_api_url, settings.github_api_version
    not_covered = (
        "Check the spelling, and that the App is installed for this repository: the App's page, "
        "Install App, the settings of the installation, Repository access."
    )
    with out.step("Repository", {**JWT_HINTS, "not_found": not_covered}):
        as_app = _rest(settings, http, SecretStr(create_app_jwt(credentials)))
        installation = as_app.get_repo_installation(full_name)
    if installation.suspended_at is not None:
        out.fail("Repository", "its installation is suspended", "Unsuspend it at GitHub.")
        raise _StopPart

    refused = {
        "403": "The installation is suspended, or the permissions were not accepted.",
        "404": not_covered,
        "422": "The App lacks a permission PRISM asks for, or the account's owner has not "
        "accepted a change of its permissions. Also type the repository's name exactly as GitHub "
        "shows it, capitals included.",
    }
    with out.step("Repository", {**refused, "401": JWT_HINTS["401"]}):
        # Reads names only. A review's token is asked for by ID, which is found out here.
        lookup = mint_lookup_token(
            http,
            credentials,
            installation.id,
            full_name.split("/")[1],
            api_url=api_url,
            api_version=api_version,
        )
        repo = _only_repo(_rest(settings, http, lookup.token), out, name=full_name)
    out.passed("Repository", f"the App can reach {repo.full_name}")
    if not repo.private:
        out.warn("Repository", "it is public, so this does not prove access to private code")

    with out.step("Review token", {**refused, "401": JWT_HINTS["401"]}):
        token = mint_installation_token(
            http,
            credentials,
            installation.id,
            [repo.id],
            api_url=api_url,
            api_version=api_version,
        )
        client = _rest(settings, http, token.token)
        _only_repo(client, out, repo_id=repo.id)
    out.passed(
        "Review token",
        f"read-only, this repository only, ends in {_minutes_left(token.expires_at)} minutes",
    )

    with out.step("Pull requests"):
        pulls = client.list_open_pulls(repo.full_name)
    out.passed("Pull requests", f"{len(pulls)} open")
    if number is None:
        if not pulls:
            out.fail(
                "Changed files",
                "there is no open pull request to read",
                "Open one that changes a Python file, or name a closed one with --pull.",
            )
            raise _StopPart
        number = pulls[0].number
    _check_files(client, out, repo, number)


def _only_repo(
    client: GitHubRestClient, out: Report, *, name: str = "", repo_id: int = 0
) -> GitHubRepo:
    """The single repository a token reaches. Any other answer means it was not limited."""
    repos = client.list_token_repos()
    if len(repos) == 1:
        repo = repos[0]
        if repo.id == repo_id or (name and repo.full_name.lower() == name.lower()):
            return repo
    out.fail(
        "Repository",
        f"the token should reach exactly this repository, but reaches {len(repos)}",
        "Do not use this App until that is understood.",
    )
    raise _StopPart


def _check_files(client: GitHubRestClient, out: Report, repo: GitHubRepo, number: int) -> None:
    step = "Changed files"
    with out.step(step, {"not_found": "There is no pull request with this number."}):
        pull = client.get_pull(repo.full_name, number)
        listed, cut_short = client.list_pull_files(repo.full_name, number)
        source = fetch_pull_source(client, repo.full_name, pull)
        # The same choice the review makes: what GitHub refuses or PRISM will not read is counted.
        files, size = _write_and_delete(source, out)
    python = sum(path.endswith((".py", ".pyi")) for path in source.head.files)
    out.passed(
        step,
        f"pull request {number}: {files} files ({python} Python, {size:,} bytes) fetched, checked "
        "against their Git IDs and written to a temporary folder",
    )
    if files != len(source.head.files):
        out.warn(step, f"{len(source.head.files) - files} files share a name on this computer")
    if source.head.skipped:
        reasons = Counter(source.head.skipped.values())
        text = ", ".join(f"{n} {reason}" for reason, n in sorted(reasons.items()))
        out.warn(step, f"not read, as in a real review: {text}")
    if not python:
        out.warn(step, "no Python file is changed, so a review would find little")
    if not cut_short:
        differing = _differing_paths(listed, source)
        if differing:
            out.warn(step, f"{differing} paths differ from GitHub's own list of changed files")
        else:
            out.passed(step, "the same files as GitHub's own list")


def _differing_paths(listed: list[PullFile], source: ReviewSource) -> int:
    expected = {f.filename for f in listed}
    expected |= {
        f.previous_filename for f in listed if f.status == "renamed" if f.previous_filename
    }
    found = {path for side in (source.base, source.head) for path in (*side.files, *side.skipped)}
    return len(expected ^ found)


def _write_and_delete(source: ReviewSource, out: Report) -> tuple[int, int]:
    """Write the files as a review does, count them, and delete them whatever happens."""
    folder = Path(tempfile.mkdtemp(prefix="prism-github-check-"))  # readable by this user only
    try:
        workspace = write_workspace(source.head, folder)
        written = [path for path in workspace.rglob("*") if path.is_file()]
        return len(written), sum(path.stat().st_size for path in written)
    finally:
        shutil.rmtree(folder, ignore_errors=True)
        if folder.exists():
            out.fail(
                "Clean-up", "the temporary folder could not be deleted", f"Delete it: {folder}"
            )
        else:
            out.passed("Clean-up", "the temporary folder and its files are deleted")


# --- Part 3: a person signs in -----------------------------------------------------------------


class _ReturnServer(socketserver.TCPServer):
    """Waits on this computer for GitHub to send the browser back, once."""

    allow_reuse_address = False
    timeout = 0.5

    def __init__(self, port: int, path: str, state: str) -> None:
        self.path, self.state = path, state
        self.code: str | None = None
        self.error: str | None = None
        super().__init__(("127.0.0.1", port), _ReturnHandler)

    def server_bind(self) -> None:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:  # Windows: no other program may listen on the port as well
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        super().server_bind()

    def handle_error(self, request: object, client_address: object) -> None:
        """Say nothing: a traceback could show the request, which holds the code."""

    def wait(self, seconds: float) -> str:
        deadline = time.monotonic() + seconds
        while self.code is None and self.error is None:
            if time.monotonic() > deadline:
                raise GitHubOAuthError("nobody finished the sign-in in time", code="timeout")
            self.handle_request()
        if self.code is None:
            raise GitHubOAuthError(f"GitHub ended the sign-in ({self.error})", code="refused")
        return self.code


class _ReturnHandler(BaseHTTPRequestHandler):
    server: _ReturnServer
    timeout = 5  # browsers open spare connections and send nothing on them

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        if parts.path != self.server.path:
            return self._answer(404, "Not found.")
        query = {key: values[0] for key, values in parse_qs(parts.query).items()}
        if not hmac.compare_digest(query.get("state", "").encode(), self.server.state.encode()):
            return self._answer(400, "This sign-in was not started by prism-github-check.")
        if code := query.get("code"):
            self.server.code = code
            return self._answer(200, "Done. Close this page and return to the terminal.")
        error = query.get("error", "other")
        self.server.error = error if error in KNOWN_OAUTH_ERRORS else "other"
        return self._answer(200, "The sign-in was not completed. Return to the terminal.")

    def _answer(self, status: int, text: str) -> None:
        body = f"PRISM: {text}\n".encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """The default would print the address, which holds the code."""


def check_sign_in(
    settings: Settings,
    http: httpx.Client,
    out: Report,
    full_name: str | None,
    open_browser: OpenBrowser,
    wait_seconds: float,
) -> None:
    step = "Sign-in"
    client_id, secret = settings.github_app_client_id, settings.github_app_client_secret
    if not client_id or not secret:
        out.fail(step, "not set: PRISM_GITHUB_APP_CLIENT_SECRET", f"See {GUIDE}.")
        raise _StopPart
    redirect = settings.github_oauth_redirect_url
    target = urlsplit(redirect)
    if target.scheme != "http" or target.hostname not in ("127.0.0.1", "localhost"):
        out.fail(
            step,
            "PRISM_GITHUB_OAUTH_REDIRECT_URL is not an http address on this computer",
            "This check only works with the development App. See the guide.",
        )
        raise _StopPart

    pkce, state = new_pkce_pair(), new_token()
    address = build_authorize_url(
        github_web_url=settings.github_web_url,
        client_id=client_id,
        redirect_uri=redirect,
        state=state,
        code_challenge=pkce.challenge,
    )
    hints = {
        "os": "Another program uses the callback port. Stop prism-api and try again.",
        "timeout": "If GitHub showed an error about the redirect address, the App's Callback URL "
        "differs from PRISM_GITHUB_OAUTH_REDIRECT_URL.",
        "redirect_uri_mismatch": "Make the App's Callback URL and "
        "PRISM_GITHUB_OAUTH_REDIRECT_URL the same.",
        "incorrect_client_credentials": "Generate a new client secret on the App's page.",
        "refused": "Run the command again and choose Authorize.",
    }
    with out.step(step, hints):
        with _ReturnServer(target.port or 80, target.path, state) as server:
            out.note(f"Finish the sign-in in your browser within {round(wait_seconds)} seconds.")
            if not open_browser(address):
                out.note(f"The browser did not open. Open this address yourself: {address}")
            code = server.wait(wait_seconds)
        tokens = exchange_code(
            http,
            github_web_url=settings.github_web_url,
            client_id=client_id,
            client_secret=secret,
            code=code,
            redirect_uri=redirect,
            code_verifier=pkce.verifier,
        )
    held = [tokens]  # the newest last; that one is ended below
    try:
        _check_person(settings, http, out, full_name, held, client_id, secret)
    finally:
        ended = revoke_token(
            http,
            api_url=settings.github_api_url,
            api_version=settings.github_api_version,
            client_id=client_id,
            client_secret=secret,
            access_token=held[-1].access_token,
        )
        if ended:
            out.passed("Sign-out", "GitHub ended the token this check used")
        else:
            out.warn(
                "Sign-out",
                "GitHub did not confirm the end of the token",
                "Nothing kept a copy. It stops working within 8 hours.",
            )


def _check_person(
    settings: Settings,
    http: httpx.Client,
    out: Report,
    full_name: str | None,
    held: list[UserTokens],
    client_id: str,
    secret: SecretStr,
) -> None:
    api_url, api_version = settings.github_api_url, settings.github_api_version
    tokens = held[-1]
    with out.step("Sign-in"):
        user = fetch_user(
            http, api_url=api_url, api_version=api_version, access_token=tokens.access_token
        )
    out.passed("Sign-in", f"signed in as {user.login}")

    with out.step("Person's access"):
        client = _rest(settings, http, tokens.access_token)
        installations = [i for i in client.list_installations() if i.suspended_at is None]
        repos = [r for i in installations for r in client.list_installation_repos(i.id)]
    if full_name is None:
        out.passed("Person's access", f"{len(repos)} repositories shared with the App")
    elif any(r.full_name.lower() == full_name.lower() for r in repos):
        out.passed("Person's access", f"includes {full_name}")
    else:
        out.fail(
            "Person's access",
            f"{user.login} cannot reach {full_name} through the App",
            "Sign in with an account that can read it. PRISM would refuse this review.",
        )

    if tokens.refresh_token is None or tokens.access_expires_at is None:
        out.fail(
            "Token renewal",
            "GitHub sent a token that never ends",
            "Turn on Expire user authorization tokens on the App's page.",
        )
        return
    with out.step("Token renewal"):
        renewed = refresh_user_token(
            http,
            github_web_url=settings.github_web_url,
            client_id=client_id,
            client_secret=secret,
            refresh_token=tokens.refresh_token,
        )
        held.append(renewed)
        again = fetch_user(
            http, api_url=api_url, api_version=api_version, access_token=renewed.access_token
        )
    if again.id == user.id:
        out.passed("Token renewal", "a new token works for the same person")
    else:
        out.fail("Token renewal", "the new token belongs to someone else")


# --- Command -----------------------------------------------------------------------------------


def _repo_name(value: str) -> str:
    try:
        return check_full_name(value)
    except ValueError:
        raise argparse.ArgumentTypeError("expected owner/name, not a web address") from None


def _positive_number(value: str) -> int:
    if not value.isdecimal() or int(value) == 0:
        raise argparse.ArgumentTypeError("expected a pull request number")
    return int(value)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="prism-github-check",
        description="Check PRISM's GitHub App against the real GitHub. Changes nothing there and "
        "needs no database and no Docker.",
        epilog=f"Set-up and meaning of the results: {GUIDE}",
    )
    parser.add_argument(
        "--repo", type=_repo_name, metavar="OWNER/NAME", help="read this repository as well"
    )
    parser.add_argument(
        "--pull",
        type=_positive_number,
        metavar="NUMBER",
        help="the pull request to read (default: the open one updated last)",
    )
    parser.add_argument(
        "--sign-in", action="store_true", help="also sign in as a person, in the browser"
    )
    return parser


def main(
    argv: list[str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
    open_browser: OpenBrowser = webbrowser.open,
    wait_seconds: float = SIGN_IN_WAIT_SECONDS,
) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.pull is not None and args.repo is None:
        parser.error("--pull needs --repo")
    out = Report()
    try:
        _run(args, out, transport, open_browser, wait_seconds)
    except KeyboardInterrupt:
        out.fail("Stopped", "interrupted")
        return 130
    except Exception as exc:
        # Only its type: the text or a traceback could hold private data.
        out.fail("Unexpected problem", type(exc).__name__, "Please report this as a bug in PRISM.")
    _summary(args, out)
    return 1 if out.counts["FAIL"] else 0


def _run(
    args: argparse.Namespace,
    out: Report,
    transport: httpx.BaseTransport | None,
    open_browser: OpenBrowser,
    wait_seconds: float,
) -> None:
    try:
        settings = load_settings()
    except ValidationError as exc:
        # The error's own text repeats the values, so only the names are shown.
        names = {f"PRISM_{e['loc'][0]}".upper() for e in exc.errors() if e["loc"]}
        out.fail("Settings", f"not valid: {', '.join(sorted(names)) or 'a combination of values'}")
        return
    hide_values(settings.secret_values())
    for name, url in (
        ("PRISM_GITHUB_API_URL", settings.github_api_url),
        ("PRISM_GITHUB_WEB_URL", settings.github_web_url),
    ):
        if not url.startswith("https://"):
            # Before anything else: every part sends a secret to one of these.
            out.fail("Settings", f"{name} must start with https://", "Nothing was sent.")
            return
    with make_client(settings, transport) as http:
        credentials = None
        out.part("GitHub App")
        try:
            credentials = check_app(settings, http, out)
        except _StopPart:
            out.skip("Later steps of this part", "they need the step above")

        if args.repo is not None:
            out.part("Repository")
            if credentials is None:
                out.skip("Repository", "the App has to work first")
            else:
                try:
                    check_repository(settings, http, out, credentials, args.repo, args.pull)
                except _StopPart:
                    out.skip("Later steps of this part", "they need the step above")

        if args.sign_in:
            out.part("Sign-in as a person")
            try:
                check_sign_in(settings, http, out, args.repo, open_browser, wait_seconds)
            except _StopPart:
                out.skip("Later steps of this part", "they need the step above")


def _summary(args: argparse.Namespace, out: Report) -> None:
    out.part("Result")
    names = (("PASS", "passed"), ("WARN", "warnings"), ("FAIL", "failed"), ("SKIP", "skipped"))
    out.note(", ".join(f"{out.counts[key]} {word}" for key, word in names))
    not_asked = [
        text
        for asked, text in (
            (args.repo, "reading a repository (--repo)"),
            (args.sign_in, "signing a person in (--sign-in)"),
        )
        if not asked
    ]
    if not_asked:
        out.note(f"Not checked: {', '.join(not_asked)}.")
    out.note(
        "Never covered here: the database, the scanners, how PRISM handles a webhook, "
        "and its own screens."
    )


if __name__ == "__main__":
    raise SystemExit(main())
