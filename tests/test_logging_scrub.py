"""The scrubber is the last line of defence against tokens in logs (TH-07).

All "secrets" below are fake values built for these tests.
"""

import base64
import logging
import sys

import pytest
from pydantic import SecretStr, ValidationError

from prism.core.config import Settings
from prism.core.logging import (
    REDACTED,
    JsonFormatter,
    ScrubbingFormatter,
    configure_logging,
    hide_values,
    scrub,
)

FAKE_GH = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


@pytest.mark.parametrize(
    "secret",
    [
        f"ghp_{FAKE_GH}",
        f"gho_{FAKE_GH}",
        f"ghu_{FAKE_GH}",
        f"ghs_{FAKE_GH}",
        f"ghr_{FAKE_GH}",
        f"github_pat_11ABCDEFG_{FAKE_GH}",
        "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
        # Stateless installation token format (GitHub, from April 2026): ghs_<APP_ID>_<JWT>.
        "ghs_123456_eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJJdjEuYWJjIn0.c2lnbmF0dXJlLXBhcnQ-x_y",
        # A bare JWT, such as a GitHub App JWT.
        "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJJdjEuYWJjIn0.c2lnbmF0dXJlLXBhcnQ",
    ],
)
def test_known_token_formats_are_redacted(secret: str) -> None:
    out = scrub(f"calling GitHub with {secret} now")

    assert secret not in out
    assert out == f"calling GitHub with {REDACTED} now"


def test_bearer_header_keeps_scheme_drops_token() -> None:
    out = scrub("Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.payload.sig")

    assert out == f"Authorization: Bearer {REDACTED}"


def test_token_header_is_redacted() -> None:
    out = scrub(f"Authorization: token {FAKE_GH}")

    assert FAKE_GH not in out


def test_url_password_is_redacted_but_username_kept() -> None:
    out = scrub("connecting to postgresql+psycopg://prism:hunter2secret@db:5432/prism")

    assert "hunter2secret" not in out
    assert f"postgresql+psycopg://prism:{REDACTED}@db:5432/prism" in out


def test_pem_private_key_block_is_redacted() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEfakefakefake\nmorefake\n-----END RSA PRIVATE KEY-----"
    )

    out = scrub(f"loaded key {pem} ok")

    assert "MIIEfakefakefake" not in out
    assert out == f"loaded key {REDACTED} ok"


@pytest.mark.parametrize(
    "text",
    [
        "audit 0193f1a2 finished in 12.5s",
        "the word token appears here",
        "https://github.com/owner/repo/pull/42",
        "user ghost_writer logged in",
    ],
)
def test_ordinary_text_is_unchanged(text: str) -> None:
    assert scrub(text) == text


def test_formatter_scrubs_message_args_and_tracebacks() -> None:
    formatter = ScrubbingFormatter("%(message)s")
    try:
        raise RuntimeError(f"request failed for ghs_{FAKE_GH}")
    except RuntimeError:
        record = logging.LogRecord(
            name="t",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg="token was %s",
            args=(f"ghs_{FAKE_GH}",),
            exc_info=sys.exc_info(),
        )

    out = formatter.format(record)

    assert FAKE_GH not in out
    assert "RuntimeError" in out  # the traceback is still there, just without the secret


# --- Secrets without a recognisable format ------------------------------------------------------

# GitHub's client secrets look exactly like a commit ID.
CLIENT_SECRET = "0123456789abcdef" * 2 + "01234567"
COMMIT = "f" * 40


@pytest.fixture
def configured(settings: Settings) -> Settings:
    return settings.model_copy(
        update={
            "database_url": SecretStr("postgresql+psycopg://prism:p%40ss-word-1@db:5432/prism"),
            "github_app_client_secret": SecretStr(CLIENT_SECRET),
            "github_webhook_secret": SecretStr("webhook secret/1"),
            "session_secret": SecretStr("session-secret-1"),
            "billing_api_key": SecretStr("dodo_test_key-1"),
        }
    )


def test_configured_secrets_are_hidden_in_any_text(configured: Settings) -> None:
    hide_values(configured.secret_values())
    for secret in (
        CLIENT_SECRET,
        "p%40ss-word-1",
        "p@ss-word-1",
        "webhook secret/1",
        "webhook%20secret%2F1",
        "session-secret-1",
        "dodo_test_key-1",
    ):
        assert secret not in scrub(f"{{'value': '{secret}'}}")
    assert scrub(f"head {COMMIT} at db:5432") == f"head {COMMIT} at db:5432"


def test_every_secret_setting_is_covered(settings: Settings) -> None:
    """A secret added to the settings later is hidden without another change."""
    names = [n for n, f in Settings.model_fields.items() if "SecretStr" in str(f.annotation)]
    assert len(names) >= 9
    values = {n: SecretStr(f"value-of-{n}") for n in names if not n.endswith("database_url")}
    found = settings.model_copy(update=values).secret_values()
    assert {v.get_secret_value() for v in values.values()} <= set(found)


@pytest.mark.parametrize("style", ["text", "json"])
def test_the_client_secret_never_reaches_the_log(
    configured: Settings, capsys: pytest.CaptureFixture[str], style: str
) -> None:
    root = logging.getLogger()
    before, level = root.handlers[:], root.level
    try:
        configure_logging("INFO", style, configured.secret_values())
        try:
            raise RuntimeError(f"request failed: {{'client_secret': '{CLIENT_SECRET}'}}")
        except RuntimeError:
            logging.getLogger("prism.test").exception("sign-in with %s failed", CLIENT_SECRET)
    finally:
        root.handlers[:] = before
        root.setLevel(level)
    written = capsys.readouterr().err
    assert "RuntimeError" in written and REDACTED in written
    assert CLIENT_SECRET not in written


def test_short_values_do_not_garble_the_log() -> None:
    hide_values(["", "prism"])
    assert scrub("prism worker started") == "prism worker started"


def test_basic_authentication_is_redacted() -> None:
    header = base64.b64encode(f"Iv23liTest:{CLIENT_SECRET}".encode()).decode()
    assert scrub(f"Authorization: Basic {header}") == f"Authorization: Basic {REDACTED}"


def test_the_sign_in_answer_is_redacted_in_the_access_log() -> None:
    line = '"GET /api/auth/github/callback?code=abc123def&state=xyz-789 HTTP/1.1" 302'
    assert scrub(line) == (
        f'"GET /api/auth/github/callback?code={REDACTED}&state={REDACTED} HTTP/1.1" 302'
    )
    assert "s3cret" not in scrub("client_secret=s3cret&grant_type=refresh_token")
    assert scrub("worker exit code=1") == "worker exit code=1"


def test_a_private_key_that_was_cut_short_is_redacted() -> None:
    assert "MIIE" not in scrub("key: -----BEGIN RSA PRIVATE KEY-----\nMIIEfake\nfake")


def test_json_lines_are_scrubbed_before_they_are_encoded() -> None:
    hide_values(['quote"in-secret'])
    record = logging.LogRecord("t", logging.INFO, __file__, 1, 'got quote"in-secret', (), None)
    assert "in-secret" not in JsonFormatter().format(record)


def test_a_wrong_setting_does_not_reveal_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PRISM_DATABASE_URL", "postgresql+psycopg://u:p@h/db")
    monkeypatch.setenv("PRISM_GITHUB_APP_CLIENT_SECRET", CLIENT_SECRET)
    monkeypatch.setenv("PRISM_BILLING_API_KEY", "MARKER_KEY")
    monkeypatch.setenv("PRISM_JOB_LEASE_SECONDS", "1")
    with pytest.raises(ValidationError, match="PRISM_JOB_LEASE_SECONDS") as info:
        Settings(_env_file=None)  # type: ignore[call-arg]
    assert "MARKER_KEY" not in str(info.value) and CLIENT_SECRET[:8] not in str(info.value)
