"""The scrubber is the last line of defence against tokens in logs (TH-07).

All "secrets" below are fake values built for these tests.
"""

import logging

import pytest

from prism.core.logging import REDACTED, ScrubbingFormatter, scrub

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
        import sys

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
