"""Logging setup with secret scrubbing (SECURITY_THREAT_MODEL TH-07).

Every log line, including exception tracebacks, passes through ``scrub()`` before it is
written. It removes the secrets PRISM was configured with, whatever they look like, and anything
that has the format of a known kind of secret. This is a safety net, not permission to log secrets:
code should still never pass tokens or keys to a logger.
"""

import json
import logging
import re
import sys
from collections.abc import Iterable
from contextvars import ContextVar
from datetime import UTC, datetime
from urllib.parse import quote

REDACTED = "[REDACTED]"

# Set per request by the API, so every line of one request can be found together.
request_id: ContextVar[str | None] = ContextVar("prism_request_id", default=None)

# Each entry is (pattern, replacement). Keep patterns specific enough not to mangle ordinary
# text; tests in tests/test_logging_scrub.py pin the expected behaviour.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # GitHub tokens: personal (ghp_), OAuth (gho_), user-to-server (ghu_),
    # installation/server-to-server (ghs_), refresh (ghr_), fine-grained PATs (github_pat_).
    # Since April 2026 GitHub also issues stateless installation tokens shaped
    # ghs_<APP_ID>_<JWT>, which contain "_", "-" and "." after the prefix.
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9_.\-]{20,}"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED),
    # Bare JSON Web Tokens (for example a GitHub App JWT): three base64url parts, the first
    # starting with "eyJ" because it encodes '{"'.
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"), REDACTED),
    # Anthropic API keys.
    (re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{10,}"), REDACTED),
    # Authorization headers. The token is removed but the scheme name stays.
    (re.compile(r"(?i)(?<=\bbearer )[A-Za-z0-9\-._~+/]+=*"), REDACTED),
    (re.compile(r"(?i)(?<=\btoken )[A-Za-z0-9\-._~+/]{20,}=*"), REDACTED),
    # Basic authentication, which holds the App's client ID and secret when a token is revoked.
    (re.compile(r"(?<=\bBasic )[A-Za-z0-9+/]{20,}=*"), REDACTED),
    # Secrets named in a form or an address. ``code`` and ``state`` are GitHub's sign-in answer,
    # which the web server writes down with the address it was asked for.
    (re.compile(r"\b((?:client_secret|access_token|refresh_token)=)[^&\s\"']+"), rf"\1{REDACTED}"),
    (re.compile(r"([?&](?:code|state|code_verifier)=)[^&\s\"']+"), rf"\1{REDACTED}"),
    # Passwords embedded in URLs: scheme://user:password@host. The username is kept so the
    # log is still useful.
    (re.compile(r"(?<=://)([^:/@\s]+):[^@/\s]+(?=@)"), rf"\1:{REDACTED}"),
    # PEM private key blocks, such as the GitHub App private key, also when cut short.
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
            re.DOTALL,
        ),
        REDACTED,
    ),
]


# Shorter values are left alone: hiding a password like "prism" would garble every line.
MIN_HIDDEN_CHARS = 8
_hidden: tuple[str, ...] = ()


def hide_values(values: Iterable[str]) -> None:
    """From now on remove exactly these texts, replacing the ones named before.

    GitHub's client secret is 40 hexadecimal digits, just like a commit ID, so no pattern can
    tell it apart. Only its value can.
    """
    global _hidden
    found = {form for v in values if len(v) >= MIN_HIDDEN_CHARS for form in (v, quote(v, safe=""))}
    # The longest first, so that no secret is left behind in part.
    _hidden = tuple(sorted(found, key=len, reverse=True))


def scrub(text: str) -> str:
    """Return ``text`` with secrets replaced by ``[REDACTED]``."""
    for value in _hidden:
        text = text.replace(value, REDACTED)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class ScrubbingFormatter(logging.Formatter):
    """Formats a record as usual, then scrubs the final string, tracebacks included."""

    def format(self, record: logging.LogRecord) -> str:
        return scrub(super().format(record))


class JsonFormatter(logging.Formatter):
    """One JSON object per line. Every value is scrubbed, as in the text format."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": scrub(record.getMessage()),
        }
        current = request_id.get()
        if current:
            entry["request_id"] = current
        if record.exc_info:
            entry["exception"] = scrub(self.formatException(record.exc_info))
        return json.dumps(entry)


def configure_logging(
    level: str = "INFO", style: str = "text", secrets: Iterable[str] = ()
) -> None:
    """Send all logging, including uvicorn's, through one scrubbing handler on stderr."""
    hide_values(secrets)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        JsonFormatter()
        if style == "json"
        else ScrubbingFormatter("%(asctime)s %(levelname)-8s %(name)s: %(message)s")
    )

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)

    # uvicorn installs its own handlers; remove them so its records reach the root handler.
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(name)
        uv_logger.handlers.clear()
        uv_logger.propagate = True
