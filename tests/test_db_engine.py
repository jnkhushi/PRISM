"""Database errors must not carry customers' data into logs or crash messages."""

import logging
import re
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import DBAPIError

from prism.core.logging import JsonFormatter, ScrubbingFormatter
from prism.db.engine import make_engine, safe_message

CODE = "def pay(customer): MARKER_CUSTOMER_CODE"
ROOT = Path(__file__).resolve().parents[1]


def _everything_printed(error: BaseException) -> str:
    """The error as both log formats write it, with every exception it was caused by."""
    info = (type(error), error, error.__traceback__)
    record = logging.LogRecord("prism", logging.ERROR, "", 0, "failed: %s", (error,), info)
    return ScrubbingFormatter().format(record) + JsonFormatter().format(record)


@pytest.fixture
def engine() -> Iterator[Engine]:
    engine = make_engine("sqlite://")
    yield engine
    engine.dispose()


def _fail(engine: Engine) -> DBAPIError:
    with engine.connect() as connection, pytest.raises(DBAPIError) as caught:
        connection.execute(text("INSERT INTO missing VALUES (:line)"), {"line": CODE})
    return caught.value


def test_values_sent_to_the_database_are_not_printed(engine: Engine) -> None:
    printed = _everything_printed(_fail(engine))
    assert "MARKER_CUSTOMER_CODE" not in printed
    assert "OperationalError" in printed and "INSERT INTO missing" in printed


@pytest.mark.parametrize(
    ("kind", "message", "kept"),
    [
        # Postgres repeats the whole row, or the value, in its own words.
        (
            psycopg.errors.NotNullViolation,
            f'null value in column "x" violates not-null constraint\nDETAIL:  Failing row: ({CODE}',
            'null value in column "x"',
        ),
        (
            psycopg.errors.InvalidTextRepresentation,
            f'invalid input syntax for type integer: "{CODE}"',
            "22P02",
        ),
        # Raised on this side, before anything was sent.
        (psycopg.DataError, f"cannot send {CODE}", "message hidden"),
        (psycopg.OperationalError, "connection refused", "connection refused"),
    ],
)
def test_postgres_errors_keep_their_cause_but_not_the_row(
    kind: type[psycopg.Error], message: str, kept: str
) -> None:
    printed = safe_message(kind(message))
    assert "MARKER_CUSTOMER_CODE" not in printed and kept in printed


def test_a_real_postgres_error_does_not_print_the_row(db_engine: Engine) -> None:
    engine = make_engine(db_engine.url)
    try:
        with engine.connect() as connection:
            connection.execute(text("CREATE TEMP TABLE t (line text, n int NOT NULL)"))
            with pytest.raises(DBAPIError) as caught:
                connection.execute(text("INSERT INTO t VALUES (:line, NULL)"), {"line": CODE})
    finally:
        engine.dispose()
    printed = _everything_printed(caught.value)
    assert "MARKER_CUSTOMER_CODE" not in printed and "Failing row" not in printed
    assert "NotNullViolation" in printed and 'column "n"' in printed


def test_every_program_connects_through_the_safe_function() -> None:
    files = [*(ROOT / "src").rglob("*.py"), ROOT / "migrations" / "env.py"]
    users = {f.name for f in files if re.search(r"\bcreate_engine\(", f.read_text("utf-8"))}
    assert users == {"engine.py"}
    assert create_engine("sqlite://").hide_parameters is False  # why the function is needed
