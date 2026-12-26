"""The one way PRISM connects to its database.

A database error normally repeats what was being stored, and that can be a customer's code. Every
program connects through ``make_engine``, so neither its log nor a crash message can show it.
"""

from typing import Any

import psycopg
from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.engine import ExceptionContext


def make_engine(url: str | URL, **options: Any) -> Engine:
    """``create_engine``, with errors that say what went wrong but not with which values."""
    engine = create_engine(url, hide_parameters=True, **options)
    event.listen(engine, "handle_error", _hide_values)
    return engine


def _hide_values(context: ExceptionContext) -> None:
    """Shorten both the driver's error and SQLAlchemy's, which quotes it."""
    original, wrapped = context.original_exception, context.sqlalchemy_exception
    if wrapped is None:
        return
    message = safe_message(original)
    original.args = (message,)
    kind = type(original)
    wrapped.args = (f"({kind.__module__}.{kind.__qualname__}) {message}",)


def safe_message(error: BaseException) -> str:
    """The part of a database error that names tables, columns and rules, never values."""
    state = getattr(error, "sqlstate", None)
    # Class 22 errors quote the bad value in their first line, for example "invalid input syntax".
    if (state and not state.startswith("22")) or isinstance(error, psycopg.OperationalError):
        # Postgres puts row values in the lines after the first (DETAIL, CONTEXT).
        first_line, *_ = str(error).splitlines() or [""]
        return f"{first_line} [{state}]" if state else first_line
    return f"message hidden, it can contain stored data [{state or 'no code'}]"
