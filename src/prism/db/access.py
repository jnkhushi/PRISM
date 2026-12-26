"""Who a database session is acting for (row-level security, migration "database roles").

PRISM's code decides what each person may read. This is the second lock: in production the API
signs in to Postgres as ``prism_api``, a role that sees reviews, usage, billing and GitHub
tokens only for the person named here. A query that forgets its filter then returns nothing,
not another customer's code.

It does not protect against someone who can run their own SQL as that role, because the same
role sets the name. It is a guard against our own mistakes.
"""

import uuid

from sqlalchemy import Connection, event, text
from sqlalchemy.orm import Session, SessionTransaction

_WHO = "prism_acting_for"
_SET = text(
    "SELECT set_config('prism.user_id', :person, true), set_config('prism.system', :system, true)"
)


def _tell(connection: Connection, who: str) -> None:
    system = who == "system"
    connection.execute(_SET, {"person": "" if system else who, "system": "on" if system else ""})


def _act(db: Session, who: str) -> None:
    db.info[_WHO] = who
    _tell(db.connection(), who)


def act_as_user(db: Session, user_id: uuid.UUID) -> None:
    """Every later query in this session is on behalf of this signed-in person."""
    _act(db, str(user_id))


def act_as_system(db: Session) -> None:
    """No person is involved: a webhook whose signature was checked."""
    _act(db, "system")


def act_as_nobody(db: Session) -> None:
    _act(db, "")


@event.listens_for(Session, "after_begin")
def _repeat(session: Session, transaction: SessionTransaction, connection: Connection) -> None:
    """The setting lasts for one transaction, so a pooled connection never carries it over."""
    who = session.info.get(_WHO)
    if who:
        _tell(connection, who)
