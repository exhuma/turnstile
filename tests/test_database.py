"""
The tables of the library in both databases.
"""

from datetime import datetime, timedelta, timezone

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from turnstile.database import Base
from turnstile.models import Account


def test_migrations_match_the_models(engine: Engine) -> None:
    """
    Ensure the migrations create exactly the tables the models describe.
    """
    with engine.connect() as connection:
        context = MigrationContext.configure(
            connection, opts={"version_table": "turnstile_version"}
        )
        assert compare_metadata(context, Base.metadata) == []


def test_dates_keep_their_moment(session: Session) -> None:
    """
    Ensure a date in another time zone is read back as the same moment.
    """
    noon_in_tokyo = datetime(
        2026, 1, 1, 12, tzinfo=timezone(timedelta(hours=9))
    )
    session.add(
        Account(
            subject="id-ann",
            display_name="Ann",
            email="",
            roles=[],
            last_seen_at=noon_in_tokyo,
        )
    )
    session.commit()
    session.expire_all()
    stored = session.scalars(select(Account)).one().last_seen_at
    assert stored.isoformat() == "2026-01-01T03:00:00+00:00"
