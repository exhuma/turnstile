"""
What the library needs from SQLite and PostgreSQL.

The tables live in the application's own database. Their names start with
``turnstile_``, so they never clash with the application's tables.
"""

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import DateTime, Dialect, Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.types import TypeDecorator


class Base(DeclarativeBase):
    """
    Base class of the library's tables.
    """


class UtcDateTime(TypeDecorator[datetime]):
    """
    A date and time in UTC. SQLite forgets the time zone; this restores it.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(
        self, value: datetime | None, dialect: Dialect
    ) -> datetime | None:
        """
        Convert *value* to UTC. Raise ValueError if it has no time zone.
        """
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("a date without a time zone can't be stored")
        return value.astimezone(UTC)

    def process_result_value(
        self, value: datetime | None, dialect: Dialect
    ) -> datetime | None:
        """
        Return the stored value with its time zone.
        """
        if value is None:
            return None
        if value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)


def make_engine(url: str) -> Engine:
    """
    Return an engine for a ``sqlite://`` or ``postgresql://`` *url*.
    """
    if url.startswith("postgresql://"):
        url = url.replace("postgresql://", "postgresql+psycopg://", 1)
    engine = create_engine(url, pool_pre_ping=True)
    if engine.dialect.name == "sqlite":
        _prepare_sqlite(engine)
    return engine


def _prepare_sqlite(engine: Engine) -> None:
    """
    Make SQLite check foreign keys and handle writers one after another.

    ``BEGIN IMMEDIATE`` takes the write lock at the start. A transaction that
    reads first and writes later could otherwise fail at once when another
    one has written in between, however long the timeout is.
    """

    @event.listens_for(engine, "connect")
    def connect(connection: Any, _record: object) -> None:  # DB-API object
        # Hands control over transactions from the driver to SQLAlchemy.
        connection.isolation_level = None
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        connection.execute("PRAGMA journal_mode = WAL")

    @event.listens_for(engine, "begin")
    def begin(connection: Any) -> None:  # Connection, untyped in the event
        connection.exec_driver_sql("BEGIN IMMEDIATE")
