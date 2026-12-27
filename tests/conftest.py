"""
Shared fixtures. Every database test runs on SQLite and on PostgreSQL.

PostgreSQL needs ``TURNSTILE_TEST_POSTGRES_URL``, an empty database that the
tests may wipe. Without it those tests are skipped, except in CI.
"""

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from turnstile.database import make_engine
from turnstile.migrate import downgrade, upgrade

# OpenTelemetry takes a provider only once per process.
_EXPORTER = InMemorySpanExporter()
_PROVIDER = TracerProvider()
_PROVIDER.add_span_processor(SimpleSpanProcessor(_EXPORTER))
trace.set_tracer_provider(_PROVIDER)


class FakeClock:
    """
    A clock that only moves when told to.
    """

    def __init__(self) -> None:
        """
        Start at a fixed time.
        """
        self.now = datetime(2026, 1, 1, 12, tzinfo=UTC)

    def __call__(self) -> datetime:
        """
        Return the current fake time.
        """
        return self.now

    def advance(self, step: timedelta) -> None:
        """
        Move the clock forward by *step*.
        """
        self.now += step


@pytest.fixture(params=["sqlite", "postgresql"])
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    """
    Provide a database with the library's tables, removed afterwards.
    """
    if request.param == "sqlite":
        url = f"sqlite:///{tmp_path / 'test.db'}"
    else:
        url = os.environ.get("TURNSTILE_TEST_POSTGRES_URL", "")
        if not url:
            if os.environ.get("CI"):
                pytest.fail("CI must set TURNSTILE_TEST_POSTGRES_URL")
            pytest.skip("TURNSTILE_TEST_POSTGRES_URL is not set")
    engine = make_engine(url)
    upgrade(engine)
    yield engine
    downgrade(engine, "base")
    engine.dispose()


@pytest.fixture
def session(engine: Engine) -> Iterator[Session]:
    """
    Provide a session on the test database.
    """
    with Session(engine) as session:
        yield session


@pytest.fixture
def spans() -> InMemorySpanExporter:
    """
    Collect the spans that end during a test.
    """
    _EXPORTER.clear()
    return _EXPORTER
