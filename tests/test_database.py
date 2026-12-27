"""
The tables of the library in both databases.
"""

from concurrent.futures import ThreadPoolExecutor, wait
from datetime import UTC, datetime, timedelta, timezone

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, select
from sqlalchemy.orm import Session

from turnstile.agents import remember
from turnstile.claims import ClaimNames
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
            id="1f3a",
            issuer="https://idp.test",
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


NOW = datetime(2026, 1, 1, 12, tzinfo=UTC)


def _id(session: Session, issuer: str, subject: str) -> str:
    claims = {"iss": issuer, "sub": subject}
    return remember(session, claims, ClaimNames(), NOW).id


def test_users_have_an_id_of_our_own(session: Session) -> None:
    """
    Ensure it stays the same, and two providers can use the same id.
    """
    ann = _id(session, "https://one.test", "7")
    session.commit()
    assert _id(session, "https://one.test", "7") == ann
    others = {
        _id(session, "https://two.test", "7"),
        _id(session, "https://one.test", "8"),
    }
    assert len({ann, "7", "8", *others}) == 5


def test_first_visit_with_two_requests(engine: Engine) -> None:
    """
    Ensure a new user gets one id when two requests arrive together.
    """

    def second_request() -> str:
        with Session(engine) as session:
            found = _id(session, "https://one.test", "7")
            session.commit()
            return found

    with Session(engine) as session, ThreadPoolExecutor(1) as pool:
        first = _id(session, "https://one.test", "7")
        second = pool.submit(second_request)
        # It has to wait for us. If it doesn't, it is done long before this.
        wait([second], timeout=0.5)
        session.commit()
        assert second.result() == first
