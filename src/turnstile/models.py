"""
Tables of sessions, accounts and agent tokens.
"""

import uuid
from datetime import datetime

from sqlalchemy import JSON, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from turnstile.database import Base, UtcDateTime


class StartedSignIn(Base):
    """
    A sign-in that is under way at the provider.

    *id* is the hash of the state in the address. *content* is encrypted.
    """

    __tablename__ = "turnstile_started_sign_in"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    content: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)


class BrowserSession(Base):
    """
    A signed-in browser.

    *id* is the hash of the cookie. *content* has the claims and tokens of the
    provider and is encrypted. The session ends at *expires_at*, which moves
    with every use but never beyond *ends_at*. At *renew_at*, the provider is
    asked again; until *renewing_until* one request is busy with that.
    """

    __tablename__ = "turnstile_browser_session"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    content: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(UtcDateTime, index=True)
    ends_at: Mapped[datetime] = mapped_column(UtcDateTime)
    renew_at: Mapped[datetime] = mapped_column(UtcDateTime)
    renewing_until: Mapped[datetime | None] = mapped_column(UtcDateTime)


class Account(Base):
    """
    What the provider last said about a user, for their agent tokens.

    *issued_at* is the time of the provider's token that said it.
    """

    __tablename__ = "turnstile_account"

    subject: Mapped[str] = mapped_column(String(255), primary_key=True)
    display_name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(200))
    roles: Mapped[list[str]] = mapped_column(JSON)
    issued_at: Mapped[datetime | None] = mapped_column(UtcDateTime)
    last_seen_at: Mapped[datetime] = mapped_column(UtcDateTime)


class AgentToken(Base):
    """
    A token with which a program acts for its owner.
    """

    __tablename__ = "turnstile_agent_token"
    __table_args__ = (UniqueConstraint("subject", "name"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    subject: Mapped[str] = mapped_column(
        ForeignKey("turnstile_account.subject", ondelete="CASCADE")
    )
    name: Mapped[str] = mapped_column(String(200))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(UtcDateTime)
