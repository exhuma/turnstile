"""
Tokens with which agents act for their owner.

The provider can't be asked about the owner when an agent sends a request. So
the application remembers the roles from the owner's latest sign-in, and the
tokens rest when the owner stays away for too long.
"""

import logging
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Select, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from turnstile.claims import ClaimNames, with_names
from turnstile.clock import Clock, utc_now
from turnstile.errors import (
    ConflictError,
    ForbiddenError,
    InvalidError,
    NotFoundError,
    UnauthorizedError,
)
from turnstile.identity import Caller, Principal
from turnstile.models import Account, AgentToken
from turnstile.tokens import hash_token, new_token

_log = logging.getLogger(__name__)

#: Tells an agent token from a token of the provider.
PREFIX = "agent"

#: How exactly the last visit of a user is known.
_VISIT = timedelta(hours=1)


def issued_at(claims: Mapping[str, Any]) -> datetime | None:
    """
    Return when the provider issued the token, if it says so.
    """
    try:
        return datetime.fromtimestamp(float(claims["iat"]), UTC)
    except KeyError, TypeError, ValueError, OverflowError, OSError:
        return None


def recognise(
    session: Session,
    claims: Mapping[str, Any],
    names: ClaimNames,
    now: datetime,
) -> Principal:
    """
    Return the user of an access token that an agent sent, and remember them.

    Such a token often has no name. The one from the last sign-in is used then.
    """
    account = _find(session, claims, names)
    if account is not None:
        if "email_verified" not in claims:
            # The sign-in may have said that it is not verified.
            claims = {k: v for k, v in claims.items() if k != "email"}
        known = {"name": account.display_name, "email": account.email}
        claims = with_names(claims, known)
    return remember(session, claims, names, now)


def remember(
    session: Session,
    claims: Mapping[str, Any],
    names: ClaimNames,
    now: datetime,
) -> Principal:
    """
    Note what a token of the provider says about its user. Return the user.

    Whoever is new gets an id. An older token never brings back roles that a
    newer one no longer has.

    Raise NoAccessError if somebody new may not use the application. Whoever
    is known is returned even then: what is new about them has to be stored.
    """
    account = _find(session, claims, names)
    user = names.user(claims, account.id if account else str(uuid.uuid4()))
    news = {
        "display_name": user.display_name,
        "email": user.email,
        "roles": sorted(user.roles),
        "issued_at": issued_at(claims),
    }
    if account is None:
        names.require_access(user)
        try:
            with session.begin_nested():
                session.add(
                    Account(
                        id=user.id,
                        issuer=claims["iss"],
                        subject=names.subject(claims),
                        last_seen_at=now,
                        **news,
                    )
                )
        except IntegrityError:
            pass  # Another request of the same user was faster.
        else:
            _log.info("User created", extra={"user.id": user.id})
            return user
    elif not _changed(account, news) and now - account.last_seen_at < _VISIT:
        return user
    account = session.scalars(
        _account_of(claims, names)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).one()
    account.last_seen_at = max(now, account.last_seen_at)
    if _changed(account, news):
        for name, value in news.items():
            setattr(account, name, value)
    return replace(user, id=account.id)


def _find(
    session: Session, claims: Mapping[str, Any], names: ClaimNames
) -> Account | None:
    return session.scalars(_account_of(claims, names)).one_or_none()


def _account_of(
    claims: Mapping[str, Any], names: ClaimNames
) -> Select[Account]:
    return select(Account).where(
        Account.issuer == claims["iss"],
        Account.subject == names.subject(claims),
    )


def _changed(account: Account, news: Mapping[str, Any]) -> bool:
    """
    Tell whether *news* are different, and not older than what is known.
    """
    known, issued = account.issued_at, news["issued_at"]
    if known is not None and (issued is None or issued < known):
        return False
    return any(getattr(account, name) != news[name] for name in news)


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenInfo:
    """
    An agent token as its owner and admins see it.
    """

    id: uuid.UUID
    name: str
    owner_id: str
    owner_name: str
    created_at: datetime


class AgentTokens:
    """
    Create, list, delete and check agent tokens. Never commits.
    """

    def __init__(
        self,
        session: Session,
        absence: timedelta = timedelta(days=30),
        clock: Clock = utc_now,
    ) -> None:
        """
        Let tokens rest after *absence* of their owner.
        """
        self._session = session
        self._absence = absence
        self._clock = clock

    def create(self, user: Principal, name: str) -> tuple[AgentToken, str]:
        """
        Return a new entry and its token, which can't be shown again.

        *name* says which agent uses it, and appears in the logs.
        """
        # It is written to logs, so it must not start a new line there.
        name = " ".join(name.split())
        if not name.isprintable():
            raise InvalidError("name: contains a forbidden character")
        if not 0 < len(name) <= 200:
            raise InvalidError("name: must have 1 to 200 characters")
        token = new_token(PREFIX)
        entry = AgentToken(
            account_id=user.id,
            name=name,
            token_hash=hash_token(token),
            created_at=self._clock(),
        )
        try:
            with self._session.begin_nested():
                self._session.add(entry)
        except IntegrityError as error:
            raise ConflictError(
                "you already have a token with this name"
            ) from error
        return entry, token

    def visible(
        self, user: Principal, *, everyone: bool = False
    ) -> Sequence[TokenInfo]:
        """
        Return the user's tokens or, for an admin, those of *everyone*.
        """
        if everyone and not user.is_admin:
            raise ForbiddenError("only admins see the tokens of others")
        query = (
            select(AgentToken, Account.display_name)
            .join(Account)
            .order_by(Account.display_name, Account.id, AgentToken.name)
        )
        if not everyone:
            query = query.where(AgentToken.account_id == user.id)
        return [
            TokenInfo(
                id=token.id,
                name=token.name,
                owner_id=token.account_id,
                owner_name=owner,
                created_at=token.created_at,
            )
            for token, owner in self._session.execute(query)
        ]

    def delete(self, user: Principal, token_id: uuid.UUID) -> None:
        """
        Delete a token of the user or, for an admin, of anybody.
        """
        token = self._session.get(AgentToken, token_id)
        if token is None or (token.account_id != user.id and not user.is_admin):
            raise NotFoundError("this token does not exist")
        self._session.delete(token)
        self._session.flush()

    def authenticate(self, token: str) -> Caller:
        """
        Return whom the token acts for. Raise UnauthorizedError if it can't.
        """
        found = self._session.execute(
            select(AgentToken.name, Account)
            .join(Account)
            .where(AgentToken.token_hash == hash_token(token))
        ).one_or_none()
        if found is None:
            _log.warning(
                "Token refused",
                extra={"turnstile.reason": "unknown agent token"},
            )
            raise UnauthorizedError("this token does not exist")
        name, account = found
        if self._clock() - account.last_seen_at > self._absence:
            _log.warning(
                "Token refused",
                extra={
                    "turnstile.reason": "owner absent",
                    "user.id": account.id,
                    "turnstile.agent.name": name,
                },
            )
            raise UnauthorizedError(
                f"this token rests because its owner has not signed in for "
                f"{self._absence.days} days; it works again once they do"
            )
        return Caller(
            user=Principal(
                id=account.id,
                display_name=account.display_name,
                roles=frozenset(account.roles),
                email=account.email,
            ),
            in_person=False,
            agent=name,
        )
