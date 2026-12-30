"""
The sessions of signed-in browsers.

The browser only has a random cookie. The tokens of the provider stay on the
server, encrypted.
"""

import json
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from enum import Enum, auto
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, sessionmaker

from turnstile._tracing import span
from turnstile.agents import remember
from turnstile.cipher import Cipher, UnreadableSecretError
from turnstile.claims import with_names
from turnstile.clock import Clock, utc_now
from turnstile.errors import UnauthorizedError, UnavailableError
from turnstile.identity import Principal
from turnstile.models import BrowserSession
from turnstile.provider import (
    GrantRefusedError,
    Provider,
    UnknownKeyError,
)
from turnstile.tokens import hash_token, new_token

#: The access token is renewed so long before it expires.
_MARGIN = timedelta(seconds=60)
#: Longer than the provider can take for a renewal, all timeouts together.
_LEASE = timedelta(seconds=60)
#: Uses within this time are not noted, to save writing.
_USE = timedelta(minutes=1)
_WAIT_SECONDS = 0.2
_WAITS = 40

_log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class Lifetimes:
    """
    A session ends when it is *idle*, and at the latest after *longest*.
    """

    idle: timedelta = timedelta(hours=8)
    longest: timedelta = timedelta(hours=24)


@dataclass(frozen=True, slots=True, kw_only=True)
class SignedIn:
    """
    What the provider said about the user of a session.
    """

    claims: Mapping[str, Any]
    refresh_token: str = field(repr=False)
    id_token: str = field(repr=False)


@dataclass(frozen=True, slots=True, kw_only=True)
class ActiveSession:
    """
    A session that can be used until *expires_at*.
    """

    user: Principal
    content: SignedIn
    expires_at: datetime


class _Next(Enum):
    USE = auto()
    RENEW = auto()
    WAIT = auto()


class Sessions:
    """
    Start, check and end sessions.

    Unlike the services, it works in transactions of its own: a session that
    has ended stays so even if the request fails, and no transaction is open
    while the provider is asked.
    """

    def __init__(
        self,
        database: sessionmaker[Session],
        cipher: Cipher,
        provider: Provider,
        lifetimes: Lifetimes,
        clock: Clock = utc_now,
    ) -> None:
        """
        Remember what is needed.
        """
        self._database = database
        self._cipher = cipher
        self._provider = provider
        self._names = provider.settings.claims
        self._lifetimes = lifetimes
        self._clock = clock

    def start(self, content: SignedIn) -> str:
        """
        Return the cookie of a new session.

        Raise NoAccessError if the user may not use the application.
        """
        cookie = new_token("session")
        now = self._clock()
        with self._database.begin() as database:
            user = remember(database, content.claims, self._names, now)
        # Only now, so that a lost role is stored and stops the agents too.
        self._names.require_access(user)
        with self._database.begin() as database:
            database.execute(
                delete(BrowserSession).where(BrowserSession.expires_at <= now)
            )
            database.add(
                BrowserSession(
                    id=hash_token(cookie),
                    account_id=user.id,
                    content=self._seal(content),
                    expires_at=now
                    + min(self._lifetimes.idle, self._lifetimes.longest),
                    ends_at=now + self._lifetimes.longest,
                    renew_at=_renew_at(content, now),
                )
            )
        _log.info(
            "Signed in",
            extra={
                "user.id": user.id,
                "turnstile.provider.subject": self._names.subject(
                    content.claims
                ),
            },
        )
        return cookie

    def authenticate(self, cookie: str) -> ActiveSession:
        """
        Return the session, after asking the provider again if it is time.

        Raise UnauthorizedError if it has ended.
        """
        step, active = self._step(cookie)
        if step is _Next.WAIT:
            with span("turnstile.session.wait"):
                step, active = self._wait(cookie)
        if step is _Next.RENEW:
            with span("turnstile.session.renew"):
                return self._renew(cookie, active)
        return active

    def _step(self, cookie: str) -> tuple[_Next, ActiveSession]:
        found = self._look_up(cookie)
        if found is None:
            raise _ended()
        return found

    def _wait(self, cookie: str) -> tuple[_Next, ActiveSession]:
        """
        Wait until another request has renewed the session.
        """
        for _ in range(_WAITS):
            time.sleep(_WAIT_SECONDS)
            step, active = self._step(cookie)
            if step is not _Next.WAIT:
                return step, active
        raise _not_renewed()

    def peek(self, cookie: str) -> ActiveSession | None:
        """
        Return the session without counting it as a use.
        """
        with self._database() as database:
            row = database.get(BrowserSession, hash_token(cookie))
            if row is None or row.expires_at <= self._clock():
                return None
            return self._open(row)

    def end(self, cookie: str) -> SignedIn | None:
        """
        Delete the session. Return what it had, to sign out at the provider.
        """
        with self._database.begin() as database:
            row = self._locked(database, cookie)
            if row is None:
                return None
            active = self._open(row)
            database.delete(row)
        if active is None:
            return None
        _log.info("Signed out", extra={"user.id": active.user.id})
        return active.content

    def _look_up(self, cookie: str) -> tuple[_Next, ActiveSession] | None:
        """
        Return the session and what to do with it. Delete it if it has ended.
        """
        now = self._clock()
        with self._database.begin() as database:
            row = database.get(BrowserSession, hash_token(cookie))
            if row is not None and (
                min(row.renew_at, row.expires_at) <= now
                or self._later(row, now) is not None
            ):
                # Something will change. Only one request may take the
                # refresh token, and the user may be signing out just now.
                row = self._locked(database, cookie)
            if row is None:
                return None
            active = self._open(row)
            if row.expires_at <= now or active is None:
                database.delete(row)
                return None
            expires_at = self._later(row, now)
            if expires_at is not None:
                row.expires_at = expires_at
                active = replace(active, expires_at=expires_at)
            if row.renew_at > now:
                return _Next.USE, active
            if row.renewing_until is None or row.renewing_until <= now:
                row.renewing_until = now + _LEASE
                return _Next.RENEW, active
            valid = self._valid(active.content)
            return (_Next.USE if valid else _Next.WAIT), active

    def _later(self, row: BrowserSession, now: datetime) -> datetime | None:
        """
        Return the new end of a session that is in use, if it is worth noting.
        """
        expires_at = min(now + self._lifetimes.idle, row.ends_at)
        return expires_at if expires_at - row.expires_at >= _USE else None

    def _renew(self, cookie: str, active: ActiveSession) -> ActiveSession:
        """
        Get new tokens and store them. End the session if there are none.
        """
        try:
            content = self._refreshed(active)
        except UnavailableError:
            with self._database.begin() as database:
                row = self._locked(database, cookie)
                if row is not None:
                    row.renewing_until = None
            if self._valid(active.content):
                return active
            raise
        with self._database.begin() as database:
            row = self._locked(database, cookie)
            if row is not None and content is not None:
                row.content = self._seal(content)
                row.renew_at = _renew_at(content, self._clock())
                row.renewing_until = None
                remember(database, content.claims, self._names, self._clock())
                user = self._names.user(content.claims, row.account_id)
                if not self._names.admits(user):
                    database.delete(row)
                    row = None
            elif row is not None:
                database.delete(row)
        if row is not None and content is not None:
            if not self._valid(content):
                raise _not_renewed()
            return replace(active, user=user, content=content)
        if content is not None:
            # The user has signed out in the meantime, or may no longer use
            # the application.
            self._provider.revoke(content.refresh_token)
        else:
            _log.info(
                "Session ended by the provider",
                extra={"user.id": active.user.id},
            )
        raise _ended()

    def _refreshed(self, active: ActiveSession) -> SignedIn | None:
        """
        Return what the provider says now, or None if the session has to end.
        """
        old = active.content
        if not old.refresh_token:
            return None
        try:
            tokens = self._provider.refresh(old.refresh_token)
        except GrantRefusedError:
            return None
        # The old refresh token may be used up, so the new one is kept even if
        # the access token can't be checked at the moment.
        content = replace(
            old,
            refresh_token=tokens.refresh_token or old.refresh_token,
            id_token=tokens.id_token or old.id_token,
        )
        try:
            claims = self._provider.access_claims(tokens.access_token)
            if self._names.subject(claims) != self._names.subject(old.claims):
                return None
            claims = with_names(claims, old.claims)
        except UnavailableError, UnknownKeyError:
            return content
        except UnauthorizedError:
            return None
        return replace(content, claims=claims)

    def _valid(self, content: SignedIn) -> bool:
        return self._clock() < _expiry(content.claims)

    def _locked(self, database: Session, cookie: str) -> BrowserSession | None:
        return database.scalar(
            select(BrowserSession)
            .where(BrowserSession.id == hash_token(cookie))
            .with_for_update()
            .execution_options(populate_existing=True)
        )

    def _seal(self, content: SignedIn) -> str:
        return self._cipher.encrypt(
            json.dumps(
                {
                    "claims": dict(content.claims),
                    "refresh_token": content.refresh_token,
                    "id_token": content.id_token,
                }
            )
        )

    def _open(self, row: BrowserSession) -> ActiveSession | None:
        """
        Return the content, or None if a new key or setting ends the session.
        """
        try:
            content = SignedIn(**json.loads(self._cipher.decrypt(row.content)))
            user = self._names.user(content.claims, row.account_id)
        except UnreadableSecretError:
            _log.warning(
                "Stored session unreadable", extra={"user.id": row.account_id}
            )
            return None
        except UnauthorizedError:
            return None
        if not self._names.admits(user):
            return None
        return ActiveSession(
            user=user, content=content, expires_at=row.expires_at
        )


def _expiry(claims: Mapping[str, Any]) -> datetime:
    return datetime.fromtimestamp(float(claims["exp"]), UTC)


def _renew_at(content: SignedIn, now: datetime) -> datetime:
    """
    Return when to renew. Short-lived tokens are used for half their time.
    """
    expiry = _expiry(content.claims)
    if not content.refresh_token:
        return expiry
    return max(expiry - _MARGIN, now + (expiry - now) / 2)


def _not_renewed() -> UnavailableError:
    return UnavailableError("the session could not be renewed; try again later")


def _ended() -> UnauthorizedError:
    return UnauthorizedError("the session has ended; sign in again")
