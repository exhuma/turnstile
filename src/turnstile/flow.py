"""
Sign in with an authorization code, PKCE, a state and a nonce.
"""

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session, sessionmaker

from turnstile.cipher import Cipher, UnreadableSecretError
from turnstile.claims import with_names
from turnstile.clock import Clock, utc_now
from turnstile.errors import NoAccessError, TurnstileError, UnauthorizedError
from turnstile.models import StartedSignIn
from turnstile.provider import GrantRefusedError, Provider
from turnstile.sessions import Sessions, SignedIn
from turnstile.tokens import hash_token

#: So long a sign-in may take.
TIME_LIMIT = timedelta(minutes=10)


class SignInFailedError(TurnstileError):
    """
    A sign-in can't be completed. The user has to start again.
    """


@dataclass(frozen=True, slots=True, kw_only=True)
class _Started:
    verifier: str
    nonce: str
    return_to: str
    redirect_uri: str


class SignInFlow:
    """
    Send the browser to the provider, and take it back in.

    Like :class:`Sessions`, it works in transactions of its own: a state is
    used up even if the rest fails.
    """

    def __init__(
        self,
        database: sessionmaker[Session],
        cipher: Cipher,
        provider: Provider,
        sessions: Sessions,
        clock: Clock = utc_now,
    ) -> None:
        """
        Remember what is needed.
        """
        self._database = database
        self._cipher = cipher
        self._provider = provider
        self._sessions = sessions
        self._clock = clock

    def begin(self, *, return_to: str, redirect_uri: str) -> tuple[str, str]:
        """
        Return the address at the provider, and the state for the cookie.
        """
        state = secrets.token_urlsafe(32)
        started = _Started(
            verifier=secrets.token_urlsafe(64),
            nonce=secrets.token_urlsafe(32),
            return_to=return_to,
            redirect_uri=redirect_uri,
        )
        digest = hashlib.sha256(started.verifier.encode()).digest()
        address = self._provider.authorization_url(
            redirect_uri=redirect_uri,
            state=state,
            nonce=started.nonce,
            challenge=base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        )
        content = {
            "verifier": started.verifier,
            "nonce": started.nonce,
            "return_to": started.return_to,
            "redirect_uri": started.redirect_uri,
        }
        now = self._clock()
        with self._database.begin() as database:
            database.execute(
                delete(StartedSignIn).where(StartedSignIn.expires_at <= now)
            )
            database.add(
                StartedSignIn(
                    id=hash_token(state),
                    content=self._cipher.encrypt(json.dumps(content)),
                    expires_at=now + TIME_LIMIT,
                )
            )
        return address, state

    def complete(
        self, *, code: str, state: str, cookie: str
    ) -> tuple[str, str]:
        """
        Return the cookie of the new session, and where to go on.

        *cookie* is the state that the browser got at the start. Raise
        SignInFailedError if anything does not fit, and NoAccessError if the
        user may not use the application.
        """
        if not state or not hmac.compare_digest(
            state.encode(), cookie.encode()
        ):
            raise SignInFailedError(
                "this sign-in was not started in this browser; start again"
            )
        started = self._take(state)
        if not code:
            raise SignInFailedError(
                "the identity provider did not let you in; start again"
            )
        try:
            content = self._exchange(code, started)
            try:
                return self._sessions.start(content), started.return_to
            except NoAccessError:
                if content.refresh_token:
                    self._provider.revoke(content.refresh_token)
                raise
        except (GrantRefusedError, UnauthorizedError) as error:
            raise SignInFailedError(
                "the sign-in could not be completed; start again"
            ) from error

    def _take(self, state: str) -> _Started:
        """
        Return the started sign-in and delete it, so that it works only once.
        """
        with self._database.begin() as database:
            content = database.scalar(
                delete(StartedSignIn)
                .where(
                    StartedSignIn.id == hash_token(state),
                    StartedSignIn.expires_at > self._clock(),
                )
                .returning(StartedSignIn.content)
            )
        try:
            if content is not None:
                return _Started(**json.loads(self._cipher.decrypt(content)))
        except UnreadableSecretError:
            pass  # The key has changed since the start.
        raise SignInFailedError(
            "this sign-in has expired or was already used; start again"
        )

    def _exchange(self, code: str, started: _Started) -> SignedIn:
        tokens = self._provider.exchange(
            code=code,
            verifier=started.verifier,
            redirect_uri=started.redirect_uri,
        )
        identity = self._provider.identity_claims(
            tokens.id_token, started.nonce
        )
        claims = self._provider.access_claims(tokens.access_token)
        if identity["sub"] != claims["sub"]:
            raise UnauthorizedError("the tokens are for different users")
        return SignedIn(
            claims=with_names(claims, identity),
            refresh_token=tokens.refresh_token,
            id_token=tokens.id_token,
        )


def safe_return_to(path: str) -> str:
    """
    Return *path* if it stays on this website, otherwise the start page.
    """
    if (
        path.startswith("/")
        and not path.startswith("//")
        and "\\" not in path
        and path.isprintable()
        and len(path) <= 500
    ):
        return path
    return "/"
