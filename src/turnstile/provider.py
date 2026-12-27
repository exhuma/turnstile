"""
Talk to the identity provider, and check the tokens it issues.

The provider is first contacted when somebody needs it, so the application
starts without it. No message or log entry contains a token.
"""

import base64
import hmac
import logging
import math
import ssl
import threading
import time
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote, urlencode

import httpx
import jwt
from opentelemetry.trace import Span
from pydantic import BaseModel

from turnstile._tracing import span
from turnstile.claims import ClaimNames
from turnstile.errors import UnauthorizedError, UnavailableError
from turnstile.tls import trust

_TIMEOUT_SECONDS = 5.0
#: Keys are fetched again after this time, or earlier for an unknown one, but
#: then with a pause in between.
_KEYS_SECONDS = 3600
_PAUSE_SECONDS = 30
#: So long nobody asks again after a failure.
_RETRY_SECONDS = 5
#: No two clocks agree completely.
_TOLERANCE_SECONDS = 30
_ALGORITHMS = ["RS256", "ES256"]

_log = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class ProviderSettings:
    """
    An OpenID Connect provider, and this application as its client.

    Access tokens must be JWTs for *audience*. Without ``offline_access`` in
    *scope*, a session ends when its first access token does. *address* is only
    needed if the provider can't be reached at the address in *issuer*.

    Raise ValueError if a value is missing.
    """

    issuer: str
    audience: str
    client_id: str
    client_secret: str = field(repr=False)
    scope: str = "openid profile email offline_access"
    address: str = ""
    claims: ClaimNames = field(default_factory=ClaimNames)
    tls: ssl.SSLContext = field(default_factory=trust, repr=False)

    def __post_init__(self) -> None:
        """
        Find missing values at the start.
        """
        for name in ("issuer", "audience", "client_id", "client_secret"):
            if not getattr(self, name):
                raise ValueError(f"the identity provider needs {name!r}")


class GrantRefusedError(Exception):
    """
    The provider does not accept a code or a refresh token.
    """


class UnknownKeyError(UnauthorizedError):
    """
    The keys of the provider that are known do not include that of a token.
    """


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenSet:
    """
    What the provider hands out.
    """

    access_token: str = field(repr=False)
    refresh_token: str = field(repr=False)
    id_token: str = field(repr=False)


class _Metadata(BaseModel):
    """
    What the provider says about itself, as far as it is needed here.
    """

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    revocation_endpoint: str | None = None
    end_session_endpoint: str | None = None
    token_endpoint_auth_methods_supported: list[str] = ["client_secret_basic"]


class _Tokens(BaseModel):
    access_token: str
    refresh_token: str | None = None
    id_token: str | None = None


class Provider:
    """
    The identity provider. Keep one for the life of the application.

    Every method raises UnavailableError if the provider does not answer.
    """

    def __init__(self, settings: ProviderSettings) -> None:
        """
        Remember the settings, without contacting the provider.
        """
        self.settings = settings
        self._lock = threading.Lock()
        self._known: tuple[_Metadata, jwt.PyJWKClient] | None = None
        self._keys: dict[str | None, jwt.PyJWK] = {}
        self._keys_fetched_at = -math.inf
        self._out_of_order_until = -math.inf

    def authorization_url(
        self, *, redirect_uri: str, state: str, nonce: str, challenge: str
    ) -> str:
        """
        Return where the browser goes to sign in.
        """
        return _with_query(
            self._metadata().authorization_endpoint,
            {
                "response_type": "code",
                "client_id": self.settings.client_id,
                "redirect_uri": redirect_uri,
                "scope": self.settings.scope,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )

    def exchange(
        self, *, code: str, verifier: str, redirect_uri: str
    ) -> TokenSet:
        """
        Return the tokens for a code. Raise GrantRefusedError if it is bad.
        """
        return self._grant(
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": redirect_uri,
            }
        )

    def refresh(self, refresh_token: str) -> TokenSet:
        """
        Return new tokens. Raise GrantRefusedError if the user has to sign in.
        """
        return self._grant(
            {"grant_type": "refresh_token", "refresh_token": refresh_token}
        )

    def revoke(self, refresh_token: str) -> None:
        """
        Make a refresh token useless, if the provider can do that.
        """
        try:
            address = self._metadata().revocation_endpoint
            if address is not None:
                self._post(
                    "revocation",
                    address,
                    {
                        "token": refresh_token,
                        "token_type_hint": "refresh_token",
                    },
                )
        except UnavailableError:
            _log.warning("Refresh token not revoked")

    def sign_out_url(self, *, id_token: str, back_to: str) -> str | None:
        """
        Return where the browser goes to sign out at the provider as well.
        """
        try:
            address = self._metadata().end_session_endpoint
        except UnavailableError:
            return None
        if address is None:
            return None
        parameters = {
            "client_id": self.settings.client_id,
            "post_logout_redirect_uri": back_to,
        }
        if id_token:
            parameters["id_token_hint"] = id_token
        return _with_query(address, parameters)

    def access_claims(self, token: str) -> dict[str, Any]:
        """
        Return the claims of an access token.

        Raise UnauthorizedError if it is not valid for this application.
        """
        return self._claims(token, self.settings.audience, [])

    def bearer_claims(self, token: str) -> dict[str, Any]:
        """
        Return the claims of an access token that somebody else has sent.

        Refuse an ID token: it is no secret, since it is part of the address
        for signing out.
        """
        claims = self.access_claims(token)
        # Where both kinds are for the same audience, these tell them apart.
        same = self.settings.audience == self.settings.client_id
        if claims.get("typ") == "ID" or (
            same and not claims.keys().isdisjoint({"nonce", "at_hash"})
        ):
            _refused("ID token")
            raise UnauthorizedError("an ID token can't be used here")
        return claims

    def identity_claims(self, token: str, nonce: str) -> dict[str, Any]:
        """
        Return the claims of an ID token for the sign-in with *nonce*.
        """
        client = self.settings.client_id
        claims = self._claims(token, client, ["nonce"])
        several = isinstance(claims["aud"], list) and len(claims["aud"]) > 1
        if several and claims.get("azp") != client:
            raise UnauthorizedError("the ID token is for another client")
        if not hmac.compare_digest(
            str(claims["nonce"]).encode(), nonce.encode()
        ):
            raise UnauthorizedError("the ID token is for another sign-in")
        return claims

    def _claims(
        self, token: str, audience: str, needed: list[str]
    ) -> dict[str, Any]:
        try:
            claims = jwt.decode(
                token,
                self._key(token),
                algorithms=_ALGORITHMS,
                audience=audience,
                issuer=self.settings.issuer,
                leeway=_TOLERANCE_SECONDS,
                options={"require": ["exp", "iss", "aud", "sub", *needed]},
            )
            datetime.fromtimestamp(claims["exp"], UTC)
            return claims
        except jwt.ExpiredSignatureError as error:
            # Agents learn by this that they need a new one.
            _log.debug("Token expired")
            raise UnauthorizedError("the token has expired") from error
        except (jwt.PyJWTError, OverflowError, ValueError, OSError) as error:
            _refused(type(error).__name__)
            raise UnauthorizedError("the token is not valid") from error

    def _key(self, token: str) -> jwt.PyJWK:
        """
        Return the key that signed the token, if the provider has it.
        """
        # First of all, so that nonsense never makes the provider busy.
        name = jwt.get_unverified_header(token).get("kid")
        known = self._keys.get(name)
        if known is not None and self._age_of_keys() < _KEYS_SECONDS:
            return known
        client = self._connect()[1]
        try:
            with self._asking():
                # Another request may have fetched them in the meantime.
                if self._age_of_keys() >= _PAUSE_SECONDS:
                    self._keys = _fetch_keys(client)
                    self._keys_fetched_at = time.monotonic()
        except UnavailableError:
            if known is None:
                raise
            return known
        if name not in self._keys:
            _refused("unknown key")
            raise UnknownKeyError("the token has an unknown signature")
        return self._keys[name]

    def _age_of_keys(self) -> float:
        return time.monotonic() - self._keys_fetched_at

    def _metadata(self) -> _Metadata:
        return self._connect()[0]

    def _connect(self) -> tuple[_Metadata, jwt.PyJWKClient]:
        """
        Return the provider's description and keys, fetched on first use.
        """
        if self._known is None:
            with self._asking():
                if self._known is None:
                    self._known = self._discover()
        return self._known

    @contextmanager
    def _asking(self) -> Iterator[None]:
        """
        Ask for descriptions and keys one after another.

        After a failure, nobody asks for a while. Otherwise everybody would
        wait for a provider that hangs, and no thread be left for others.
        """
        with self._lock:
            if time.monotonic() < self._out_of_order_until:
                raise _unavailable()
            try:
                yield
            except UnavailableError:
                self._out_of_order_until = time.monotonic() + _RETRY_SECONDS
                raise

    def _discover(self) -> tuple[_Metadata, jwt.PyJWKClient]:
        settings = self.settings
        base = (settings.address or settings.issuer).rstrip("/")
        address = f"{base}/.well-known/openid-configuration"
        try:
            with _request("discovery", address), self._http() as http:
                response = http.get(address).raise_for_status()
            metadata = _Metadata.model_validate_json(response.content)
        except (httpx.HTTPError, httpx.InvalidURL, ValueError) as error:
            raise _failed("discovery", address, error) from error
        # Under another address, a provider may give itself another name.
        if not settings.address and metadata.issuer != settings.issuer:
            _log.error(
                "Identity provider has another issuer than configured",
                extra={
                    "turnstile.provider.issuer": metadata.issuer,
                    "turnstile.provider.configured_issuer": settings.issuer,
                },
            )
            raise _unavailable()
        try:
            keys = jwt.PyJWKClient(
                metadata.jwks_uri,
                timeout=_TIMEOUT_SECONDS,
                ssl_context=settings.tls,
            )
        except jwt.PyJWKClientError as error:
            raise _failed("keys", metadata.jwks_uri, error) from error
        return metadata, keys

    def _grant(self, form: dict[str, str]) -> TokenSet:
        address = self._metadata().token_endpoint
        response = self._post("token", address, form)
        if response.status_code in {400, 401}:
            error = _error_code(response)
            if error == "invalid_grant":
                raise GrantRefusedError
            # Anything else is a mistake in the configuration, not the user's.
            _log.error(
                "Identity provider refused the client",
                extra={"turnstile.provider.error": error},
            )
            raise _unavailable()
        try:
            response.raise_for_status()
            found = _Tokens.model_validate_json(response.content)
        except (httpx.HTTPError, ValueError) as error:
            raise _failed("token", address, error) from error
        return TokenSet(
            access_token=found.access_token,
            refresh_token=found.refresh_token or "",
            id_token=found.id_token or "",
        )

    def _post(
        self, kind: str, address: str, form: dict[str, str]
    ) -> httpx.Response:
        """
        Send a form as the client that the provider knows.
        """
        client, secret = self.settings.client_id, self.settings.client_secret
        methods = self._metadata().token_endpoint_auth_methods_supported
        headers = {}
        if (
            "client_secret_post" in methods
            and "client_secret_basic" not in methods
        ):
            form = {**form, "client_id": client, "client_secret": secret}
        else:
            pair = f"{quote(client, safe='')}:{quote(secret, safe='')}"
            encoded = base64.b64encode(pair.encode()).decode()
            headers["Authorization"] = f"Basic {encoded}"
        try:
            with _request(kind, address) as request, self._http() as http:
                response = http.post(address, data=form, headers=headers)
                request.set_attribute(
                    "http.response.status_code", response.status_code
                )
                return response
        except (httpx.HTTPError, httpx.InvalidURL) as error:
            raise _failed(kind, address, error) from error

    def _http(self) -> httpx.Client:
        return httpx.Client(timeout=_TIMEOUT_SECONDS, verify=self.settings.tls)


def _fetch_keys(client: jwt.PyJWKClient) -> dict[str | None, jwt.PyJWK]:
    try:
        with _request("keys", client.uri):
            keys = client.get_signing_keys(refresh=True)
    except (jwt.PyJWTError, httpx.InvalidURL, ValueError) as error:
        raise _failed("keys", client.uri, error) from error
    return {key.key_id: key for key in keys}


def _request(kind: str, address: str) -> AbstractContextManager[Span]:
    """
    Return the span of a request. *kind* says what is asked for.
    """
    url = httpx.URL(address)
    return span(
        "turnstile.provider.request",
        {
            "turnstile.provider.request.kind": kind,
            "server.address": url.host,
            "server.port": url.port or (80 if url.scheme == "http" else 443),
        },
        client=True,
    )


def _failed(kind: str, address: str, error: Exception) -> UnavailableError:
    """
    Note the reason for operators. The user only learns that it failed.
    """
    extra: dict[str, str | int] = {
        "turnstile.provider.request.kind": kind,
        "url.full": address,
        "error.type": type(error).__name__,
    }
    if isinstance(error, httpx.HTTPStatusError):
        extra["http.response.status_code"] = error.response.status_code
    _log.warning("Identity provider request failed", extra=extra)
    return _unavailable()


def _refused(reason: str) -> None:
    _log.warning("Token refused", extra={"turnstile.reason": reason})


def _unavailable() -> UnavailableError:
    return UnavailableError(
        "the identity provider is not available; try again later"
    )


def _error_code(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return "unknown"
    error = body.get("error") if isinstance(body, Mapping) else None
    # It ends up in the log, so nothing but a code gets through.
    return error if isinstance(error, str) and error.isidentifier() else "none"


def _with_query(address: str, parameters: Mapping[str, str]) -> str:
    separator = "&" if "?" in address else "?"
    return f"{address}{separator}{urlencode(parameters)}"
