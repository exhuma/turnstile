"""
Sign-in for a FastAPI application: its routes, and who sends a request.

``docs/sign-in.md`` describes it for applications and operators.
"""

import logging
import re
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from html import escape
from typing import Any

from fastapi import APIRouter, FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session, sessionmaker
from starlette.datastructures import URL

from turnstile._tracing import span
from turnstile.agents import PREFIX, AgentTokens, recognise
from turnstile.cipher import Cipher
from turnstile.claims import agent_name
from turnstile.clock import Clock, utc_now
from turnstile.errors import (
    ConflictError,
    CrossSiteError,
    ForbiddenError,
    InvalidError,
    NoAccessError,
    NotFoundError,
    TurnstileError,
    UnauthorizedError,
    UnavailableError,
)
from turnstile.flow import (
    TIME_LIMIT,
    SignInFailedError,
    SignInFlow,
    safe_return_to,
)
from turnstile.identity import FIXED_USER, Caller, Principal
from turnstile.provider import Provider, ProviderSettings
from turnstile.sessions import Lifetimes, Sessions

#: Another website can't send this header without permission.
CSRF_HEADER = "X-CSRF-Protection"

_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_PORTS = {"http": 80, "https": 443}
#: No cache may keep who is signed in, and no other website learns a code.
_PRIVATE = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
_CALLBACK = "turnstile_sign_in_callback"
_FIXED_USERS_AGENT = Caller(
    user=replace(FIXED_USER, is_admin=False), in_person=False
)

_log = logging.getLogger(__name__)


#: The first match counts, so a subclass comes before its base class.
_STATUS: tuple[tuple[type[TurnstileError], int, str], ...] = (
    (UnauthorizedError, 401, "unauthorized"),
    (CrossSiteError, 403, "cross_site"),
    (ForbiddenError, 403, "forbidden"),
    (NotFoundError, 404, "not_found"),
    (ConflictError, 409, "conflict"),
    (InvalidError, 422, "invalid"),
    (UnavailableError, 503, "unavailable"),
)


@dataclass(frozen=True, slots=True, kw_only=True)
class SignInSettings:
    """
    How people get into the application.

    Either *provider* is set, or *fixed_user* is true: then everybody is the
    same user, without any sign-in. That is only safe while the application
    and all who use it are on one machine, so it answers only under the names
    in *fixed_user_hosts*.

    *name* is a short name for the cookies, *title* is shown to people.
    An agent token rests after *absence* of its owner.

    Raise ValueError if the values contradict each other.
    """

    name: str
    title: str
    database: sessionmaker[Session]
    cipher: Cipher
    provider: ProviderSettings | None = None
    fixed_user: bool = False
    fixed_user_hosts: frozenset[str] = frozenset(
        {"localhost", "127.0.0.1", "::1"}
    )
    lifetimes: Lifetimes = field(default_factory=Lifetimes)
    absence: timedelta = timedelta(days=30)
    clock: Clock = utc_now

    def __post_init__(self) -> None:
        """
        Find mistakes in the configuration at the start.
        """
        if not re.fullmatch(r"[a-z][a-z0-9-]*", self.name):
            raise ValueError(f"{self.name!r} can't be part of a cookie's name")
        if self.fixed_user and self.provider is not None:
            raise ValueError(
                "choose either an identity provider or the fixed user, not both"
            )
        if not self.fixed_user and self.provider is None:
            raise ValueError(
                "nobody could sign in: configure an identity provider, or "
                "turn on the fixed user if only this machine uses the server"
            )


def add_error_handler(app: FastAPI) -> None:
    """
    Answer with the matching status code when the library raises an error.
    """

    def handle(_request: Request, error: Exception) -> JSONResponse:
        status, code = 500, "internal"
        for kind, status_, code_ in _STATUS:
            if isinstance(error, kind):
                status, code = status_, code_
                break
        headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
        return JSONResponse(
            {"code": code, "message": str(error)}, status, headers
        )

    app.add_exception_handler(TurnstileError, handle)


class _NewToken(BaseModel):
    name: str


class _Page(BaseModel):
    """
    What the web interface needs to know about the user.
    """

    signed_in: bool
    fixed_user: bool = False
    id: str = ""
    name: str = ""
    is_admin: bool = False
    expires_at: datetime | None = None


class SignIn:
    """
    The sign-in of an application. Create one when the application starts.

    :meth:`caller`, :meth:`person` and :meth:`identify` are dependencies for
    FastAPI. They may have to wait for the database or the provider: outside
    of FastAPI's dependencies, call them in a thread.
    """

    def __init__(self, settings: SignInSettings) -> None:
        """
        Prepare everything, without contacting the provider.
        """
        self._settings = settings
        self._session_cookie = f"__Host-{settings.name}-session"
        self._state_cookie = f"__Host-{settings.name}-sign-in"
        self._online: _Online | None = None
        if settings.provider is not None:
            self._online = _Online(settings, settings.provider)
        else:
            _log.warning(
                "Sign-in is off, so whoever reaches this server is its admin",
                extra={
                    "turnstile.fixed_user.hosts": sorted(
                        settings.fixed_user_hosts
                    )
                },
            )

    def identify(self, request: Request) -> Caller | None:
        """
        Return who sends the request, or None if it does not say.

        Raise UnauthorizedError if it says so with something invalid.
        """
        if self._online is None:
            return self._fixed_user(request)
        if "Authorization" in request.headers:
            return self.agent(_bearer(request))
        cookie = request.cookies.get(self._session_cookie)
        if cookie is None:
            return None
        if request.method not in _SAFE_METHODS:
            _check_same_site(request)
        active = self._online.sessions.authenticate(cookie)
        return Caller(
            user=active.user, in_person=True, claims=active.content.claims
        )

    def caller(self, request: Request) -> Caller:
        """
        Return who sends the request: a person or an agent.
        """
        found = self.identify(request)
        if found is None:
            raise UnauthorizedError("sign in first")
        return found

    def person(self, request: Request) -> Caller:
        """
        Return who sends the request, and refuse agents.

        Use it for everything that decides what others may do or see, such as
        members, settings, tokens and approvals.
        """
        found = self.caller(request)
        if not found.in_person:
            _refused(request, "agent on a route for people", found)
            raise ForbiddenError(
                "agents can't do this; use the web interface in a browser"
            )
        return found

    def agent(self, token: str) -> Caller:
        """
        Return whom a token acts for: an agent token, or one of the provider.

        Raise NoAccessError if its owner may not use the application.
        """
        if self._online is None:
            return _FIXED_USERS_AGENT
        provider, known = self._online.provider, {}
        try:
            if token.startswith(f"{PREFIX}_"):
                with self._settings.database() as database:
                    caller = self._tokens(database).authenticate(token)
            else:
                caller = self._by_provider(provider, token)
            known = caller.log_attributes
            provider.settings.claims.require_access(caller.user)
        except NoAccessError:
            _log.warning(
                "Token refused",
                extra={"turnstile.reason": "no required role", **known},
            )
            raise
        return caller

    def _by_provider(self, provider: Provider, token: str) -> Caller:
        """
        Return whom an access token of the provider acts for.
        """
        settings = self._settings
        claims = provider.bearer_claims(token)
        with settings.database.begin() as database:
            user = recognise(
                database, claims, provider.settings.claims, settings.clock()
            )
        return Caller(
            # Agents never act as an admin, whatever their owner is.
            user=replace(user, is_admin=False),
            in_person=False,
            agent=agent_name(claims),
            claims=claims,
        )

    def router(self) -> APIRouter:
        """
        Return the routes for the web interface.
        """
        router = APIRouter()
        router.add_api_route("/session", self._session, methods=["GET"])
        if self._online is None:
            return router
        router.add_api_route(
            "/login",
            self._login,
            methods=["GET"],
            response_class=RedirectResponse,
        )
        router.add_api_route(
            "/callback",
            self._callback,
            methods=["GET"],
            response_class=HTMLResponse,
            name=_CALLBACK,
        )
        router.add_api_route("/landing.js", _landing_script, methods=["GET"])
        router.add_api_route("/logout", self._logout, methods=["POST"])
        router.add_api_route("/tokens", self._list_tokens, methods=["GET"])
        router.add_api_route(
            "/tokens", self._create_token, methods=["POST"], status_code=201
        )
        router.add_api_route(
            "/tokens/{token_id}",
            self._delete_token,
            methods=["DELETE"],
            status_code=204,
        )
        return router

    def _fixed_user(self, request: Request) -> Caller:
        """
        Let everybody in, except other websites in the user's browser.
        """
        # A website can point its own name at this machine. Its requests then
        # count as the same site, but they still carry that name.
        if _host(request) not in self._settings.fixed_user_hosts:
            _refused(request, "unknown name of this server")
            raise ForbiddenError(
                "this server has no sign-in, so it does not answer under "
                "this address"
            )
        safe = request.method in _SAFE_METHODS
        if not safe and not _same_origin(request):
            raise _cross_site(request)
        if safe or request.headers.get(CSRF_HEADER) == "1":
            return Caller(user=FIXED_USER, in_person=True)
        return _FIXED_USERS_AGENT

    def _tokens(self, database: Session) -> AgentTokens:
        settings = self._settings
        return AgentTokens(database, settings.absence, settings.clock)

    def _session(self, request: Request, response: Response) -> _Page:
        """
        Tell whether somebody is signed in, and who.
        """
        response.headers.update(_PRIVATE)
        if self._online is None:
            return _page(self._fixed_user(request).user, fixed_user=True)
        cookie = request.cookies.get(self._session_cookie, "")
        active = self._online.sessions.peek(cookie)
        if active is None:
            return _Page(signed_in=False)
        return _page(active.user, expires_at=active.expires_at)

    def _login(self, request: Request, return_to: str = "/") -> Response:
        """
        Send the browser to the identity provider.
        """
        callback = request.url_for(_CALLBACK).path
        try:
            address, state = self._connected.flow.begin(
                return_to=safe_return_to(return_to),
                redirect_uri=f"{_origin(request.url)}{callback}",
            )
        except UnavailableError as error:
            return self._failure(error, 503)
        response = RedirectResponse(address, 302, _PRIVATE)
        # Not "strict": the browser comes back from another website.
        response.set_cookie(
            self._state_cookie,
            state,
            max_age=int(TIME_LIMIT.total_seconds()),
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    def _callback(
        self, request: Request, code: str = "", state: str = ""
    ) -> Response:
        """
        Take the browser back in from the identity provider.
        """
        response: Response
        try:
            with span("turnstile.sign_in.complete"):
                cookie, return_to = self._connected.flow.complete(
                    code=code,
                    state=state,
                    cookie=request.cookies.get(self._state_cookie, ""),
                )
        except SignInFailedError as error:
            reason = str(error.__cause__ or error) or "the code was refused"
            _log.warning("Sign-in failed", extra={"turnstile.reason": reason})
            response = self._failure(error, 400)
        except NoAccessError as error:
            _log.warning(
                "Sign-in failed",
                extra={"turnstile.reason": "no required role"},
            )
            response = self._failure(error, 403)
        except UnavailableError as error:
            response = self._failure(error, 503)
        else:
            response = self._landing(return_to)
            response.set_cookie(
                self._session_cookie,
                cookie,
                secure=True,
                httponly=True,
                samesite="strict",
            )
        response.delete_cookie(
            self._state_cookie, secure=True, httponly=True, samesite="lax"
        )
        return response

    def _logout(self, request: Request, response: Response) -> dict[str, Any]:
        """
        End the session. Return where to sign out at the provider, if at all.
        """
        _check_same_site(request)
        response.headers.update(_PRIVATE)
        response.delete_cookie(
            self._session_cookie, secure=True, httponly=True, samesite="strict"
        )
        online = self._connected
        ended = online.sessions.end(
            request.cookies.get(self._session_cookie, "")
        )
        if ended is None:
            return {"sign_out_url": None}
        if ended.refresh_token:
            online.provider.revoke(ended.refresh_token)
        return {
            "sign_out_url": online.provider.sign_out_url(
                id_token=ended.id_token, back_to=f"{_origin(request.url)}/"
            )
        }

    def _list_tokens(
        self, request: Request, response: Response, everyone: bool = False
    ) -> dict[str, Any]:
        """
        List the agent tokens of the user; for admins, those of everyone.
        """
        response.headers.update(_PRIVATE)
        user = self.person(request).user
        with self._settings.database() as database:
            found = self._tokens(database).visible(user, everyone=everyone)
        return {"tokens": found}

    def _create_token(
        self, request: Request, response: Response, body: _NewToken
    ) -> dict[str, Any]:
        """
        Create an agent token. This answer is the only one that contains it.
        """
        response.headers.update(_PRIVATE)
        caller = self.person(request)
        with self._settings.database.begin() as database:
            entry, token = self._tokens(database).create(caller.user, body.name)
            answer = {"id": entry.id, "name": entry.name, "token": token}
        _log.info(
            "Agent token created",
            extra={
                "turnstile.agent_token.id": str(answer["id"]),
                **caller.log_attributes,
            },
        )
        return answer

    def _delete_token(self, request: Request, token_id: uuid.UUID) -> None:
        """
        Delete an agent token.
        """
        user = self.person(request).user
        with self._settings.database.begin() as database:
            self._tokens(database).delete(user, token_id)
        _log.info(
            "Agent token deleted",
            extra={
                "turnstile.agent_token.id": str(token_id),
                "user.id": user.id,
            },
        )

    @property
    def _connected(self) -> _Online:
        if self._online is None:  # The routes don't exist then.
            raise RuntimeError("there is no identity provider")
        return self._online

    def _landing(self, return_to: str) -> Response:
        """
        Go on with a script instead of a redirect.

        After a redirect, the browser would hold back the strict cookie,
        because it still counts as coming from the provider.
        """
        target = escape(return_to)
        return _html(
            f"Signing in - {self._settings.title}",
            f'<p>Signed in. <a id="next" href="{target}">Continue</a></p>'
            '<script src="landing.js"></script>',
        )

    def _failure(self, error: TurnstileError, status: int) -> Response:
        title = self._settings.title
        return _html(
            f"Sign-in failed - {title}",
            f"<h1>Sign-in failed</h1><p>{escape(str(error))}</p>"
            f'<p><a href="/">Back to {escape(title)}</a></p>',
            status,
        )


class _Online:
    """
    What is only there with an identity provider.
    """

    def __init__(
        self, settings: SignInSettings, provider: ProviderSettings
    ) -> None:
        database, cipher = settings.database, settings.cipher
        self.provider = Provider(provider)
        self.sessions = Sessions(
            database, cipher, self.provider, settings.lifetimes, settings.clock
        )
        self.flow = SignInFlow(
            database, cipher, self.provider, self.sessions, settings.clock
        )


def _page(user: Principal, **more: Any) -> _Page:
    return _Page(
        signed_in=True,
        id=user.id,
        name=user.display_name,
        is_admin=user.is_admin,
        **more,
    )


def _landing_script() -> Response:
    """
    Serve the script as a file, since many pages forbid scripts within them.
    """
    return Response(
        'location.replace(document.getElementById("next").href);\n',
        media_type="text/javascript",
    )


def _html(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        f"<title>{escape(title)}</title></head><body>{body}</body></html>\n",
        status,
        _PRIVATE,
    )


def _bearer(request: Request) -> str:
    scheme, _, token = request.headers["Authorization"].partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise UnauthorizedError("a bearer token is needed")
    return token.strip()


def _refused(
    request: Request, reason: str, caller: Caller | None = None
) -> None:
    _log.warning(
        "Request refused",
        extra={
            "turnstile.reason": reason,
            "http.request.method": request.method,
            "url.path": request.url.path[:200],
            **(caller.log_attributes if caller else {}),
        },
    )


def _cross_site(request: Request) -> CrossSiteError:
    _refused(request, "possibly from another website")
    return CrossSiteError(
        f"the request must come from this website and have the header "
        f"{CSRF_HEADER}: 1"
    )


def _check_same_site(request: Request) -> None:
    """
    Refuse a request that another website may have sent with the cookie.
    """
    if request.headers.get(CSRF_HEADER) != "1" or not _same_origin(request):
        raise _cross_site(request)


def _same_origin(request: Request) -> bool:
    claimed = request.headers.get("Origin")
    if claimed is None:
        return True
    try:
        return _origin(URL(claimed)) == _origin(request.url)
    except ValueError:
        return False


def _host(request: Request) -> str:
    """
    Return the name under which the browser reached the server.

    ``request.url`` is no help: it falls back to the server's own address if
    the header is broken.
    """
    host = request.headers.get("Host", "").lower()
    found = re.fullmatch(r"(?:\[([0-9a-f:.]+)\]|([a-z0-9._-]+))(?::\d+)?", host)
    return (found[1] or found[2]) if found else ""


def _origin(url: URL) -> str:
    """
    Return for example ``https://example.org``, without the usual port.
    """
    port = "" if url.port in {None, _PORTS.get(url.scheme)} else f":{url.port}"
    host = url.hostname or ""
    return f"{url.scheme}://{f'[{host}]' if ':' in host else host}{port}"
