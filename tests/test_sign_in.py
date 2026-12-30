"""
Signing in to the made-up application, as a person and as an agent.
"""

import logging
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

import jwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import Engine, inspect, text
from sqlalchemy.orm import sessionmaker

from tests.conftest import FakeClock
from tests.fake_provider import (
    AUDIENCE,
    CLIENT,
    SECRET,
    FakeProvider,
    running,
)
from turnstile.cipher import Cipher
from turnstile.claims import ClaimNames
from turnstile.errors import UnauthorizedError
from turnstile.flow import safe_return_to
from turnstile.identity import Caller
from turnstile.provider import Provider, ProviderSettings, TokenSet
from turnstile.web import (
    CSRF_HEADER,
    SignIn,
    SignInSettings,
    add_error_handler,
)

SITE = "https://pantry.test"
FROM_PAGE = {CSRF_HEADER: "1", "Origin": SITE}


class Browser:
    """
    A browser on the made-up application.
    """

    def __init__(self, app: FastAPI, provider: FakeProvider) -> None:
        """
        Open the application, without signing in.
        """
        self.http = TestClient(app, base_url=SITE, follow_redirects=False)
        self.provider = provider

    def start(self, return_to: str = "/") -> dict[str, str]:
        """
        Go to the provider. Return the parameters of the way back.
        """
        sent = self.http.get("/auth/login", params={"return_to": return_to})
        assert sent.status_code == 302
        return self.provider.approve(sent.headers["location"])

    def sign_in(self) -> Any:
        """
        Sign in as the provider's present user.
        """
        back = self.http.get("/auth/callback", params=self.start())
        assert back.status_code == 200, back.text
        return back

    def manage(self, headers: dict[str, str] = FROM_PAGE) -> Any:
        """
        Do something that only people may do.
        """
        return self.http.post("/shelves", headers=headers)

    def new_token(self, name: str = "laptop") -> str:
        """
        Create an agent token.
        """
        made = self.http.post(
            "/auth/tokens", json={"name": name}, headers=FROM_PAGE
        )
        assert made.status_code == 201, made.text
        return str(made.json()["token"])


def _application(sign_in: SignIn) -> FastAPI:
    app = FastAPI()
    add_error_handler(app)
    app.include_router(sign_in.router(), prefix="/auth")

    def describe(caller: Caller) -> dict[str, Any]:
        return {
            "name": caller.user.display_name,
            "who": caller.log_attributes,
            "roles": sorted(caller.user.roles),
            "admin": caller.user.is_admin,
            "email": caller.user.email,
        }

    @app.api_route("/recipes", methods=["GET", "POST"])
    def recipes(
        caller: Annotated[Caller, Depends(sign_in.caller)],
    ) -> dict[str, Any]:
        return describe(caller)

    @app.post("/shelves")
    def shelves(
        caller: Annotated[Caller, Depends(sign_in.person)],
    ) -> dict[str, Any]:
        return describe(caller)

    @app.get("/menu")
    def menu(
        caller: Annotated[Caller | None, Depends(sign_in.identify)],
    ) -> bool:
        return caller is not None

    return app


@pytest.fixture
def clock() -> FakeClock:
    """
    Provide a clock that starts now, since the JWT library has the real time.
    """
    clock = FakeClock()
    clock.now = datetime.now(UTC)
    return clock


@pytest.fixture
def provider(clock: FakeClock) -> Iterator[FakeProvider]:
    """
    Provide a running identity provider.
    """
    with running(clock) as provider:
        yield provider


@pytest.fixture
def required_roles() -> frozenset[str]:
    """
    Provide the roles needed to get in: none, unless a test says otherwise.
    """
    return frozenset()


@pytest.fixture
def app(
    engine: Engine,
    provider: FakeProvider,
    clock: FakeClock,
    required_roles: frozenset[str],
) -> FastAPI:
    """
    Provide the application, connected to the provider.
    """
    return _application(
        SignIn(
            SignInSettings(
                name="pantry",
                title="Pantry",
                database=sessionmaker(engine),
                cipher=Cipher(Cipher.new_key()),
                provider=ProviderSettings(
                    issuer=provider.issuer,
                    audience=AUDIENCE,
                    client_id=CLIENT,
                    client_secret=SECRET,
                    claims=ClaimNames(
                        roles=("realm.roles", r"https://pantry\.test/groups"),
                        admin_roles=frozenset({"chef"}),
                        required_roles=required_roles,
                    ),
                ),
                clock=clock,
            )
        )
    )


@pytest.fixture
def browser(app: FastAPI, provider: FakeProvider) -> Browser:
    """
    Provide a browser that is not signed in.
    """
    return Browser(app, provider)


def _call(app: FastAPI, token: str, path: str = "/recipes") -> Any:
    client = TestClient(app, base_url=SITE)
    return client.post(path, headers={"Authorization": f"Bearer {token}"})


def test_signing_in(browser: Browser, provider: FakeProvider) -> None:
    """
    Ensure the browser gets a safe cookie, and the application the user.
    """
    provider.profile |= {
        "realm": {"roles": ["cook"]},
        "https://pantry.test/groups": "chef",
    }
    provider.identity |= {"email": "ann@pantry.test", "email_verified": True}
    assert browser.http.get("/auth/session").json()["signed_in"] is False
    assert browser.http.get("/menu").json() is False
    assert browser.http.get("/recipes").status_code == 401

    back = browser.http.get("/auth/callback", params=browser.start("/a?b=<c>"))

    assert 'href="/a?b=&lt;c&gt;"' in back.text
    cookie = next(
        c
        for c in back.headers.get_list("set-cookie")
        if c.startswith("__Host-pantry-session=")
    )
    attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
    assert attributes == {"httponly", "path=/", "samesite=strict", "secure"}
    page = browser.http.get("/auth/session")
    assert page.headers["cache-control"] == "no-store"
    assert (page.json()["name"], page.json()["is_admin"]) == ("Ann", True)
    assert browser.http.get("/menu").json() is True
    assert browser.manage().json() == {
        "name": "Ann",
        "who": {"user.id": page.json()["id"]},
        "roles": ["chef", "cook"],
        "admin": True,
        "email": "ann@pantry.test",
    }


def test_unverified_address_is_not_passed_on(
    app: FastAPI, browser: Browser, provider: FakeProvider
) -> None:
    """
    Ensure nobody gets the rights of an address they only claim to have.
    """
    boss = {"email": "boss@pantry.test"}
    for access, identity in (
        ({}, {**boss, "email_verified": False}),
        (boss, {**boss, "email_verified": False}),
        ({**boss, "email_verified": "false"}, {}),
    ):
        provider.profile = {"sub": "id-ann", **access}
        provider.identity = identity
        browser.sign_in()
        assert browser.http.get("/recipes").json()["email"] == ""
    provider.profile = {"sub": "id-ann", **boss}
    agents = _call(app, provider.access_token()).json()
    assert agents["email"] == ""


def test_sign_in_works_once_and_in_one_browser(
    app: FastAPI, browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure a way back that was copied, repeated or left lying is refused.
    """
    way_back = browser.start()
    state_cookie = dict(browser.http.cookies)
    stranger = Browser(app, provider).http
    assert stranger.get("/auth/callback", params=way_back).status_code == 400, (
        "another browser"
    )
    assert (
        browser.http.get("/auth/callback", params=way_back).status_code == 200
    )
    for name, value in state_cookie.items():
        stranger.cookies.set(name, value)
    again = {**way_back, **provider.approve(_address(provider, way_back))}
    assert stranger.get("/auth/callback", params=again).status_code == 400, (
        "used twice"
    )
    late = Browser(app, provider)
    way_back = late.start()
    clock.advance(timedelta(minutes=11))
    assert (
        late.http.get("/auth/callback", params=way_back).status_code == 400
    ), "too late"
    assert late.http.get("/recipes").status_code == 401


def _address(provider: FakeProvider, way_back: dict[str, str]) -> str:
    """
    Return the address of a sign-in with the same state as before.
    """
    return (
        f"{provider.issuer}/authorize?client_id={CLIENT}"
        f"&state={way_back['state']}&code_challenge_method=S256"
    )


@pytest.mark.parametrize(
    "identity",
    [
        {"nonce": "other"},
        {"aud": "other-client"},
        {"aud": [CLIENT, "other-client"], "azp": "other-client"},
        {"sub": "id-ben"},
    ],
)
def test_foreign_id_token(
    browser: Browser, provider: FakeProvider, identity: dict[str, Any]
) -> None:
    """
    Ensure an ID token of another sign-in, client or user is refused.
    """
    provider.identity |= identity
    back = browser.http.get("/auth/callback", params=browser.start())
    assert back.status_code == 400
    assert browser.http.get("/recipes").status_code == 401


@pytest.mark.parametrize(
    ("path", "result"),
    [
        ("/shelves/a?b=c#d", "/shelves/a?b=c#d"),
        ("https://evil.test", "/"),
        ("//evil.test", "/"),
        ("/\\evil.test", "/"),
        ("/\t/evil.test", "/"),
        ("javascript:alert(1)", "/"),
    ],
)
def test_way_back_stays_on_the_website(path: str, result: str) -> None:
    """
    Ensure nobody can use the sign-in to send people to another website.
    """
    assert safe_return_to(path) == result


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Origin": SITE},
        {CSRF_HEADER: "1", "Origin": "https://evil.test"},
        {CSRF_HEADER: "1", "Origin": "http://pantry.test"},
        {CSRF_HEADER: "1", "Origin": "null"},
    ],
)
def test_requests_of_other_websites(
    browser: Browser, headers: dict[str, str]
) -> None:
    """
    Ensure the cookie alone changes nothing, not even the sign-in.
    """
    browser.sign_in()
    refused = browser.manage(headers)
    assert (refused.status_code, refused.json()["code"]) == (403, "cross_site")
    logout = browser.http.post("/auth/logout", headers=headers)
    assert logout.status_code == 403
    assert browser.manage().status_code == 200


def test_usual_port_is_the_same_website(browser: Browser) -> None:
    """
    Ensure a proxy may name the usual port, which browsers leave out.
    """
    browser.sign_in()
    named = {**FROM_PAGE, "Host": "pantry.test:443"}
    assert browser.manage(named).status_code == 200


def test_tokens_that_are_not_valid(
    app: FastAPI, provider: FakeProvider
) -> None:
    """
    Ensure only current tokens of the provider for this application count.
    """
    ahead = int(datetime.now(UTC).timestamp()) + 5
    assert _call(app, provider.access_token(iat=ahead)).status_code == 200
    good = provider.access_token()
    assert _call(app, good).status_code == 200
    head, body, signature = good.split(".")
    other_body = provider.access_token(sub="id-root").split(".")[1]
    claims = jwt.decode(good, options={"verify_signature": False})
    bad = {
        "expired": provider.access_token(exp=1),
        "audience": provider.access_token(aud="other"),
        "issuer": provider.access_token(iss="https://evil.test"),
        "changed": f"{head}.{other_body}.{signature}",
        "unsigned": jwt.encode(claims, "", "none", {"kid": "one"}),
        "shared key": jwt.encode(claims, "x" * 40, "HS256", {"kid": "one"}),
        "unknown key": provider.sign(claims, kid="two"),
        "no JWT": "abc",
        "ID token": provider.access_token(typ="ID"),
        "absurd date": provider.access_token(exp=10**18),
        "unknown agent token": "agent_abc",
    }
    assert {why: _call(app, t).status_code for why, t in bad.items()} == (
        dict.fromkeys(bad, 401)
    )


def test_session_is_renewed_once(
    browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure parallel requests share a renewal, which brings new roles.

    A second use of the same refresh token would end the session.
    """
    browser.sign_in()
    provider.profile["realm"] = {"roles": ["cook"]}
    clock.advance(timedelta(minutes=6))
    with ThreadPoolExecutor(4) as pool:
        answers = list(
            pool.map(lambda _: browser.http.get("/recipes"), range(4))
        )
    assert [answer.json()["roles"] for answer in answers] == [["cook"]] * 4
    assert provider.refreshes == 1
    assert answers[0].json()["name"] == "Ann"


def test_short_lived_tokens_are_used(
    browser: Browser, provider: FakeProvider
) -> None:
    """
    Ensure a provider with short-lived tokens is not asked every time.
    """
    provider.lifetime = 50
    browser.sign_in()
    assert browser.http.get("/recipes").status_code == 200
    assert provider.refreshes == 0


def test_provider_ends_the_session(
    browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure somebody whom the provider no longer knows is signed out.
    """
    browser.sign_in()
    provider.end_all_sessions()
    clock.advance(timedelta(minutes=6))
    assert browser.http.get("/recipes").status_code == 401
    assert browser.http.get("/auth/session").json()["signed_in"] is False


def test_session_never_changes_its_user(
    browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure the session ends if the provider renews it for somebody else.
    """
    browser.sign_in()
    provider.profile = {"sub": "id-ben"}
    clock.advance(timedelta(minutes=6))
    for _ in range(2):
        assert browser.http.get("/recipes").status_code == 401


@pytest.mark.parametrize("broken", ["/token", "/jwks"])
def test_provider_out_of_order(
    app: FastAPI,
    browser: Browser,
    provider: FakeProvider,
    clock: FakeClock,
    broken: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Ensure an outage answers 503 and signs nobody out.
    """
    monkeypatch.setattr("turnstile.provider._RETRY_SECONDS", 0)
    way_back = browser.start()
    provider.broken = {broken}
    failed = browser.http.get("/auth/callback", params=way_back)
    assert failed.status_code == 503
    if broken == "/jwks":
        answer = _call(app, provider.access_token())
        assert (answer.status_code, answer.json()["code"]) == (
            503,
            "unavailable",
        )

    provider.broken = set()
    browser.sign_in()
    provider.broken = {"/token"}
    clock.advance(timedelta(minutes=4, seconds=30))
    assert browser.http.get("/recipes").status_code == 200, "still valid"
    clock.advance(timedelta(minutes=2))
    assert browser.http.get("/recipes").status_code == 503
    provider.broken = set()
    assert browser.http.get("/recipes").status_code == 200


def test_new_key_while_the_keys_are_out_of_order(
    browser: Browser,
    provider: FakeProvider,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Ensure a renewal whose token can't be checked yet doesn't lose the session.

    The provider accepts each refresh token once, so the new one must be kept.
    """
    browser.sign_in()
    provider.change_key()
    clock.advance(timedelta(minutes=6))
    assert browser.http.get("/recipes").status_code == 503, "just fetched"
    monkeypatch.setattr("turnstile.provider._PAUSE_SECONDS", 0)
    monkeypatch.setattr("turnstile.provider._RETRY_SECONDS", 0)
    provider.broken = {"/jwks"}
    assert browser.http.get("/recipes").status_code == 503
    provider.broken = set()
    assert browser.http.get("/recipes").status_code == 200
    assert provider.refreshes == 3


def test_provider_that_hangs(
    app: FastAPI, browser: Browser, provider: FakeProvider
) -> None:
    """
    Ensure strangers can't make everybody wait for the provider.
    """
    token = provider.access_token()
    assert _call(app, "nonsense").status_code == 401
    assert provider.asked == []
    provider.broken = {"/.well-known/openid-configuration"}
    assert [_call(app, token).status_code for _ in range(5)] == [503] * 5
    assert len(provider.asked) == 1


def test_provider_without_refresh_tokens(
    browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure the session lasts as long as the access token.
    """
    provider.gives_refresh_tokens = False
    browser.sign_in()
    clock.advance(timedelta(minutes=4, seconds=50))
    assert browser.http.get("/recipes").status_code == 200
    clock.advance(timedelta(seconds=20))
    assert browser.http.get("/recipes").status_code == 401


def test_provider_not_reachable_at_the_start(
    app: FastAPI, provider: FakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Ensure the application recovers when the provider starts after it.
    """
    monkeypatch.setattr("turnstile.provider._RETRY_SECONDS", 0.05)
    provider.broken = {"/.well-known/openid-configuration"}
    client = TestClient(app, base_url=SITE, follow_redirects=False)
    assert client.get("/auth/login").status_code == 503
    assert _call(app, provider.access_token()).status_code == 503
    provider.broken = set()
    time.sleep(0.1)
    assert client.get("/auth/login").status_code == 302


def test_sessions_end(
    browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure a session ends after a pause, and after a day of use.
    """
    provider.lifetime = 7 * 24 * 3600
    browser.sign_in()
    clock.advance(timedelta(hours=9))
    assert browser.http.get("/recipes").status_code == 401
    browser.sign_in()
    for _ in range(3):
        clock.advance(timedelta(hours=7))
        assert browser.http.get("/recipes").status_code == 200
    clock.advance(timedelta(hours=4))
    assert browser.http.get("/recipes").status_code == 401


def test_signing_out(browser: Browser, provider: FakeProvider) -> None:
    """
    Ensure the cookie is useless afterwards, here and at the provider.
    """
    browser.sign_in()
    cookies = dict(browser.http.cookies)
    answer = browser.http.post("/auth/logout", headers=FROM_PAGE).json()
    assert answer["sign_out_url"].startswith(f"{provider.issuer}/logout?")
    assert not dict(browser.http.cookies)
    assert len(provider.revoked) == 1
    for name, value in cookies.items():
        browser.http.cookies.set(name, value)
    assert browser.http.get("/recipes").status_code == 401


def test_database_has_no_usable_secret(
    browser: Browser, engine: Engine
) -> None:
    """
    Ensure a stolen database lets nobody in.
    """
    browser.start()
    pending = dict(browser.http.cookies).values()
    browser.sign_in()
    token = browser.new_token()
    with engine.connect() as connection:
        stored = "".join(
            str(connection.execute(text(f"SELECT * FROM {t}")).all())  # noqa: S608
            for t in inspect(engine).get_table_names()
        )
    assert "id-ann" in stored
    secrets = [*pending, *dict(browser.http.cookies).values(), token]
    assert [s for s in secrets if s in stored] == []
    assert "claims" not in stored


def test_agent_acts_for_its_owner(
    app: FastAPI, browser: Browser, provider: FakeProvider
) -> None:
    """
    Ensure an agent has its owner's roles, is named, and can't manage.
    """
    provider.profile["realm"] = {"roles": ["chef"]}
    browser.sign_in()
    token = browser.new_token("claude\n rc")
    ann = browser.http.get("/auth/session").json()["id"]
    for used, agent in (
        (token, "claude rc"),
        (provider.access_token(azp="editor"), "editor"),
    ):
        assert _call(app, used).json() == {
            "name": "Ann",
            "who": {"user.id": ann, "turnstile.agent.name": agent},
            "roles": ["chef"],
            "admin": False,
            "email": "",
        }
        assert _call(app, used, "/shelves").status_code == 403
        # The cookie of the browser doesn't help an agent either.
        mixed = {**FROM_PAGE, "Authorization": f"Bearer {used}"}
        assert browser.manage(mixed).status_code == 403
        more = browser.http.post(
            "/auth/tokens", json={"name": "more"}, headers=mixed
        )
        assert more.status_code == 403
    # The access token had no name, and must not wipe out the known one.
    assert _call(app, token).json()["name"] == "Ann"


_ONLY_COOKS = pytest.mark.parametrize(
    "required_roles", [frozenset({"cook", "waiter"})]
)


@_ONLY_COOKS
@pytest.mark.parametrize(
    ("role", "status"), [("cook", 200), ("chef", 200), ("guest", 403)]
)
def test_only_people_with_a_required_role_get_in(
    app: FastAPI,
    browser: Browser,
    provider: FakeProvider,
    engine: Engine,
    role: str,
    status: int,
) -> None:
    """
    Ensure others get neither a session nor an account, nor do their agents.
    """
    provider.profile["realm"] = {"roles": [role]}
    back = browser.http.get("/auth/callback", params=browser.start())
    assert back.status_code == status, back.text
    with engine.connect() as connection:
        accounts = connection.execute(
            text("SELECT count(*) FROM turnstile_account")
        ).scalar_one()
    answer = _call(app, provider.access_token())
    assert answer.status_code == status, "an access token of the provider"
    page = browser.http.get("/auth/session").json()
    if status == 200:
        assert (page["signed_in"], accounts) == (True, 1)
        return
    assert "ask the people who run it" in back.text
    assert (page["signed_in"], accounts) == (False, 0)
    assert answer.json()["code"] == "forbidden"
    assert len(provider.revoked) == 1


@_ONLY_COOKS
def test_losing_the_required_role(
    app: FastAPI, browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure the session ends with the next renewal, and the agents stop too.
    """
    provider.profile["realm"] = {"roles": ["cook"]}
    browser.sign_in()
    token = browser.new_token()
    assert _call(app, token).status_code == 200

    provider.profile["realm"] = {"roles": []}
    clock.advance(timedelta(minutes=6))
    assert browser.http.get("/recipes").status_code == 401
    assert browser.http.get("/auth/session").json()["signed_in"] is False
    assert len(provider.revoked) == 1
    assert _call(app, token).status_code == 403

    provider.profile["realm"] = {"roles": ["cook"]}
    browser.sign_in()
    assert _call(app, token).status_code == 200
    provider.profile["realm"] = {"roles": []}
    back = browser.http.get("/auth/callback", params=browser.start())
    assert back.status_code == 403
    assert _call(app, token).status_code == 403, "after a refused sign-in"


def test_required_role_counts_for_open_sessions(
    browser: Browser, provider: FakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    Ensure an operator who starts to ask for a role need not end sessions.
    """
    provider.profile["realm"] = {"roles": ["guest"]}
    browser.sign_in()
    assert browser.http.get("/recipes").status_code == 200
    # The same as a restart with another setting: the names are frozen.
    monkeypatch.setattr(ClaimNames, "admits", lambda *_: False)
    assert browser.http.get("/recipes").status_code == 401


@pytest.mark.parametrize(
    ("name", "status"),
    [("x" * 200, 201), ("x" * 201, 422), (" ", 422), ("a\0b", 422)],
)
def test_names_of_agent_tokens(
    browser: Browser, name: str, status: int
) -> None:
    """
    Ensure a name that can't be stored or logged is refused.
    """
    browser.sign_in()
    made = browser.http.post(
        "/auth/tokens", json={"name": name}, headers=FROM_PAGE
    )
    assert made.status_code == status


def test_agent_tokens_are_managed_by_owner_and_admin(
    app: FastAPI, browser: Browser, provider: FakeProvider
) -> None:
    """
    Ensure others neither see nor delete a token, but admins do both.
    """
    browser.sign_in()
    token = browser.new_token()
    again = browser.http.post(
        "/auth/tokens", json={"name": "laptop"}, headers=FROM_PAGE
    )
    assert again.status_code == 409
    [mine] = browser.http.get("/auth/tokens").json()["tokens"]
    assert (mine["name"], mine["owner_name"]) == ("laptop", "Ann")
    assert token not in str(mine)

    provider.identity["name"] = "Ben"
    address = f"/auth/tokens/{mine['id']}"
    everyone = "/auth/tokens?everyone=true"
    provider.profile = {"sub": "id-ben"}
    ben = Browser(app, provider)
    ben.sign_in()
    assert ben.http.get("/auth/tokens").json() == {"tokens": []}
    assert ben.http.get(everyone).status_code == 403
    assert ben.http.delete(address, headers=FROM_PAGE).status_code == 404
    assert _call(app, token).status_code == 200

    provider.profile["realm"] = {"roles": ["chef"]}
    ben.sign_in()
    assert ben.http.get(everyone).json() == {"tokens": [mine]}
    assert ben.http.delete(address, headers=FROM_PAGE).status_code == 204
    assert _call(app, token).status_code == 401


def test_agent_token_follows_its_owner(
    app: FastAPI, browser: Browser, provider: FakeProvider, clock: FakeClock
) -> None:
    """
    Ensure it loses lost roles, and rests while the owner stays away.
    """
    provider.profile["realm"] = {"roles": ["cook"]}
    old = provider.access_token(iat=1_700_000_000, exp=4_000_000_000)
    browser.sign_in()
    token = browser.new_token()
    assert _call(app, token).json()["roles"] == ["cook"]

    provider.profile["realm"] = {"roles": []}
    browser.sign_in()
    assert _call(app, old).json()["roles"] == ["cook"]
    assert _call(app, token).json()["roles"] == [], "an old token came back"

    clock.advance(timedelta(days=31))
    resting = _call(app, token)
    assert resting.status_code == 401
    assert "30 days" in resting.json()["message"]
    browser.sign_in()
    assert _call(app, token).status_code == 200


def _local(engine: Engine, **settings: Any) -> SignIn:
    return SignIn(
        SignInSettings(
            name="pantry",
            title="Pantry",
            database=sessionmaker(engine),
            cipher=Cipher(Cipher.new_key()),
            **settings,
        )
    )


def test_fixed_user(engine: Engine, caplog: pytest.LogCaptureFixture) -> None:
    """
    Ensure everybody on this machine is the same user, and only they.
    """
    with caplog.at_level(logging.WARNING):
        app = _application(_local(engine, fixed_user=True))
    assert "Sign-in is off" in caplog.text

    client = TestClient(app, base_url="http://localhost:8000")
    page = client.get("/auth/session").json()
    assert (page["fixed_user"], page["id"]) == (True, "turnstile:fixed-user")
    from_page = {CSRF_HEADER: "1", "Origin": "http://localhost:8000"}
    assert client.post("/shelves", headers=from_page).json()["admin"] is True
    # An agent sends neither header. It may work, but not manage.
    assert client.post("/recipes").json()["admin"] is False
    assert client.post("/shelves").status_code == 403

    foreign = {"Origin": "https://evil.test"}
    assert client.post("/recipes", headers=foreign).status_code == 403
    for path in ("/recipes", "/auth/session"):
        for host in ("evil.test:8000", "a`b.evil.test", "localhost@evil.test"):
            renamed = client.get(path, headers={"Host": host})
            assert renamed.status_code == 403, "a website with this address"


def test_settings_that_contradict_each_other(engine: Engine) -> None:
    """
    Ensure the application doesn't start without a clear choice of sign-in.
    """
    values: dict[str, Any] = dict.fromkeys(
        ("issuer", "audience", "client_id", "client_secret"), "x"
    )
    provider = ProviderSettings(**values)
    with pytest.raises(ValueError, match="not both"):
        _local(engine, fixed_user=True, provider=provider)
    with pytest.raises(ValueError, match="nobody could sign in"):
        _local(engine)
    with pytest.raises(ValueError, match="client_secret"):
        ProviderSettings(**{**values, "client_secret": ""})
    with pytest.raises(ValueError, match="empty key"):
        ClaimNames(roles=("realm..roles",))


def test_user_without_a_usable_id() -> None:
    """
    Ensure an id that can't be stored or shown is refused.
    """
    for subject in ("", "a\nb", "x" * 256, 7):
        with pytest.raises(UnauthorizedError):
            ClaimNames().subject({"sub": subject})


def test_signing_out_during_another_request(
    app: FastAPI,
    browser: Browser,
    provider: FakeProvider,
    clock: FakeClock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Ensure the other request is refused, and no usable token is left over.
    """
    browser.sign_in()
    other = Browser(app, provider).http
    other.cookies.update(browser.http.cookies)
    refresh = Provider.refresh

    def sign_out_meanwhile(self: Provider, token: str) -> TokenSet:
        tokens = refresh(self, token)
        left = other.post("/auth/logout", headers=FROM_PAGE)
        assert left.status_code == 200
        return tokens

    monkeypatch.setattr(Provider, "refresh", sign_out_meanwhile)
    clock.advance(timedelta(minutes=6))
    assert browser.http.get("/recipes").status_code == 401
    assert len(provider.revoked) == 2, "the old and the new refresh token"


def test_id_token_where_all_tokens_are_for_the_client(
    provider: FakeProvider,
) -> None:
    """
    Ensure an ID token opens nothing, even if its audience fits.
    """
    same = Provider(
        ProviderSettings(
            issuer=provider.issuer,
            audience=CLIENT,
            client_id=CLIENT,
            client_secret=SECRET,
        )
    )
    same.bearer_claims(provider.access_token(aud=CLIENT))
    with pytest.raises(UnauthorizedError, match="ID token"):
        same.bearer_claims(provider.access_token(aud=CLIENT, nonce="n"))
