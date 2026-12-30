"""
The logs and spans that ``docs/observability.md`` promises.
"""

import logging
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
    InMemorySpanExporter,
)
from opentelemetry.trace import SpanKind, StatusCode
from sqlalchemy import Engine, update

from tests.conftest import FakeClock
from tests.fake_provider import FakeProvider
from tests.test_sign_in import (  # the fixtures as well
    FROM_PAGE,
    SITE,
    Browser,
    _call,
    app,
    browser,
    clock,
    provider,
    required_roles,
)
from turnstile.cipher import Cipher
from turnstile.models import BrowserSession
from turnstile.provider import Provider, TokenSet

__all__ = ["app", "browser", "clock", "provider", "required_roles"]  # fixtures

_STANDARD = vars(logging.makeLogRecord({})).keys() | {"message", "asctime"}


def _events(log: pytest.LogCaptureFixture) -> list[tuple[str, str, Any]]:
    """
    Return level, message and attributes of what the library has logged.
    """
    found = [
        (
            record.levelname,
            record.getMessage(),
            {k: v for k, v in vars(record).items() if k not in _STANDARD},
        )
        for record in log.records
        if record.name.startswith("turnstile.")
    ]
    log.clear()
    return found


def _ours(spans: InMemorySpanExporter) -> list[ReadableSpan]:
    """
    Return the spans of the library, without those of FastAPI.
    """
    return [
        span
        for span in spans.get_finished_spans()
        if span.instrumentation_scope is not None
        and span.instrumentation_scope.name == "turnstile"
    ]


def _kinds(spans: Sequence[ReadableSpan]) -> list[str]:
    return [
        str((span.attributes or {})["turnstile.provider.request.kind"])
        for span in spans
        if span.name == "turnstile.provider.request"
    ]


def test_logs_of_people_and_agents(
    app: FastAPI,
    browser: Browser,
    provider: FakeProvider,
    clock: FakeClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Ensure every event says who it was, without names, addresses or secrets.
    """
    caplog.set_level(logging.INFO)
    provider.identity |= {"email": "ann@pantry.test", "email_verified": True}
    browser.sign_in()
    ann = {"user.id": browser.http.get("/auth/session").json()["id"]}
    assert _events(caplog) == [
        ("INFO", "User created", ann),
        (
            "INFO",
            "Signed in",
            {**ann, "turnstile.provider.subject": "id-ann"},
        ),
    ]

    token = browser.new_token("laptop")
    [listed] = browser.http.get("/auth/tokens").json()["tokens"]
    this_token = {"turnstile.agent_token.id": listed["id"], **ann}
    assert _call(app, token, "/shelves").status_code == 403
    clock.advance(timedelta(days=31))
    assert _call(app, token).status_code == 401
    clock.advance(timedelta(days=-31))
    address = f"/auth/tokens/{listed['id']}"
    browser.http.delete(address, headers=FROM_PAGE)
    assert _call(app, token).status_code == 401
    laptop = {**ann, "turnstile.agent.name": "laptop"}
    assert _events(caplog) == [
        ("INFO", "Agent token created", this_token),
        (
            "WARNING",
            "Request refused",
            {
                "turnstile.reason": "agent on a route for people",
                "http.request.method": "POST",
                "url.path": "/shelves",
                **laptop,
            },
        ),
        (
            "WARNING",
            "Token refused",
            {"turnstile.reason": "owner absent", **laptop},
        ),
        ("INFO", "Agent token deleted", this_token),
        (
            "WARNING",
            "Token refused",
            {"turnstile.reason": "unknown agent token"},
        ),
    ]

    browser.http.post("/auth/logout", headers=FROM_PAGE)
    assert _events(caplog) == [("INFO", "Signed out", ann)]


def test_logs_of_refusals(
    app: FastAPI,
    browser: Browser,
    provider: FakeProvider,
    clock: FakeClock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Ensure an operator can see attempts to get in, and why they failed.
    """
    caplog.set_level(logging.INFO)
    browser.http.get("/auth/callback", params={"code": "x", "state": "y"})
    _call(app, provider.access_token(aud="other"))
    assert _events(caplog) == [
        (
            "WARNING",
            "Sign-in failed",
            {
                "turnstile.reason": "this sign-in was not started in this "
                "browser; start again"
            },
        ),
        (
            "WARNING",
            "Token refused",
            {"turnstile.reason": "InvalidAudienceError"},
        ),
    ]

    browser.sign_in()
    ann = {"user.id": browser.http.get("/auth/session").json()["id"]}
    caplog.clear()
    browser.manage({"Origin": "https://evil.test"})
    provider.end_all_sessions()
    clock.advance(timedelta(minutes=6))
    browser.http.get("/recipes")
    assert _events(caplog) == [
        (
            "WARNING",
            "Request refused",
            {
                "turnstile.reason": "possibly from another website",
                "http.request.method": "POST",
                "url.path": "/shelves",
            },
        ),
        ("INFO", "Session ended by the provider", ann),
    ]


@pytest.mark.parametrize("required_roles", [frozenset({"cook"})])
def test_logs_of_people_without_a_required_role(
    app: FastAPI,
    browser: Browser,
    provider: FakeProvider,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """
    Ensure an operator sees that the role is missing, and for which agent.
    """
    caplog.set_level(logging.INFO)
    reason = {"turnstile.reason": "no required role"}
    browser.http.get("/auth/callback", params=browser.start())
    _call(app, provider.access_token())
    assert _events(caplog) == [
        ("WARNING", "Sign-in failed", reason),
        ("WARNING", "Token refused", reason),
    ]

    provider.profile["realm"] = {"roles": ["cook"]}
    browser.sign_in()
    ann = {"user.id": browser.http.get("/auth/session").json()["id"]}
    token = browser.new_token("laptop")
    provider.profile["realm"] = {"roles": []}
    browser.http.get("/auth/callback", params=browser.start())
    caplog.clear()
    _call(app, token)
    laptop = {**reason, **ann, "turnstile.agent.name": "laptop"}
    assert _events(caplog) == [("WARNING", "Token refused", laptop)]


def test_provider_out_of_order_is_logged_once(
    app: FastAPI,
    provider: FakeProvider,
    caplog: pytest.LogCaptureFixture,
    spans: InMemorySpanExporter,
) -> None:
    """
    Ensure one record and one failed span say what does not work.
    """
    caplog.set_level(logging.INFO)
    path = "/.well-known/openid-configuration"
    provider.failing = {path}
    client = TestClient(app, base_url=SITE, follow_redirects=False)
    for _ in range(3):
        assert client.get("/auth/login").status_code == 503
    assert _events(caplog) == [
        (
            "WARNING",
            "Identity provider request failed",
            {
                "turnstile.provider.request.kind": "discovery",
                "url.full": provider.issuer + path,
                "error.type": "HTTPStatusError",
                "http.response.status_code": 500,
            },
        )
    ]
    [failed] = _ours(spans)
    assert failed.status.status_code is StatusCode.ERROR
    assert (failed.attributes or {})["error.type"] == "HTTPStatusError"
    assert failed.events == ()


def test_spans(
    browser: Browser,
    clock: FakeClock,
    spans: InMemorySpanExporter,
) -> None:
    """
    Ensure a trace shows where a sign-in and a renewal spend their time.
    """
    browser.sign_in()
    found = _ours(spans)
    assert _kinds(found) == ["discovery", "token", "keys"]
    [whole] = [s for s in found if s.name == "turnstile.sign_in.complete"]
    token = found[1]
    assert token.kind is SpanKind.CLIENT
    assert token.parent is not None and whole.context is not None
    assert token.parent.span_id == whole.context.span_id
    attributes = token.attributes or {}
    assert attributes["server.address"] == "127.0.0.1"
    assert attributes["http.response.status_code"] == 200

    spans.clear()
    clock.advance(timedelta(minutes=6))
    browser.http.get("/recipes")
    assert [span.name for span in _ours(spans)] == [
        "turnstile.provider.request",
        "turnstile.session.renew",
    ]


def test_waiting_for_another_request_has_a_span(
    browser: Browser,
    clock: FakeClock,
    spans: InMemorySpanExporter,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Ensure a slow request that waited for a renewal can be told apart.
    """
    browser.sign_in()
    clock.advance(timedelta(minutes=6))
    refresh = Provider.refresh
    with ThreadPoolExecutor(1) as pool:
        others = []

        def slowly(self: Provider, token: str) -> TokenSet:
            others.append(pool.submit(browser.http.get, "/recipes"))
            time.sleep(0.3)
            return refresh(self, token)

        monkeypatch.setattr(Provider, "refresh", slowly)
        spans.clear()
        assert browser.http.get("/recipes").status_code == 200
        assert others[0].result().status_code == 200
    names = [span.name for span in _ours(spans)]
    assert names.count("turnstile.session.renew") == 1
    assert names.count("turnstile.session.wait") == 1


def test_session_from_before_the_key_changed(
    browser: Browser, engine: Engine, caplog: pytest.LogCaptureFixture
) -> None:
    """
    Ensure an operator learns why people suddenly have to sign in again.
    """
    browser.sign_in()
    ann = {"user.id": browser.http.get("/auth/session").json()["id"]}
    other = Cipher(Cipher.new_key()).encrypt("{}")
    with engine.begin() as connection:
        connection.execute(update(BrowserSession).values(content=other))
    caplog.clear()
    assert browser.http.get("/recipes").status_code == 401
    assert _events(caplog) == [("WARNING", "Stored session unreadable", ann)]
