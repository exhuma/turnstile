"""
An identity provider for the tests, on a port of this machine.
"""

import base64
import hashlib
import json
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock, Thread
from typing import Any
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.conftest import FakeClock

CLIENT, SECRET, AUDIENCE = "pantry-web", "s3cret:/", "pantry"


class FakeProvider:
    """
    One user at a time signs in, without a password.

    *profile* is what the access token says about them, *identity* what only
    the ID token says. Access tokens are valid for *lifetime* seconds.
    """

    def __init__(self, issuer: str, clock: FakeClock) -> None:
        """
        Start with the user Ann.
        """
        self.issuer = issuer
        self.clock = clock
        self.key = rsa.generate_private_key(65537, 2048)
        self.profile: dict[str, Any] = {"sub": "id-ann"}
        self.identity: dict[str, Any] = {"name": "Ann"}
        self.lifetime = 300
        self.broken: set[str] = set()
        self.failing: set[str] = set()
        self.refreshes = 0
        self.revoked: list[str] = []
        self.asked: list[str] = []
        self.gives_refresh_tokens = True
        self._key_id = "one"
        self._codes: dict[str, dict[str, str]] = {}
        self._refresh_tokens: set[str] = set()
        self._lock = Lock()

    def sign(self, claims: dict[str, Any], **header: Any) -> str:
        """
        Return a token with exactly these claims.
        """
        return jwt.encode(
            claims, self.key, "RS256", headers={"kid": self._key_id, **header}
        )

    def change_key(self) -> None:
        """
        Sign with a new key from now on.
        """
        self.key = rsa.generate_private_key(65537, 2048)
        self._key_id = "new"

    def access_token(self, **changes: Any) -> str:
        """
        Return an access token of the present user, with some changes.
        """
        claims = {
            "iss": self.issuer,
            "aud": AUDIENCE,
            "iat": int(datetime.now(UTC).timestamp()),
            "exp": int(self.clock().timestamp()) + self.lifetime,
            "azp": CLIENT,
            **self.profile,
            **changes,
        }
        return self.sign(claims)

    def approve(self, address: str) -> dict[str, str]:
        """
        Let the user in. Return the parameters of the way back.
        """
        asked = {k: v[0] for k, v in parse_qs(urlsplit(address).query).items()}
        assert asked["client_id"] == CLIENT
        assert asked["code_challenge_method"] == "S256"
        code = secrets.token_urlsafe(8)
        self._codes[code] = asked
        return {"code": code, "state": asked["state"]}

    def end_all_sessions(self) -> None:
        """
        Accept no refresh token any more.
        """
        self._refresh_tokens.clear()

    def get(self, path: str) -> Any:
        """
        Answer a GET request.
        """
        if path == "/jwks":
            public = jwt.algorithms.RSAAlgorithm.to_jwk(
                self.key.public_key(), as_dict=True
            )
            return {"keys": [{**public, "kid": self._key_id, "use": "sig"}]}
        assert path == "/.well-known/openid-configuration"
        return {
            "issuer": self.issuer,
            "authorization_endpoint": f"{self.issuer}/authorize",
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "revocation_endpoint": f"{self.issuer}/revoke",
            "end_session_endpoint": f"{self.issuer}/logout",
        }

    def post(
        self, path: str, form: dict[str, str], authorization: str
    ) -> tuple[int, Any]:
        """
        Answer a POST request.
        """
        expected = base64.b64encode(b"pantry-web:s3cret%3A%2F").decode()
        if authorization != f"Basic {expected}":
            return 401, {"error": "invalid_client"}
        with self._lock:
            if path == "/revoke":
                self.revoked.append(form["token"])
                return 200, {}
            if form["grant_type"] == "refresh_token":
                if form["refresh_token"] not in self._refresh_tokens:
                    return 400, {"error": "invalid_grant"}
                self._refresh_tokens.remove(form["refresh_token"])
                self.refreshes += 1
                return 200, self._tokens()
            asked = self._codes.pop(form["code"], None)
            digest = hashlib.sha256(form["code_verifier"].encode()).digest()
            challenge = base64.urlsafe_b64encode(digest).decode().rstrip("=")
            if (
                asked is None
                or asked["code_challenge"] != challenge
                or asked["redirect_uri"] != form["redirect_uri"]
            ):
                return 400, {"error": "invalid_grant"}
            return 200, self._tokens(asked["nonce"])

    def _tokens(self, nonce: str = "") -> dict[str, str]:
        tokens = {"access_token": self.access_token()}
        if self.gives_refresh_tokens:
            tokens["refresh_token"] = secrets.token_urlsafe(8)
            self._refresh_tokens.add(tokens["refresh_token"])
        if nonce:
            identity = {"aud": CLIENT, "nonce": nonce, **self.identity}
            tokens["id_token"] = self.access_token(**identity)
        return tokens


@contextmanager
def running(clock: FakeClock) -> Iterator[FakeProvider]:
    """
    Serve a provider over HTTP.
    """

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            provider.asked.append(self.path)
            self._send(200, lambda: provider.get(self.path))

        def do_POST(self) -> None:
            length = int(self.headers["Content-Length"])
            body = parse_qs(self.rfile.read(length).decode())
            form = {name: values[0] for name, values in body.items()}
            if self.path in provider.broken:
                self._send(200, dict)
                return
            status, answer = provider.post(
                self.path, form, self.headers.get("Authorization", "")
            )
            self._send(status, lambda: answer)

        def _send(self, status: int, answer: Any) -> None:
            broken = self.path in provider.broken
            if broken:
                # A maintenance page of a proxy, or a provider without keys.
                body = b"{}" if self.path == "/jwks" else b"<html>"
            else:
                body = json.dumps(answer()).encode()
            if self.path in provider.failing:
                status = 500
            self.send_response(200 if broken else status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_: Any) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    provider = FakeProvider(f"http://127.0.0.1:{server.server_port}", clock)
    Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield provider
    finally:
        server.shutdown()
        server.server_close()
