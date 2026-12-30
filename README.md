# turnstile

Sign-in for self-hosted [FastAPI] applications, and for the agents of their
users. It is made for [adriano] and [Quartermaster].

- **People** sign in with an identity provider (OpenID Connect). The browser
  only gets a cookie; the tokens of the provider stay on the server.
- **Agents** act for a user, with a token of their own or one of the provider.
  They never manage anything and are never admins.
- **An application on one machine** can do without sign-in and has a fixed user.

turnstile is a Python library. It is in an early stage: any version before 1.0
may change its interface.

## Install

There are no releases on PyPI. Pin a git tag instead:

```toml
dependencies = [
    "turnstile[postgresql] @ git+https://github.com/exhuma/turnstile@v0.2.0",
]
```

It needs Python 3.14 or newer, and SQLite or PostgreSQL as the database. Leave
out `[postgresql]` if you use SQLite.

## Use

Create the tables first. Their names start with `turnstile_`, so they can live
in the database of your application.

```python
>>> from turnstile.database import make_engine
>>> from turnstile.migrate import upgrade
>>> engine = make_engine("sqlite://")
>>> upgrade(engine)

```

Then add the routes, and let each of your own routes say whom it lets in. This
example has a fixed user:

```python
>>> from typing import Annotated
>>> from fastapi import Depends, FastAPI
>>> from sqlalchemy.orm import sessionmaker
>>> from turnstile.cipher import Cipher
>>> from turnstile.identity import Caller
>>> from turnstile.web import SignIn, SignInSettings, add_error_handler
>>> sign_in = SignIn(
...     SignInSettings(
...         name="pantry",
...         title="Pantry",
...         database=sessionmaker(engine),
...         cipher=Cipher(Cipher.new_key()),
...         fixed_user=True,
...     )
... )
>>> app = FastAPI()
>>> app.include_router(sign_in.router(), prefix="/auth")
>>> add_error_handler(app)

>>> @app.get("/hello")
... def hello(caller: Annotated[Caller, Depends(sign_in.caller)]) -> str:
...     return f"Hello, {caller.user.display_name}"

>>> from fastapi.testclient import TestClient
>>> TestClient(app, base_url="http://localhost").get("/hello").json()
'Hello, Local user'
>>> engine.dispose()

```

[Sign-in](docs/sign-in.md) describes how to connect an identity provider, what
the web interface has to do and what agents may do.
[Logs and traces](docs/observability.md) lists what the library reports.

With SQLite, create the engine with `make_engine`: the library relies on its
settings for foreign keys and transactions. If your application uses Alembic,
run `upgrade` before your own migrations and exclude the tables that start with
`turnstile_` from autogeneration.

## Scope

turnstile answers one question: **who sends this request?**

| turnstile does | The application does |
| --- | --- |
| Sign people in and out, and keep their sessions | Offer the buttons and pages for it |
| Create, list, check and delete the tokens of agents | Show them to their owner |
| Tell the roles from the provider, and who is an admin | Decide what a role or an admin may do |
| Give each user an id that never changes | Store it with what belongs to the user |
| Tell people and agents apart | Choose for each route whether agents may use it |
| Trust the operator's own certificate authorities when it calls the provider | Read the configuration, and keep the encryption key |
| Bring its own tables up to date | Provide the database |

It has no passwords of its own, no users to maintain and no permissions.

## Develop

```sh
uv sync --all-extras
uv run ruff check . && uv run ruff format --check . && uv run mypy
uv run pytest
```

The tests run on SQLite and on PostgreSQL. For PostgreSQL, set
`TURNSTILE_TEST_POSTGRES_URL` to a database that the tests may wipe, such as
`postgresql://user:password@localhost:5432/turnstile_test`. Without it, those
tests are skipped.

[adriano]: https://github.com/exhuma/adriano
[FastAPI]: https://fastapi.tiangolo.com
[Quartermaster]: https://github.com/exhuma/quartermaster
