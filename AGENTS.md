# AGENTS.md

Context: turnstile is a shared Python library that signs people in to
self-hosted FastAPI applications and lets their agents act for them.

Read `README.md` for the purpose, the use and the commands.

## Rules

- Stay within "Scope" in `README.md`. The library says who sends a request;
  what they may do is up to the application. When in doubt, leave it out and
  ask.
- Nothing in here knows about one of the applications. The tests use a made-up
  one.
- Every query has to work on SQLite and PostgreSQL.
- `AgentTokens` never commits. Sessions and started sign-ins have transactions
  of their own.
- Never keep a transaction open while waiting for the provider. SQLite has only
  one writer at a time.
- Never write a token, code or cookie to a log or an error message. The message
  of a `TurnstileError` can be shown to the user.
- Log messages never change; values go into `extra`. No names or e-mail
  addresses of people, only `user.id`. New logs and spans go into
  `docs/observability.md` and into a test: others build alerts on them.
- No metrics in here. They belong to the application.
- A change to a table needs a migration in `src/turnstile/migrations/versions`.
  A released migration is never edited. Migrations never import from
  `turnstile`: they have to run unchanged while the library moves on. Use plain
  SQLAlchemy types, for example `sa.DateTime(timezone=True)` for `UtcDateTime`.
- Never publish to PyPI. A release is a git tag `vX.Y.Z`.
- Docstrings: quotes on lines of their own, at most 79 characters per line.
  Tests start theirs with "Ensure".
- Every change a user of the library notices gets a row in `changelog.in` with
  the version `unreleased`.
