# Logs and traces

What the library reports about itself. This page is for people who operate an
application with it, and for those who build one.

The library uses Python's `logging` and the API of OpenTelemetry. It never
decides where anything goes: the application configures that. Without a
configured OpenTelemetry SDK, spans cost next to nothing and go nowhere.

Messages, attributes and span names are part of the interface. You can build
alerts on them.

## Logs

All loggers are below `turnstile`. Each message is a fixed text, and the values
are attributes of the log record (`extra`).

| Level | Message | Attributes |
| --- | --- | --- |
| info | `User created` | `user.id` |
| info | `Signed in` | `user.id`, `turnstile.provider.subject` |
| info | `Signed out` | `user.id` |
| info | `Session ended by the provider` | `user.id` |
| info | `Agent token created` | `turnstile.agent_token.id`, `user.id` |
| info | `Agent token deleted` | `turnstile.agent_token.id`, `user.id` of who deleted it |
| warning | `Sign-in failed` | `turnstile.reason` |
| warning | `Token refused` | `turnstile.reason`; if known, `user.id` and `turnstile.agent.name` |
| warning | `Request refused` | `turnstile.reason`, `http.request.method`, `url.path`; if known, `user.id` and `turnstile.agent.name` |
| warning | `Stored session unreadable` | `user.id` |
| warning | `Identity provider request failed` | `turnstile.provider.request.kind`, `url.full`, `error.type`, `http.response.status_code` |
| warning | `Refresh token not revoked` | |
| warning | `Sign-in is off, so whoever reaches this server is its admin` | `turnstile.fixed_user.hosts` |
| error | `Identity provider refused the client` | `turnstile.provider.error` |
| error | `Identity provider has another issuer than configured` | `turnstile.provider.issuer`, `turnstile.provider.configured_issuer` |

- **The two errors are mistakes in the configuration.** Nobody can sign in until
  they are corrected.
- **`no required role`** is the `turnstile.reason` of `Sign-in failed` and `Token
  refused` when somebody [may not use the application](sign-in.md#who-gets-in).
  Many of them can mean that strangers register at the provider.
- **`Stored session unreadable`** appears when the encryption key has changed.
  These people have to sign in again.
- **Expired tokens** are only logged on the level debug, as `Token expired`.
  Agents get a new one by themselves.
- **When the provider is down**, there is one record for each real attempt. The
  library pauses for some seconds after a failure to read its description or
  keys, and requests in between are not logged.

### Privacy

Logs and spans contain ids, never names or e-mail addresses of people, and never
tokens, codes or cookies. `turnstile.provider.subject` is the id at the
provider, so that an operator can find the account there. If you set
`ClaimNames(user_id=…)` to a claim with a name or an address, that is what the
log contains.

The name of an agent is what its owner entered.

## Spans

| Span | Kind | What it covers | Attributes |
| --- | --- | --- | --- |
| `turnstile.sign_in.complete` | internal | The way back from the provider: get and check the tokens, start the session | |
| `turnstile.session.renew` | internal | Ask the provider again while a session is in use | |
| `turnstile.session.wait` | internal | Wait until another request has renewed the same session | |
| `turnstile.provider.request` | client | One request to the provider | `turnstile.provider.request.kind`, `server.address`, `server.port`, `http.response.status_code` |

`turnstile.provider.request.kind` is `discovery`, `keys`, `token` or
`revocation`. The status code is there for the last two. A failed span has
`error.type`.

A request to the application that is slow now and then usually contains one of
the last three.

FastAPI adds its own span around each request. It contains the query of the
address and with it, for `/callback`, the code and state of the sign-in. Both
work only once, and the code is worth nothing without the client secret.
FastAPI also marks its inner span `fastapi.dependencies` as failed when somebody
is refused. That is not a fault.

## Metrics

The library has none. FastAPI already counts and times the requests of each
route. That shows, for example, how many answers of `/callback` are errors.
Everything else can be counted from the logs. If you need more, add it in the
application, which knows the names and the system it uses for metrics.
