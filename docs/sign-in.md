# Sign-in

Who sends a request, and what they may do. This page is for people who build an
application with this library, and for those who connect it to an identity
provider.

There are two ways to run an application:

- **With an identity provider** (OpenID Connect). People sign in with their
  browser. Agents have a token.
- **With a fixed user.** There is no sign-in, and everybody is the same user.
  This is only for an application and agents [on one machine](#the-fixed-user).

An application that is set to both, or to neither, does not start.

## Who can do what

| | Person in the browser | Agent |
| --- | --- | --- |
| Proves who it is with | a session cookie | a token |
| Acts as | the user | its owner |
| Has the roles of | the user | its owner |
| Can use the application | yes | yes |
| Can manage and approve (`sign_in.person`) | yes | no |
| Can be an admin | yes | no |

An agent never gets a user of its own. [Logs](observability.md) name both, the
user and the agent.

## Add it to an application

```python
from pathlib import Path
from typing import Annotated

from fastapi import Depends
from sqlalchemy.orm import sessionmaker

from turnstile.cipher import Cipher
from turnstile.claims import ClaimNames
from turnstile.identity import Caller
from turnstile.provider import ProviderSettings
from turnstile.tls import trust
from turnstile.web import SignIn, SignInSettings, add_error_handler

sign_in = SignIn(
    SignInSettings(
        name="pantry",  # part of the names of the cookies
        title="Pantry",
        database=sessionmaker(engine),
        cipher=Cipher(key),
        provider=ProviderSettings(
            issuer="https://idp.example.org/realms/home",
            audience="pantry",
            client_id="pantry-web",
            client_secret=secret,
            claims=ClaimNames(
                roles=("realm_access.roles",),
                admin_roles=frozenset({"pantry-admin"}),
                required_roles=frozenset({"pantry-user"}),
            ),
            tls=trust([Path("/etc/pantry/own-authority.pem")]),
        ),
    )
)
app.include_router(sign_in.router(), prefix="/auth")
add_error_handler(app)


@app.get("/api/recipes")
def recipes(caller: Annotated[Caller, Depends(sign_in.caller)]): ...


@app.post("/api/shelves")
def create_shelf(caller: Annotated[Caller, Depends(sign_in.person)]): ...
```

Each route names whom it lets in:

| Dependency | Lets in | Refuses |
| --- | --- | --- |
| `sign_in.person` | people | agents (403), strangers (401) |
| `sign_in.caller` | people and agents | strangers (401) |
| `sign_in.identify` | everybody; the value is `None` for strangers | invalid cookies and tokens (401) |

Use `person` for everything that decides what others may do or see. That is why
agent tokens need no permissions of their own.

`caller.user` is a `Principal`: id, name, roles, e-mail address and whether
they are an admin. Store the id, not the name or the address, with what belongs
to a user. The library makes it up when somebody comes for the first time. It
never changes, and it is not their id at the provider.
`caller.agent` is the name of the agent. For your own logs and spans, use
`caller.log_attributes`: it has the user's id and the agent, but not the name of
the person.

### Routes for the web interface

The router contains these routes, below the prefix you choose:

| Route | Purpose |
| --- | --- |
| `GET /session` | Who is signed in: `signed_in`, `fixed_user`, `id`, `name`, `is_admin`, `expires_at` |
| `GET /login?return_to=/path` | Open it as a page to sign in |
| `GET /callback`, `GET /landing.js` | The way back from the provider; a 403 is a page for people without access |
| `POST /logout` | Sign out; then open `sign_out_url`, if there is one |
| `GET /tokens` | The user's agent tokens; `?everyone=true` for admins |
| `POST /tokens` | Create a token: `{"name": "laptop"}`; only this answer contains it |
| `DELETE /tokens/{id}` | Delete a token |

With a fixed user, only `GET /session` exists.

**Every request that changes something needs the header
`X-CSRF-Protection: 1`.** Other websites can't send it, so they can't use the
cookie of the user. Never allow this header for other websites (CORS).

An error has a status code and a JSON body with `code` and `message`. Only a
body or parameter of the wrong form has FastAPI's own answer, a 422 with
`detail`.

| Status | `code` | What to do |
| --- | --- | --- |
| 401 | `unauthorized` | Sign in |
| 403 | `forbidden` | Nothing; the user may not do this |
| 403 | `cross_site` | Send the header; check the proxy |
| 404 | `not_found` | Nothing; the token does not exist (any more) |
| 409 | `conflict` | Choose another name for the token |
| 422 | `invalid` | Correct the name of the token |
| 503 | `unavailable` | Try again later; the user is still signed in |

## Connect an identity provider

Create a **confidential** client with the authorization code flow:

- **Redirect address:** `https://<your application>/auth/callback`
- **Address after signing out:** `https://<your application>/`
- **Access tokens** must be JWTs, signed with RS256 or ES256, and contain the
  configured audience. With Keycloak, that needs an audience mapper. If your
  provider lets you choose, take an audience that is not the client id.
- **Refresh tokens:** allow the scope `offline_access`. Without them, people
  have to sign in again when their first access token expires.

`ClaimNames` says where the provider puts the roles. A way through nested
claims has dots, and a dot within a name gets a backslash:
`https://example\.org/roles`. Several ways are possible, and all roles found
count. The claim in `user_id` must never change for a user.

### Who gets in

> **Warning:** Without `required_roles`, **everybody with an account at the
> identity provider gets in**. If strangers can register there themselves, or
> sign in with an account of another service, they get in as well. The
> application should offer the roles as a setting and repeat this warning.

With `ClaimNames(required_roles=…)`, people need at least one of these roles.
`admin_roles` are enough, too. Everybody else sees after the sign-in that they
have no access, and gets no account in the application.

- **Give the role to people or groups, never to everybody.** In Keycloak, a role
  among the *default roles* of the realm also goes to those who register
  themselves.
- **Agents need it as well:** an agent token works as long as its owner has the
  role, and an access token of the provider has to contain it.
- **It counts at once for all who are signed in** when the application starts
  with the setting. Give the role to yourself first.
- **Who loses the role** is signed out with the next renewal of the access
  token. An agent token then stops as well, but only when the application
  hears of it: with a renewal or a sign-in. If the owner has no open session,
  delete the token (see [below](#agents)).

Whoever has got the role has to sign in again.

### Users and their accounts

Users are recognised by the claim in `user_id` together with the address in `issuer`. If
the provider moves to another address, everybody is a new user. To prevent
that, change the column `issuer` in the table `turnstile_account` at the same
time.

That table is also the only link between the accounts of the provider and the
users of the application. A backup of the application's database has to include
it. Without it, everybody is a new user, too.

Certificates given to `trust` are added to the usual ones. Public addresses
stay reachable.

### Behind a proxy

Browsers accept the cookies only over HTTPS, or on `localhost`. The application
compares the address in the browser with its own, so the proxy has to pass on
both parts of it: the header `Host` unchanged, and `X-Forwarded-Proto`. Uvicorn
trusts the latter only from the addresses in `--forwarded-allow-ips`. If this
is wrong, signing in fails at the provider because of the redirect address, or
every change is refused with `cross_site`.

Every visit to `/auth/login` stores a few hundred bytes for ten minutes. If the
application is reachable from the Internet, let the proxy limit how often one
address may call it.

## How signing in works

The browser never gets a token of the provider. It has a cookie, and the server
keeps the tokens, encrypted. This is known as *Backend for Frontend*.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Application
    participant P as Identity provider

    B->>A: GET /auth/login
    A-->>B: redirect, and a cookie for this sign-in
    B->>P: sign in
    P-->>B: redirect with a code
    B->>A: GET /auth/callback
    A->>P: code, client secret and proof of the start
    P-->>A: tokens
    A->>A: check the tokens, store them
    A-->>B: session cookie

    loop while the session lasts
        B->>A: request with the cookie
        opt access token about to expire
            A->>P: refresh token
            P-->>A: new tokens, with the present roles
        end
        A-->>B: answer
    end
```

- A session ends after 8 hours without use and at the latest after 24 hours
  (`Lifetimes`).
- It also ends when the provider refuses to renew the tokens, for example
  because the account is locked. So the lifetime of an access token is how long
  a removed role or account may keep working.
- While the provider is out of order, sessions work until their access token
  expires. After that the answer is 503, and nobody is signed out.

## Agents

An agent sends its token with every request: `Authorization: Bearer <token>`.
There are two kinds:

- **An agent token**, which its owner creates in the application, one for each
  agent. Its name appears in the logs.
- **An access token of the provider**, for agents that can sign in with OpenID
  Connect. It needs the same audience as those of the application. The logs name
  the client that got it.

The provider can't tell the application what has changed about the owner of an
agent token. So the application uses the roles from the last time it got a
token of the provider for the owner. When that was more than 30 days ago
(`absence`), the agent token rests until the owner signs in again.

**When somebody leaves:** lock the account at the provider, or take away the
[required role](#who-gets-in). An admin then
deletes the agent tokens of that person, which would otherwise work until they
rest.

For other ways to send a token, such as a password for a monitoring system, call
`sign_in.agent(token)`. It returns the caller.

## The fixed user

With `SignInSettings(fixed_user=True)` and no provider, every request comes from
the same user, who is an admin. The application has to offer this as a setting
that is **off by default**.

Whoever reaches such a server can do everything. Two rules keep out what a
browser on the same machine might bring along:

- The server only answers under the names `localhost`, `127.0.0.1` and `::1`.
  If your agents on the same machine reach it under another name, for example
  the one of a container, add it to `fixed_user_hosts`. This is no protection
  against other machines: they can claim any name. Bind the port to
  `127.0.0.1`.
- Changes from other websites are refused.

An agent has no token here, so its name is not known. It can't manage as long as
it does not pretend to be the web interface.

The user's id is `turnstile:fixed-user`. It never changes, and nobody who signs
in can have it. To change to real accounts later, the application needs
a way to hand over what belongs to this user.
