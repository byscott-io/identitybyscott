# identitybyscott

An OpenID Connect identity server. It authenticates people and issues RS256
tokens that applications verify offline against a published JWK Set.

Published for transparency. It is not packaged for reuse and is not intended to
be imported or deployed by anyone else.

## What it is

- **Realms.** A realm is a suite of applications that share identities. Realms
  are fully isolated: the same email address is a *different* identity in each,
  with its own password and its own MFA.
- **An API, plus a few hosted pages.** The sign-in page and the forgot and
  reset password pages are served here, with no JavaScript, so a password is
  only ever typed on this server's own origin. Sign-up and the rest are API
  calls: each application builds those forms and posts them over HTTPS, so
  an application keeps the look it already has.
- **The realm is never claimed.** It is resolved from the `client_id` a request
  presents, against a registration held here. An application cannot name a realm.

## A note on `client_id`

It is a **key**, not a database id: a stable, public, readable name for an
application, like `churchcare`. It appears in URLs, in the `aud` claim of every
token, and in each application's own configuration.

It is public by design, so it is deliberately readable rather than random --
randomising it would hide nothing and make URLs, tokens and logs harder to read.
A guessed `client_id` grants nothing on its own: posting credentials still needs
the password, and passing a CORS preflight still needs an `Origin` on that
client's own allowlist.

The name is the one RFC 6749 uses, which is why it survives despite describing
a key rather than an id.

## Why RS256 and not HS256

A symmetric secret able to *verify* this server's tokens could also *forge*
them. Under RS256 this server holds the private key and applications hold only
the public half, so a compromised application cannot mint tokens for any other.

## The credential API

Every endpoint is scoped by `client_id` in the path, which is what resolves the
realm. The path is the only part of a request a CORS preflight can see -- a
preflight carries the `Origin`, the method and header *names*, never a body --
so the client is read from the path parameters rather than from `params`, and a
body parameter cannot name a different client than the one whose `Origin` was
approved.

```
POST   /api/apps/:client_id/auth/sign_up
POST   /api/apps/:client_id/auth/sign_in
POST   /api/apps/:client_id/auth/verify_mfa
POST   /api/apps/:client_id/auth/forgot_password
POST   /api/apps/:client_id/auth/reset_password
DELETE /api/apps/:client_id/auth/sign_out

PUT    /api/apps/:client_id/auth/change_password
PUT    /api/apps/:client_id/auth/profile

POST   /api/apps/:client_id/auth/refresh
POST   /api/apps/:client_id/auth/exchange
GET    /api/apps/:client_id/auth/sessions
DELETE /api/apps/:client_id/auth/sessions/:id
DELETE /api/apps/:client_id/auth/sessions

GET    /api/apps/:client_id/auth/mfa
POST   /api/apps/:client_id/auth/mfa/setup
POST   /api/apps/:client_id/auth/mfa/enable
POST   /api/apps/:client_id/auth/mfa/disable
GET    /api/apps/:client_id/auth/mfa/backup_codes
POST   /api/apps/:client_id/auth/mfa/regenerate_backup_codes

GET    /.well-known/jwks.json
GET    /.well-known/openid-configuration
```

### Calling another application's API

Access tokens are audience-scoped: a token minted for one application does not
authenticate at another, so one leaked token is not a key to the whole realm.
That also means an application's backend cannot call another's API for the
person using it -- `auth/exchange` is how it asks.

```
POST /api/apps/billing/auth/exchange
Authorization: Bearer <billing's own token for this identity>
{ "audience": "metrics" }
```

It answers with an access token audienced to `metrics`, for the same `sub`,
carrying an `act` claim naming `billing` so the receiving application can see
the call arrived via another application rather than from someone at a
keyboard. Every token still names exactly **one** audience; widening `aud` to
list every granted application would have been simpler and would have made a
single leaked token work everywhere that person is granted.

The exchange is permitted only if the identity holds a **grant** for the
target, the target is in the identity's own realm, and the presented token was
minted for the application doing the asking. No refresh token is returned: an
exchanged token is a short-lived delegation, not a foothold.

Unlike every other path here, a revoked session is caught **immediately** --
this call reaches the server, so there is no offline-verification window to
wait out.

An exchanged token cannot itself be exchanged again. Not for authorization
reasons (every hop is gated by a grant, so chaining could never exceed what the
identity may reach) but to keep the sentence above true: an exchanged token is
minted without a session and carries no `sid`, so a second hop would have
nothing to check and would quietly reopen the window this endpoint closes. It
would also lose the original actor from `act`.

Two contracts are worth reading before integrating.

`reset_password` takes the emailed token as **`token`**, not
`reset_password_token`. A wrong parameter name produces a 422 that reads
identically to an expired token.

`GET .../auth/mfa/backup_codes` returns a **count, not the codes**. Backup
codes are stored as digests, so the raw codes exist only in the response that
generated them -- `mfa/enable` and `mfa/regenerate_backup_codes`. A store that
can show you your codes can also show them to whoever reads the database. This
differs on purpose from an application that keeps its own codes in plaintext.

The password grant is deliberately **not** advertised in the discovery
document. OAuth 2.1 removes it and the Security BCP advises against it, so the
credential endpoints are a plain API that is honest about not being OAuth
rather than an advertised deprecated grant.

## Status

Running. What works:

- **Realms and isolation.** Email is unique per realm, on `[realm_id,
  lower(email)]` -- never globally, which is what a `rails g devise` would have
  produced and what would make the second realm's signup fail.
- **The credential API** above, including MFA step-up on sign-in.
- **MFA**: TOTP with clock drift, and single-use backup codes stored as digests.
- **RS256 signing and JWKS publication.** A token verifies against a key
  rebuilt from the published `n` and `e`; no private component is ever emitted.
- **Lockable**, always on, with `unlock_strategy: :both` -- an email unlock link
  *and* automatic expiry, because lockable alone hands an attacker a
  lockout denial-of-service against a central server.
- **Confirmable**, per realm, defaulting to on.
- **Languages.** The hosted pages and this server's mail come in US English,
  Spanish and French. A page follows OIDC's `ui_locales`, which an application
  passes to `/sso/authorize` and which rides inside the signed redirect, then
  the browser's `Accept-Language`, then English; discovery lists them as
  `ui_locales_supported`. Mail, sent from a job with no browser to ask,
  follows the identity's stored `locale`. No cookie, session or script is
  involved. The wording lives in `config/locales/identity.*.yml`, and a parity
  spec fails when a language lacks a key or a placeholder.
- **Rate limiting** on sign-in, sign-up, password reset and confirmation resend,
  keyed on IP *and* email -- either alone is sidestepped by rotating the other.
  Signup is paired the same way rather than limited by IP alone, because a
  church hall, an office or a school is one public address and a per-IP limit is
  a limit on the whole building.

  A limited request answers **429 with a JSON body** and a `Retry-After` header
  carrying the window. Rails' default is a bare status with no body, which a
  client parsing JSON unconditionally reads as a parse error rather than a rate
  limit.
- **Password rules**: a 12-character minimum and a **72-byte** maximum, checked
  in bytes because bcrypt truncates there while Rails' length validator counts
  characters.
- **CORS** per client, from an origin allowlist on the client's registration.
- **Central session management.** Every accepted credential leaves a session
  row, so the list spans every application and device rather than showing only
  the app you happen to be looking at -- which is what no application could do
  alone, because none of them can see the others. One call revokes them all.
  `sign_out` ends THIS DEVICE: the browser session its token was minted under
  and every application session that browser session authorised, so every
  application on this device is signed out and other devices are not. Ending
  another device, or every device, is the person's choice in a sessions list
  (`DELETE .../auth/devices/:id`, `DELETE .../auth/sessions`). Refresh tokens
  are stored as digests and are audience-scoped, so one leaked from one
  application is not redeemable at another.

What is missing, and should not be assumed:

- **Revocation of an ACCESS token is eventual**, bounded by its fifteen-minute
  life. Revoking a session stops the refresh token immediately, but an access
  token already issued stays valid until it expires -- that is the price of
  offline verification, and it is the trade this design took deliberately.

- **Client registration is console-only.** There is no admin interface.
- **No federated or social login**, which would require a redirect flow and a
  view layer this server deliberately does not have.
- **No SAML, SCIM, device flows, or audit log**, all of which exist in
  established identity servers and do not exist here.
- **No independent security review.**
