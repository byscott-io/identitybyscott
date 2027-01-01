# Login hosts: one hostname per realm

A realm may serve its hosted login and password pages on a hostname of its own
(`realms.login_host`) instead of this server's default address.

## Why

Password managers save a login by web address. When every realm's login page
shares one address, the same email with a different password per realm looks
like several logins for one site, and the manager offers the wrong one. A host
per realm gives each realm its own saved password, shared by every application
in that realm.

Per **realm**, never per application. The realm session is a host-only cookie,
so a host per application would mean a session per application, and single
sign-on would stop.

## How it behaves

| request arrives on | realm has a login host | answer |
|---|---|---|
| default address | no | served, exactly as before |
| default address | yes | GET: redirected to the login host, path and query intact. POST: refused |
| that realm's login host | yes | served |
| another realm's login host | either | refused, the same way an unknown client is |

- `/sso/authorize` redirects only after the client and its `redirect_uri` are
  validated, so the redirect cannot be used to ask which clients exist.
- Applications keep using the default address. Discovery still publishes one
  `authorization_endpoint`, and `IDENTITY_ISSUER` (the `iss` claim) does not
  change. No application or client-library change is needed.
- There is no fallback. Once a realm has a login host, the default address never
  renders its form or takes its passwords.
- Reset emails link straight to the login host.
- The session cookie stays host-only, so each realm's host holds only its own.

### Signing out

Sign-out reaches this server as an API call on the default address, so it can
clear only that host's cookie. It does not need to clear the login host's: it
revokes the browser session that cookie points at, so the login host's
`/sso/authorize` finds no session and shows the form. The cookie stays in the
browser as a dead pointer until it expires.

## Rolling a realm out

Do one realm first, verify it, then the rest.

1. **DNS.** One wildcard record for the login domain, pointing at this server.
   No record per realm.
2. **Route and certificate.** Add the realm's host to the deploy's proxy host
   list (the comma-separated `IDENTITY_LOGIN_HOSTS` deploy secret) and deploy. The proxy issues the host's certificate. Until step 3 the
   host simply serves the default behavior, so this step changes nothing for
   users. Check that `https://<host>/up` answers 200 with a valid certificate.
3. **Switch the realm on** (a data change, no deploy):

   ```bash
   bin/rails identity:realm:login_host KEY=<realm> HOST=<host>
   ```

   The model refuses a malformed host, one already used by another realm, and
   this server's own address.
4. **Verify against the running server:**
   - `/sso/authorize` on the default address for a client in the realm answers
     302 to the login host, with the query unchanged
   - the login host renders the form for that client, with a valid certificate
   - the default address no longer renders the form for that realm
   - a client from another realm is refused on the login host
   - a realm without a login host is unchanged
   - in a real browser: sign in, save the password, and confirm the manager
     files it under the login host; a second application in the realm signs in
     without a prompt; signing out ends the session
5. **Monitor the host.** Give each realm host its own uptime and certificate
   check. A broken record or certificate breaks login for that realm while
   everything else stays green.

### Rolling back

```bash
bin/rails identity:realm:login_host KEY=<realm> CLEAR=true
```

Immediate, and data only. The realm is served on the default address again.

## What users notice

- Each person signs in once more after their realm switches, because the session
  cookie on the old address is not read on the new host.
- They save their password again. It does not move to the new host by itself.
- Some password managers match on the whole parent domain, and a browser may
  still suggest a login saved on a sibling host. The separation is better, not
  perfect.

## Before passkeys

Passkeys are bound to a hostname. Settle each realm's login host before adding
them, since moving a realm afterwards would strand every passkey made on the old
host.
