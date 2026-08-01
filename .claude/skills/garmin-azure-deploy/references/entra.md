# What the Entra app registration must contain

`python scripts/entra_app.py` creates all of this. This file explains *why* each piece
is needed, so that when something is wrong you can tell which piece it is.

Every item is find-or-create, so re-running the script is safe.

## 1. A **Web** platform redirect URI at `<public-url>/oauth/callback`

Web, **not** SPA and not "public client". The broker exchanges Entra's authorization
code from a confidential client using a client secret, which is only permitted on the
Web platform.

The URI must match `oauth_broker.CALLBACK_PATH` exactly. If it is missing you get
`AADSTS50011: The redirect URI specified in the request does not match`.

**This is the chicken-and-egg.** The FQDN comes from `uniqueString()` during the first
provision, so this cannot be registered until phase 1 has run.

## 2. `api://<app-id>` as the Application ID URI

Required by the audience check in `oauth.py`, which accepts both the bare client-id GUID
and the `api://` form.

## 3. An `mcp.access` delegated scope

The **broker does not use this** — it sends Entra only `openid profile offline_access`.
It is needed by:

- `oauth.py`'s direct-token path, which rejects any token without `mcp.access` in `scp`
  or `roles`. That check is what distinguishes an access token from an ID token, since
  Entra puts the bare client-id in `aud` on both.
- the RFC 9728 discovery document, which advertises the scope to clients.

A registration that configures only the redirect URI half-works: sign-in succeeds, and
the direct path silently cannot.

The scope id is derived with `uuid5` from the app id, so re-running cannot create a
duplicate scope.

## 4. `requestedAccessTokenVersion = 2`

**The silent one.** `oauth.py` pins the `/v2.0` issuer and expects a bare-GUID audience.
Left at the v1 default, Entra issues tokens whose `iss` does not match, and validation
fails with nothing that points at the cause.

Not settable through the portal's normal UI — it is a manifest property, which is why
the script uses `az rest` against Microsoft Graph.

## 5. A client secret

Used by the broker to exchange the authorization code. Captured once at creation and
written to the azd environment as `ENTRA_CLIENT_SECRET`; it cannot be read back later.

Rotating it needs **no client-side change** and signs nobody out —
`python scripts/rotate_secrets.py --entra`. `doctor.py --remote` reads the real expiry
from Graph and warns inside 60 days, which is why no document hardcodes a date.

## 6. `appRoleAssignmentRequired` on the service principal, plus your assignment

This is the outer gate: with it set, nobody else in the tenant can obtain a token for
this app **at all**, regardless of what the server would do with it.

The inner gate is `GARMIN_COACH_ALLOWED_OIDS`, checked on every request and again on
every token refresh. Either alone would be sufficient; both are cheap.

To allow a second person you must do **both**: assign them to the enterprise app *and*
add their object id to the allowlist.

## Why there is a broker at all

The MCP spec requires clients to send RFC 8707 `resource` on every authorization and
token request. Entra's v2.0 endpoint rejects any request carrying both `resource` and a
v2-style `scope` with `AADSTS9010010`.

So a spec-compliant MCP client and Entra v2 cannot talk directly. The broker speaks full
OAuth 2.1 to the client — including accepting `resource` — and plain OIDC to Entra,
simply not forwarding the parameter Entra objects to.

The consequence: the tokens your client holds are minted by **this server**, signed with
`GARMIN_COACH_BROKER_SECRET`. Rotating that signs out every session and invalidates every
client registration.
