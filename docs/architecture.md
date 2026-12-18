# Architecture

How this server is put together, and why. Present tense — for the deployment
walkthrough see [remote-setup.md](remote-setup.md); for failures and their causes see
[troubleshooting.md](troubleshooting.md).

## What it is

An MCP server exposing Garmin Connect data as tools. Two modes, one codebase:

| | Local (`stdio`) | Hosted (`http`) |
|---|---|---|
| Started by | Claude Code, as a subprocess | Azure Container Apps |
| Listens on a socket | No | Yes, public HTTPS |
| Authentication | None needed — nothing is reachable | Microsoft Entra sign-in |
| Garmin token | `~/.garminconnect` | Azure Files mount at `/data/garmin` |

`GARMIN_COACH_TRANSPORT` selects the mode and **defaults to `stdio`**. That default is
deliberate: an operator who forgets to set it gets the mode that does not listen, rather
than an unauthenticated public endpoint.

## Modules

| File | Role |
|---|---|
| `server.py` | Tool definitions and the entry point. The three write tools are registered late, so `GARMIN_COACH_READONLY` can omit them from the manifest entirely rather than merely refusing them. |
| `config.py` | Reads the environment once and **refuses to start** on unsafe combinations. It is the only place that sees every setting at once, which is why the cross-setting guards live here rather than at each point of use. |
| `http_app.py` | `SecretGate` — the ASGI middleware every hosted request passes through. Owns the auth ladder below. |
| `oauth.py` | Validates Entra-issued access tokens (the direct path). |
| `oauth_broker.py` | A small OAuth 2.1 authorization server. This is the path real MCP clients use — see below. |
| `ratelimit.py` | Token buckets for the endpoints a stranger can reach. |
| `garmin_client.py` | Cached, logged-in `garminconnect` client. |
| `analysis.py` | Pure functions: parsing, summarising, and clamping model-supplied arguments. |
| `strength_workout.py` | Builds Garmin's (unofficial) strength-workout JSON. |

## Why there is an OAuth broker

The MCP specification requires clients to send the RFC 8707 `resource` parameter on
every authorization and token request. Entra's v2.0 endpoint **rejects** any request
carrying both `resource` and a v2-style `scope`, with `AADSTS9010010`.

So a spec-compliant MCP client and Entra v2 cannot talk to each other directly. No
configuration on either side fixes it; the same collision breaks Microsoft's own Azure
DevOps, Dataverse and Power BI MCP servers.

`oauth_broker.py` resolves it by sitting in the middle: it speaks full OAuth 2.1 to the
MCP client — including accepting `resource` — and plain OIDC to Entra, simply not
forwarding the parameter Entra objects to. Entra still performs the actual
authentication, so MFA and the single-user assignment are unchanged.

Two consequences worth knowing:

- The tokens your client holds are **minted by this server** and signed with
  `GARMIN_COACH_BROKER_SECRET`, not by Entra. Rotating that secret signs out every
  session and invalidates every client registration.
- `oauth.py`'s direct-Entra path still exists and still needs the `api://<client-id>`
  identifier URI and the `mcp.access` scope, even though the broker does not use them.
  Both are configured by `scripts/entra_app.py`.

## Request path

```
             ┌─────────────────────────────────────────────┐
  client ───►│ Container Apps ingress (public, TLS)         │
             └────────────────────┬────────────────────────┘
                                  ▼
                       ┌──────────────────────┐
                       │ SecretGate (ASGI)    │
                       │  • security headers  │
                       │  • rate limits       │
                       │  • auth ladder       │
                       └────┬────────────┬────┘
              broker paths  │            │  everything else
                            ▼            ▼
                  ┌──────────────┐  ┌──────────────┐
                  │ oauth_broker │  │ FastMCP app  │
                  └──────┬───────┘  └──────┬───────┘
                         ▼                 ▼
                   Entra (OIDC)      garminconnect ──► Garmin Connect
                                            │
                                     /data/garmin (Azure Files)
```

### The auth ladder

`SecretGate.__call__` tries credentials in this order, and **the order is a security
property, not incidental**:

1. **Broker-issued access token** — local HMAC verification, no I/O. The live path.
2. **Shared secret in the URL path** — constant-time comparison.
3. **Shared secret as a bearer token** — constant-time comparison.
4. **Entra-issued access token** — the only branch that can make a network call.

Every branch grants identical access, so precedence between them is invisible to a
client. But step 4 is reachable by anyone who sends an `Authorization` header, and it
can reach out to Entra's JWKS endpoint. Checking it last means the cheap local
comparisons answer first and a stranger's bearer cannot make a real caller queue behind
it. That branch is additionally rate-limited, runs in a worker thread rather than on the
event loop, and keeps a bounded negative cache of unknown key IDs.

A request satisfying none of them gets a bare **404**, not a 401 — a 401 confirms
"something is here, you just need the right key", which is precisely the hint a scanner
wants. The exception is when Entra sign-in is configured: the spec requires telling the
client where to authenticate, so the camouflage is traded for a `WWW-Authenticate`
challenge. Being *rate-limited* on a gated path also returns 404, so the limiter does
not become an oracle; on the published broker paths it returns an honest 429.

### The shared secret is optional, and off

Steps 2 and 3 exist for URL-only clients. A configured secret is accepted *in addition
to* a valid Entra token, so it never adds security — it only adds a second thing that
can leak, and it is the reason access logging has to stay off (uvicorn writes the full
request line, including a path-form secret). With Entra working, leave
`GARMIN_COACH_SECRET` unset; `config.py` refuses the secret-plus-access-log combination
outright.

### Endpoints that answer without credentials

By necessity — they are how a caller *becomes* authenticated:

`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`,
`/register`, `/authorize`, `/token`, `/oauth/callback`

`/register` is RFC 7591 dynamic client registration and accepts a registration from
anyone. What stops that being useful is the **redirect-host allowlist**: an
authorization code can only ever be delivered to a host on the list, so an attacker
cannot nominate a callback they control. Without it, a stranger could register their own
callback, send the owner a link to this server's own `/authorize`, and collect a valid
code for the owner's account — PKCE does not help, because the attacker generated the
challenge.

## Storage

The Garmin OAuth token is the crown jewel: a long-lived credential for the account.
`garminconnect` refreshes it and rewrites the file in place, and a container's own
filesystem is discarded when the app scales to zero — so it lives on an Azure Files
share mounted at `/data/garmin`.

That share is reachable from any network, and the account key is the only control on it.
`infra/modules/storage.bicep` states this plainly with the reason: Container Apps mounts
Azure Files over SMB using an account key and has no managed-identity path, and a
Consumption-profile environment without VNet integration has no stable outbound IP to
allowlist. Closing it needs VNet integration; the `allowedIpRules` parameter exists for
when that happens.

## Deliberate trade-offs

- **Single replica, scale to zero.** Around $5/month, dominated by the registry. It also
  means rate-limit state and the spent-refresh-token set are per-process and reset on
  restart — so refresh-token replay is detected only within one container's lifetime.
  Raising `maxReplicas` above 1 would require a shared store for both.
- **Long-lived, sliding refresh tokens with a retry grace.** A refresh token lives 60
  days from its *last* use, so a connector in regular use never asks to sign in again.
  A token re-presented within 60 seconds of being redeemed gets the same answer back
  rather than `invalid_grant`, because a lost response followed by a retry was the
  commonest way rotation forced a sign-in. After the grace it is treated as a replay.
- **HS256 for broker tokens.** This server is both the issuer and the only verifier, so
  a shared signing secret has fewer failure modes than distributing a public key.
- **Ingress is open to the internet.** An IP allowlist was tried and broke the
  connector; `allowedClientCidrs` is still there but empty. Authentication protects the
  data, not the network.
- **Comments explain *why*.** The density is unusual on purpose: most of the non-obvious
  decisions here were paid for with a failure, and the comment is the receipt.

## Timezone

Containers default to UTC. Tools that ask Garmin about "today" then resolve to tomorrow
from late afternoon onward and come back empty. `TZ` is set from
`GARMIN_COACH_TIMEZONE`, which `scripts/deploy.py` pre-fills from your own machine, and
`tzdata` is installed in the image because the slim base does not ship it.
