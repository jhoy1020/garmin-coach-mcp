# Security

What protects this, what doesn't, and what to do when something leaks.

## What is at stake

The Garmin OAuth token. It is long-lived, it refreshes itself, and it grants access to
the account — activities, sleep, body metrics — plus the ability to write workouts to
the calendar. That token is the thing worth protecting; the server is just the path to
it.

## Threat model

**In scope:** anyone on the internet who finds the endpoint, and anyone who obtains a
URL or token that was meant to stay private. Ingress is public, so assume the endpoint
is found.

**Out of scope:** an attacker with your Azure subscription credentials, or code
execution on your machine. Both already have the token by easier routes.

## The gates

Hosted requests pass through `SecretGate`, which tries credentials cheapest-first —
[architecture.md](architecture.md) explains why that ordering is itself a security
property. Two independent gates guard sign-in, either sufficient alone:

1. **Entra** — the enterprise app has *Assignment required*, with exactly one user
   assigned. Nobody else in the tenant can obtain a token at all.
2. **This server** — every token's `oid` is checked against an allowlist, on every
   request *and* again on every refresh, so revoking access does not wait an hour.

Token validation is strict: signature against Entra's published keys, plus issuer,
audience and expiry, and the `mcp.access` scope. Skipping the audience check is the
classic mistake — it would let a token minted for any other application be replayed
here.

Unauthenticated requests get a bare **404**, not a 401, because a 401 confirms to a
scanner that something real is listening.

## The shared secret is optional, and should stay off

`GARMIN_COACH_SECRET` lets a client authenticate with a string in the URL path or a
bearer header. It exists for URL-only clients.

**It is accepted *in addition to* a valid Entra token, so it never adds security.** It
only adds a second credential that can leak — and because it can travel in the request
path, it is the reason access logging has to stay off: uvicorn writes the full request
line to stdout, from where Container Apps ships it to Log Analytics in plaintext,
readable with far weaker permissions than the secret itself warrants.

`config.py` refuses to start with both set. With Entra working, leave the secret unset:

```
python scripts/rotate_secrets.py --remove-mcp
```

## The redirect-host allowlist

`/register` is RFC 7591 dynamic client registration and accepts a registration from
anyone — that is what the standard is. The allowlist
(`GARMIN_COACH_ALLOWED_REDIRECT_HOSTS`, default `claude.ai,claude.com` plus loopback)
is what makes that harmless.

Without it: a stranger registers their own callback, sends you a link to **your own**
`/authorize`, you see a normal Microsoft sign-in and approve it, and the authorization
code is delivered to them. PKCE does not help — they generated the challenge. They then
hold a token for your account.

**Never set it to `*`.** The server refuses unless `GARMIN_COACH_ALLOW_ANY_REDIRECT_HOST`
is also set, specifically so it cannot happen by accident.

## Known and accepted exposures

- **Ingress is open to the internet.** An IP allowlist was tried and broke the
  connector. Authentication protects the data, not the network.
- **The storage account is reachable from any network**, and the account key is the only
  control on it. Container Apps mounts Azure Files over SMB with an account key and has
  no managed-identity path, and a Consumption-profile environment without VNet
  integration has no stable outbound IP to allowlist. Closing it needs VNet integration;
  `infra/modules/storage.bicep` has an `allowedIpRules` parameter for when that happens.
- **Refresh-token replay is detected only within one container's lifetime.** Rotation is
  enforced with an in-memory set of spent token ids, which a restart forgets.
- **Garmin's API is unofficial.** Not a vulnerability, but a change on their side can
  break this without warning.

## Rotating

```
python scripts/rotate_secrets.py --help
```

They are not equivalent, and the script says so before acting:

| Secret | Effect of rotating |
|---|---|
| `BROKER_SECRET` | Signs every token this server issues. **Ends every session and invalidates every client registration.** You re-authorise the connector. |
| Entra client secret | No client-side change. Nobody is signed out. |
| `MCP_SECRET` | Changes the connector URL. Better: remove it. |

`doctor.py --remote` reads the Entra secret's real expiry from Microsoft Graph and warns
inside 60 days — which is why no document in this repo states an expiry date.

## Publishing

This repository is public. Two classes of problem:

- **Credentials** — client secrets, JWTs, storage keys, private keys.
- **Personal data** — usernames in paths, absolute checkout paths, real resource groups,
  regions, GUIDs, FQDNs, emails, credential expiry dates.

`python scripts/check_secrets.py` blocks both, runs as a pre-commit hook, and runs in
CI. It fails closed: if it cannot enumerate its inputs it exits non-zero rather than
reporting "all clear".

Secrets live in exactly two gitignored places: `.azure/<env>/.env` and
`~/.garminconnect`. Do not create a third, and do not run `azd env get-values` in a
shared session — it prints three live credentials. `doctor.py` reports them as set or
unset instead.

**If something leaks: rotate first, then decide about history.** Rewriting history does
not un-leak anything already pushed to a public repository.

## Reporting a vulnerability

Open a private security advisory on the GitHub repository rather than a public issue.
If you find personal data in this repo, report it the same way.
