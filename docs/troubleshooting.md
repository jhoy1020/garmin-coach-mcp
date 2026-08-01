# Troubleshooting

Organised by **what you see**, because that is what you have when something breaks.

Run this first — it names the fix for each failure rather than making you guess:

```
python scripts/doctor.py            # local
python scripts/doctor.py --remote   # the Azure deployment
```

---

## `garmin_not_authenticated`

The Garmin token is missing or expired.

```
python scripts/setup_local.py --force-login
python scripts/seed_token.py          # hosted only, afterwards
```

Garmin invalidates refresh tokens periodically, so expect this every few weeks. There is
no interactive MFA path inside a container by design — you always log in locally and
seed the token up.

---

## `garmin-coach` is missing from `claude mcp list`

```
python scripts/setup_local.py
```

## Tools stopped working after moving or renaming the folder

The registration still points at the old path.

```
python scripts/setup_local.py --force
```

`doctor.py` catches this specifically — it checks that the registered command points at
*this* checkout, not just that a registration exists.

---

## Strength tools return nothing

Not a bug. `get_exercise_sets` and `get_strength_history` need the session logged as a
**Strength** activity **with weights** on the watch. A lifting session recorded as
"Cardio" or "Other", or logged without weights, genuinely has no set data.

---

## `421 Misdirected Request` on every hosted request

FastMCP turns on DNS-rebinding protection automatically, and its default allowlist is
**localhost only**. Behind Container Apps ingress the `Host` header is the public FQDN,
so the SDK rejected everything before any of this project's code ran.

It passed locally *precisely because* local testing goes through `127.0.0.1` — the one
case the default allows.

Fixed by naming the host rather than disabling the protection: the Bicep derives the
FQDN and passes it as `GARMIN_COACH_ALLOWED_HOSTS`. The SDK's matcher understands exact
hosts and a trailing `:*` port wildcard only — `*.example.com` does **not** work, so it
must be the full FQDN.

---

## `AADSTS9010010` / `invalid_target` during sign-in

Entra's v2.0 endpoint rejects any request carrying both `resource` and a v2-style
`scope`. The MCP specification *requires* clients to send `resource`.

This is why `oauth_broker.py` exists: it speaks OAuth 2.1 to the client, accepting
`resource`, and plain OIDC to Entra, not forwarding the parameter Entra objects to. The
same collision breaks Microsoft's own Azure DevOps, Dataverse and Power BI MCP servers.

**Do not try to remove the broker.** No configuration on either side resolves this.

---

## `AADSTS50011: redirect URI does not match`

The Entra app is missing `<public-url>/oauth/callback`.

```
python scripts/entra_app.py
```

This is the likeliest hosted failure, because the redirect URI depends on an FQDN that
only exists after the first provision. `doctor.py --remote` checks for it explicitly.

---

## Sign-in succeeds but every token is rejected

Check `requestedAccessTokenVersion` is **2** on the app registration. Left at the v1
default, Entra issues tokens whose `iss` does not match the `/v2.0` issuer `oauth.py`
pins, and validation fails with nothing pointing at the cause.

```
python scripts/entra_app.py
```

---

## The endpoint hangs, or the container restarts forever

Two known causes:

**1. `azd provision` was run without `azd deploy`.** Provision resets the Container App
to a placeholder image that listens on port 80 while `targetPort` is 8080, so activation
fails and every request hangs. Always follow provision with deploy:

```
azd deploy --no-prompt
```

`scripts/deploy.py` and `scripts/rotate_secrets.py` always do both.

**2. The configuration is one the server refuses.** `config.py` exits rather than start
in an unsafe state, and Container Apps restarts it forever. Check the log:

```
az containerapp logs show -n <app> -g <rg> --tail 30 --type console
```

`Configuration error: …` names the exact problem. The two common ones are
`ENTRA_TENANT_ID` set with `BROKER_SECRET` empty, and access logging enabled while a
shared secret is configured.

---

## `UNAUTHORIZED` pulling the image from ACR

The documented two-phase pattern says to omit the `registries` block from Bicep because
`azd deploy` configures the registry-identity link itself. On azd 1.28.1 it did not, and
the Container App was left with an empty `registries` block while the `AcrPull` role
assignment was correctly in place.

The template now declares the block explicitly. This does **not** reintroduce the
circular dependency the pattern warns about — that concerns the *role assignment*, which
still lives in its own module applied afterwards.

---

## `disallowed by Azure … authenticating through MFA`

Your Azure session has no MFA claim. Managing resources requires it.

```
az login
```

and complete the browser prompt. `scripts/deploy.py` decodes the token during preflight
and warns about this before spending twenty minutes provisioning.

---

## Hosted tools return nothing for "today", but work with an explicit date

Containers run UTC. Asking for today's recovery at 7pm local queries **tomorrow's** date
and comes back empty.

Set the container's timezone:

```
azd env set GARMIN_COACH_TIMEZONE <IANA-zone>    # e.g. Europe/London
azd provision && azd deploy
```

`scripts/deploy.py` pre-fills this from your own machine. The image installs `tzdata`
because the slim base omits it — without the package, setting `TZ` silently does nothing.

---

## `429 Too Many Requests` from the broker endpoints

Rate limiting is working. `/register`, `/authorize`, `/token` and the discovery
documents are unauthenticated by necessity, so they are capped. The defaults are
generous enough that a real session handshake never trips them; a script will.

Note that being rate-limited on a *gated* path returns 404, not 429 — deliberately, so
the limiter does not confirm to a scanner that something is listening.

---

## `413` from `/register` or `/token`

The request body exceeded 16 KiB. Both endpoints are unauthenticated, so the body is
capped before it is buffered.

---

## The commit hook does nothing

```
python scripts/install_hooks.py
```

Hooks are per-clone and off by default. The hook resolves an interpreter itself, because
a bare `python` is the Microsoft Store stub on a stock Windows install.

If it reports `git listed no files — refusing to pass vacuously`, that is the scanner
failing closed: it could not enumerate its inputs, so it will not claim success.

---

## Reporting a bug

```
python scripts/doctor.py --json --all
```

Safe to paste — secrets are reported as set/unset, never printed. Review it before
posting anyway.
