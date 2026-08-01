# Deployment Plan — garmin-coach-mcp

**Status:** Deployed
**Created:** 2026-07-26
**Recipe:** AZD (Bicep)
**Subscription:** Visual Studio Enterprise Subscription (`<your-subscription-id>`)
**Location:** `<azure-region>` (proposed)

## Goal

Make the existing local stdio MCP server reachable from a phone as an authenticated
remote MCP server, so the Claude mobile app can query Garmin data as a custom connector
mid-workout. The PC must not need to be awake.

## 1. Workspace analysis

**Mode: MODIFY.** An existing, working Python package (`garmin_coach_mcp`, ~863 lines)
with a `pyproject.toml`, a venv, and no container or IaC. Nothing is deleted; the stdio
path stays intact so Claude Code keeps working exactly as it does today.

## 2. Requirements

| Requirement | Decision |
|---|---|
| Reachable when PC is off | Azure-hosted, always available |
| Cost | Minimal; scale-to-zero. Est. **~$5/mo**, covered by VS Enterprise credits |
| Traffic | Single user, a handful of requests/day |
| Auth | Must not be publicly callable — Garmin data + calendar-write tools |
| Token durability | Garmin OAuth token refreshes must survive restarts |
| Latency | Cold start acceptable (~10–30 s) in exchange for scale-to-zero |

## 3. Codebase scan

| Item | Finding |
|---|---|
| Language | Python ≥3.10 |
| Framework | `mcp` (FastMCP) ≥1.2.0, `garminconnect` ≥0.2.19 |
| Entry point | `garmin_coach_mcp.server:main` → `mcp.run()` (stdio) |
| Tools | 12 total — 9 read-only, 3 state-changing (`create_strength_workout`, `schedule_workout`, `delete_workout`) |
| State | Garmin OAuth token at `~/.garminconnect/garmin_tokens.json` (2.1 KB), refreshed in place by `garminconnect` |
| Auth model | None — relies on being a local stdio subprocess |

## 4. Recipe: AZD (Bicep)

**Rationale:** default recipe; single containerized service; `azd up` handles the
ACR build/push and registry-identity link. No existing IaC or Terraform in the repo.

## 5. Architecture

```
 iPhone ──► claude.ai ──► https://<app>.<region>.azurecontainerapps.io/<secret>/mcp
                                        │
                          ┌─────────────▼─────────────┐
                          │  Container App (min 0)    │
                          │  FastMCP streamable-http  │──► Garmin Connect
                          │  system-assigned identity │
                          └───────┬───────────┬───────┘
                                  │ AcrPull   │ volume mount
                             ┌────▼────┐  ┌───▼─────────────────┐
                             │   ACR   │  │ Azure Files share   │
                             │ (Basic) │  │ garmin_tokens.json  │
                             └─────────┘  └─────────────────────┘
```

| Component | Azure service | Notes |
|---|---|---|
| MCP server | Container Apps (Consumption) | 0.25 vCPU / 0.5 Gi, min 0 / max 1, ingress `targetPort 8080` |
| Image | Container Registry (Basic) | Pulled via system-assigned MI + AcrPull |
| Token store | Storage account + Azure Files share | Mounted at `/data/garmin`; survives scale-to-zero |
| Logs | Log Analytics workspace | ACA environment `appLogsConfiguration` |

### Code changes (`garmin_coach_mcp`)

1. **`server.py`** — `main()` picks transport from `GARMIN_COACH_TRANSPORT`
   (`stdio` default, `http` for Azure). HTTP mode builds the Starlette app from
   `mcp.streamable_http_app()`, wraps it in auth middleware, and serves with uvicorn.
2. **`http_app.py`** (new) — auth middleware + app assembly. Requires **either** a
   matching secret path prefix **or** `Authorization: Bearer <secret>`. The path form
   is what goes in the connector UI, since it works with any client that takes a URL.
3. **`garmin_client.py`** — no change; already honours the `GARMINTOKENS` env var,
   which will point at the mounted share.
4. **Read-only guard** — `GARMIN_COACH_READONLY=1` disables the four write tools.
   Defaults off, since changing workouts from the phone is a stated goal.

### Security posture

- Ingress is public by necessity (claude.ai must reach it) but gated on a 32-byte
  URL-safe secret stored as a Container Apps secret and never committed.
- Secret is generated at provision time (`newGuid()`-seeded) and surfaced as an output.
- ACR anonymous pull disabled; image pulled with managed identity, no admin user.
- **Known deviation from managed-identity-everywhere:** Azure Files volume mounts on
  Container Apps require the storage account key, so it is stored as an ACA secret.
  This is a platform constraint, not a choice.
- Rotating the secret = one `az containerapp secret set` + re-paste the URL.

### Cost

| Resource | Est. monthly |
|---|---|
| Container Apps (scale-to-zero, free grant covers this volume) | ~$0 |
| Container Registry Basic | ~$5 |
| Storage (Azure Files, <1 GB, transactions negligible) | ~$0.10 |
| Log Analytics (first 5 GB free) | ~$0 |
| **Total** | **~$5** |

## 6. Execution steps

| # | Step | Status |
|---|---|---|
| 0 | Restructure repo to src-layout (`src/`, `infra/`, `docs/`, `training/`, `tests/`) | Done |
| 1 | Add HTTP transport + secret gate (`config.py`, `http_app.py`) | Done |
| 2 | Dockerfile + `.dockerignore` | Done |
| 3 | `azure.yaml` | Done |
| 4 | Bicep: `main.bicep` + 5 modules | Done — `az bicep build` clean |
| 5 | Local verification | Done — see below |
| 6 | Hand off to **azure-validate** | Done — Validated |
| 7 | Hand off to **azure-deploy** (`azd up`) | Done |
| 8 | Upload `garmin_tokens.json` to the file share | Done — 2121 bytes on the share |
| 9 | Add custom connector on claude.ai; verify from phone | **Yours to do** |

### Local verification results

| Check | Result |
|---|---|
| `tests/test_http_gate.py` | 8/8 pass |
| Unauthenticated `/mcp` | 404 (not 401 — no endpoint disclosure) |
| Wrong / partial secret | 404 |
| Secret in path, and bearer token | Both accepted; path prefix stripped to `/mcp` |
| FastMCP session manager under the gate | Starts — confirms wrapping preserves the lifespan |
| MCP handshake (initialize → tools/list) | 200, 12 tools |
| `GARMIN_COACH_READONLY=1` | 9 tools; the 3 write tools absent from the manifest |
| Container: user / port / token dir | non-root `app`, 8080, `/data/garmin` writable |
| Container with no token mounted | Clean `garmin_not_authenticated`, no crash |
| Docker HEALTHCHECK | healthy |
| Image size | 298 MB |
| stdio path after restructure | Imports clean; transport still defaults to `stdio` |

## 7. Validation proof

| # | Check | Command | Result |
|---|---|---|---|
| 1 | azd installed | `azd version` | 1.28.1 (installed this session — was absent) |
| 2 | Bicep compiles | `az bicep build --file infra/main.bicep` | exit 0, no errors |
| 3 | azd authentication | `azd config set auth.useAzCliAuth true` → `azd auth login --check-status` | Logged in as you@example.com |
| 4 | Environment configured | `azd env get-values` | `garmin-coach` / `<azure-region>` / subscription set / `MCP_SECRET` set (43 chars) |
| 5 | Docker build context | `docker build -t garmin-coach-mcp:local .` | Succeeded, 298 MB |
| 6 | Container runtime | `docker run` + probes | Healthy; non-root `app`; `/data/garmin` writable |
| 7 | Secret gate unit tests | `python tests/test_http_gate.py` | 8/8 pass |
| 8 | MCP handshake over HTTP | initialize → tools/list | 200; 12 tools |
| 9 | Read-only mode | `GARMIN_COACH_READONLY=1` | 9 tools; write tools absent |
| 10 | **Provision preview** | `azd provision --preview --no-prompt` | ✅ 6 resources, 26 s, no errors |

### Preview output

```
Create : Resource group             : rg-<environment-name>
Create : Container App              : <your-app-name>
Create : Container Apps Environment : <your-environment>
Create : Container Registry         : <your-registry>
Create : Log Analytics workspace    : <your-workspace>
Create : Storage account            : <your-storage-account>
```

Matches the planned architecture exactly — no unintended resources.

### Resolved blocker (kept for the record)

The first three preview attempts failed with `disallowed by Azure ... without
authenticating through MFA`. Decoding the ARM access token showed `amr: ["pwd"]` —
password only. The account is a personal Microsoft account (`idp: live.com`), and
re-running `az login` kept being satisfied silently by SSO from the same cached
session, so it never produced an MFA claim.

Fixed by enabling two-step verification on the Microsoft account, then forcing an
interactive re-auth with `az logout` + `az login --use-device-code`. The resulting
token carried `amr: ["pwd", "mfa"]` and the preview succeeded immediately.

Worth knowing for next time: `az login` reporting success does **not** mean the token
can manage resources. Decode `amr` to check — it takes a second and is definitive,
where a provision attempt takes minutes to tell you the same thing.

**Status: Validated.** All 10 checks pass.

## Open risks

- **Garmin's API is unofficial.** A backend change breaks this in the gym, not just at
  the desk. Accepted, pre-existing.
- **Token expiry.** If Garmin invalidates the refresh token, re-run
  `garmin-coach-login` locally and re-upload the file. There is no interactive MFA
  path inside the container by design.
- **Connector auth.** If claude.ai's custom-connector flow demands a full OAuth 2.0
  authorization server rather than accepting a secret URL, that is a follow-up build.
  The secret-path design is chosen because it works with any URL-only client.

## 8. Deployment outcome

Live at `https://<your-app>.<region>.azurecontainerapps.io`
in `rg-<environment-name>` (<azure-region>).

Verified against live Garmin data through Azure: `garmin_status` returns connected,
`get_recovery()` with no arguments returns the correct local day, `list_activities`
returns real sessions. 12 tools exposed. Unauthenticated requests get 404.

### Defects found during deployment

| Symptom | Cause | Fix |
|---|---|---|
| All requests 421 Misdirected Request | FastMCP auto-enables DNS-rebinding protection with a localhost-only allowlist; ingress presents the public FQDN | Derive the FQDN in Bicep, pass as `GARMIN_COACH_ALLOWED_HOSTS`; protection stays on |
| First deploy: `UNAUTHORIZED` pulling from ACR | azd 1.28.1 did not create the registry-identity link the two-phase pattern says it would; `registries` was empty though AcrPull was granted | Declare `registries` explicitly in Bicep |
| `get_recovery()` empty after ~5pm Pacific | Container runs UTC, so "today" resolved to tomorrow | `TZ` env var (default `America/Los_Angeles`) + `tzdata` in the image |

Each was caught by testing through the real ingress rather than a port-forward. The
first two were invisible locally by construction — testing via `127.0.0.1` is exactly
the case the localhost allowlist permits.
