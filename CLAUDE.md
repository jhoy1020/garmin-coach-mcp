# garmin-coach-mcp — context for agents

An MCP server exposing one person's Garmin Connect data as tools. Runs locally over
stdio, or hosted on Azure Container Apps behind Microsoft Entra sign-in.

If someone is setting this up, ask which they want — local takes about two minutes,
hosted takes about twenty and costs ~$5/month.

## THIS REPOSITORY IS PUBLIC

Read this section before writing to any tracked file.

**Never commit any of these.** They are not credentials, but they identify the author
and are useless to a reader:

- a path containing a real username — `C:\Users\<name>`, `/home/<name>`
- an absolute path into someone's checkout — derive from `repo_root()` instead
- a real resource-group name, an Azure region inside a command, or a Container Apps
  FQDN
- a tenant, subscription, client or object GUID
- an email address, or a real credential expiry date

Use `<placeholder>` in docs, and derive at runtime in code. `python scripts/check_secrets.py`
enforces this and runs as a pre-commit hook; CI runs it too. A justified exception uses
a per-line `# check-secrets: allow personal` pragma, never a file-wide allowlist.

**Secrets live in exactly two places, both gitignored:** `.azure/<env>/.env` and
`~/.garminconnect`. Nothing else. Do not create a third.

**Never print secrets into the conversation.** In particular, do not run
`azd env get-values` — it prints three live credentials. Use `python scripts/doctor.py`,
which reports secrets as set/unset, or `--connector-url` when the URL is actually needed.

**Never ask the user for their Garmin password.** Hand them the interactive login
(`python scripts/setup_local.py`) and let them type it into their own terminal.

## The command is a script

Do not hand the user `az` or `azd` incantations to paste. Run the script; if a script
cannot do it, extend the script. Prose that drifts from reality is the specific failure
this repo already had.

| Task | Command |
|---|---|
| Set up locally | `python scripts/setup_local.py` |
| Diagnose anything | `python scripts/doctor.py` / `--remote` / `--json` |
| Deploy to Azure | `python scripts/deploy.py` |
| Register the Entra app | `python scripts/entra_app.py` |
| Upload the Garmin token | `python scripts/seed_token.py` |
| Rotate a secret | `python scripts/rotate_secrets.py --help` |
| Get the connector URL | `python scripts/doctor.py --connector-url` |
| Check before committing | `python scripts/check_secrets.py` |

Scripts are stdlib-only and derive every path from `scripts/_common.py:repo_root()`.

## Layout

| File | Role |
|---|---|
| `server.py` | Tool definitions; write tools registered late so `GARMIN_COACH_READONLY` can omit them |
| `config.py` | Reads the environment once; **refuses to start** on unsafe combinations |
| `http_app.py` | `SecretGate` — the auth ladder every hosted request passes through |
| `oauth.py` | Validates Entra tokens (direct path) |
| `oauth_broker.py` | A small OAuth 2.1 server — **this is the path real clients use** |
| `ratelimit.py` | Token buckets for the unauthenticated endpoints |
| `garmin_client.py`, `analysis.py`, `strength_workout.py` | Garmin client, pure helpers, workout JSON |

See [docs/architecture.md](docs/architecture.md) for why the broker exists and how the
auth ladder is ordered.

## Environment variable names differ by layer

This trips up everyone, including agents. The same value has three names:

| Runtime (container, `.env.example`) | azd env / `main.parameters.json` | Bicep param |
|---|---|---|
| `GARMIN_COACH_TENANT_ID` | `ENTRA_TENANT_ID` | `entraTenantId` |
| `GARMIN_COACH_CLIENT_ID` | `ENTRA_CLIENT_ID` | `entraClientId` |
| `GARMIN_COACH_ALLOWED_OIDS` | `ALLOWED_USER_OIDS` | `allowedUserOids` |
| `GARMIN_COACH_ENTRA_CLIENT_SECRET` | `ENTRA_CLIENT_SECRET` | `entraClientSecret` |
| `GARMIN_COACH_BROKER_SECRET` | `BROKER_SECRET` | `brokerSecret` |
| `GARMIN_COACH_SECRET` | `MCP_SECRET` | `mcpSecret` |
| `GARMIN_COACH_PUBLIC_URL` | *(derived from the FQDN)* | — |

`azd env set` takes the **middle** column. Six values in total: four enable sign-in,
and the broker needs two more — but since the broker is the only path an MCP client can
actually use, treat all six as one set.

## Conventions

- Python 3.10+. `scripts/` is stdlib-only.
- **Comments here explain *why*, and are load-bearing.** The density is unusual on
  purpose: most non-obvious decisions were paid for with a failure and the comment is
  the receipt. Do not strip them as noise, and do not "tidy" them into restating the
  code.
- Tests run under pytest and as `python tests/<file>.py`. Keep both working.
- A security fix lands with a test that was *verified to fail* without it.

## Rails

Confirm with the user before: `azd down`, `az ad app delete`, `az containerapp delete`,
`git push --force`, or any history rewrite.

Never do these without an explicit, informed request:

- set `GARMIN_COACH_ALLOWED_REDIRECT_HOSTS=*` — it re-opens an authorization-code
  phishing path against the owner's own account
- remove the audience (`aud`) check or `_same_origin`
- disable the MCP SDK's DNS-rebinding protection (name the hosts instead)
- turn on `GARMIN_COACH_ACCESS_LOG` while `GARMIN_COACH_SECRET` is set — the server
  refuses to start in that state, deliberately

`create_strength_workout`, `schedule_workout` and `delete_workout` change the user's
real Garmin calendar. Confirm before calling them, and mention `delete_workout` as the
undo.

## Known traps

Each of these cost real time; see [docs/troubleshooting.md](docs/troubleshooting.md).

- **421 Misdirected Request** — FastMCP's DNS-rebinding allowlist defaults to localhost.
- **`AADSTS9010010`** — Entra rejects `resource` + a v2 `scope`. This is why the broker
  exists; do not try to "simplify" it away.
- **Redirect URI chicken-and-egg** — it needs an FQDN that only exists after the first
  provision. `deploy.py` phases around it; do not register the Entra app first.
- **`azd provision` alone takes the site down** — it resets the app to a placeholder
  image. Always follow with `azd deploy`.
- **`requestedAccessTokenVersion` must be 2** — otherwise `oauth.py` rejects every token
  with no useful error.
- **Container TZ** — defaults to UTC, which makes "today" wrong from late afternoon.
- **MFA** — an Azure session without an `mfa` claim fails partway through provisioning.

## Skills

`.claude/skills/` has task-specific guidance: `garmin-local-setup`,
`garmin-azure-deploy`, `garmin-repo-hygiene`, `garmin-coach-usage`.
