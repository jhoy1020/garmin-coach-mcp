# Hosted setup — Azure + your phone

Goal: ask Garmin questions from your phone, mid-workout, with your PC switched off.

The local stdio setup ([local-setup.md](local-setup.md)) can't do this — Claude Code
launches that server as a subprocess on your machine. Hosted mode runs the same code as
a container in Azure and exposes it over HTTPS, so the Claude mobile app can reach it as
a custom connector.

## What gets created

| Resource | Why | Cost |
|---|---|---|
| Container App (scale-to-zero) | Runs the server | ~$0 — inside the monthly free grant at this volume |
| Container Registry (Basic) | Holds the image | ~$5/mo |
| Storage account + 1 GB file share | Keeps the Garmin token across restarts | ~$0.10/mo |
| Log Analytics workspace | Container logs | ~$0 — first 5 GB/mo free |

About **$5/month**, dominated by the registry. A Visual Studio subscription's monthly
Azure credit covers it.

## Prerequisites

- Docker Desktop running (the image is built locally, then pushed)
- `az` and `azd` installed and logged in
- **MFA on your Azure login.** Managing resources requires it; a session without MFA
  fails at provision time with `disallowed by Azure ... authenticating through MFA`.
  Fix with `az login` and complete the prompt in the browser.
- A working local setup — you need `~/.garminconnect/garmin_tokens.json` to exist
  before the hosted server can authenticate to Garmin.

## 1. Provision and deploy

```powershell
azd env new <environment-name> --subscription <subscription-id> --location <azure-region>
azd env set MCP_SECRET (python -c "import secrets; print(secrets.token_urlsafe(32))")
azd up
```

`azd up` provisions the infrastructure, builds the image, pushes it to the registry,
and rolls it onto the Container App.

On the first provision the app runs a placeholder image and will return errors until
`azd deploy` swaps in the real one — that is expected, not a fault.

## 2. Seed the Garmin token

The container starts with an empty token directory, so every tool returns
`garmin_not_authenticated` until you upload the token from your PC.

```powershell
$acct  = azd env get-value GARMIN_TOKEN_STORAGE_ACCOUNT
$share = azd env get-value GARMIN_TOKEN_FILE_SHARE
$key   = az storage account keys list --account-name $acct --query "[0].value" -o tsv

az storage file upload `
  --account-name $acct --account-key $key `
  --share-name $share `
  --source "$env:USERPROFILE\.garminconnect\garmin_tokens.json"
```

Restart the app so it picks the token up:

```powershell
az containerapp revision restart `
  --name (azd env get-value SERVICE_SERVER_NAME) `
  --resource-group (azd env get-value AZURE_RESOURCE_GROUP)
```

**Why a file share rather than baking the token into the image or a secret:**
`garminconnect` refreshes the OAuth token and rewrites this file in place. A container's
own filesystem is discarded when the app scales to zero, so a refreshed token would be
lost and you would be redoing the login every few weeks. The share makes refreshes
durable.

## 3. Build the connector URL

```powershell
$base   = azd env get-value SERVICE_SERVER_URI
$secret = azd env get-value MCP_SECRET
"$base/$secret/mcp"
```

Sanity-check it before wiring anything up:

```powershell
curl "$base/healthz"                        # -> {"status":"ok"}
curl -i "$base/mcp"                         # -> 404, no secret supplied
```

## 4. Sign-in with your Microsoft account

Access is gated on **you authenticating as you@example.com**, not on knowing a
URL. Two independent gates, either sufficient on its own:

- **Entra** — the enterprise app has *Assignment required*, with exactly one user
  assigned. Nobody else in the tenant can obtain a token at all.
- **This server** — every token's `oid` claim is checked against an allowlist. A
  validly-issued token for any other user is rejected with a 401.

Tokens are verified strictly: signature against Entra's published keys, plus issuer,
audience and expiry. Skipping audience validation is the classic mistake — it would let
a token minted for any other application be replayed here.

| Setting | Value |
|---|---|
| Tenant | `<your-tenant-id>` |
| App (client) ID | `<your-entra-client-id>` |
| Scope | `api://<your-entra-client-id>/mcp.access` |
| Allowed user | `<your-object-id>` (the account owner) |
| Discovery | `GET /.well-known/oauth-protected-resource` (unauthenticated, by design) |

Verify from a terminal any time:

```powershell
$app = "<your-entra-client-id>"
$tok = az account get-access-token --scope "api://$app/.default" --query accessToken -o tsv
curl -H "Authorization: Bearer $tok" "$(azd env get-value SERVICE_SERVER_URI)/healthz"
```

**To allow another person:** assign them to the enterprise app **and** add their object
ID to `ALLOWED_USER_OIDS`. Both are required; neither alone grants access.

**Client secrets expire.** `python scripts/doctor.py --remote` reads the real
expiry from Microsoft Graph and warns when it is inside 60 days. Rotate with
`python scripts/rotate_secrets.py --entra`; no client-side change is needed.

## Network restriction

**Ingress is currently open to the internet.** The `allowedClientCidrs` parameter in
`infra/modules/container-app.bicep` exists but is left empty, because restricting it to
Anthropic's published egress range (`160.79.104.0/21`) broke the connector. Assume
anything on the internet can reach the endpoint and get a `401` from it; authentication
is what protects the data, not the network.

Because ingress is open, these endpoints answer unauthenticated by necessity — they are
how a client learns where to sign in and completes a sign-in:

`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`,
`/register`, `/authorize`, `/token`, `/oauth/callback`

`/register` is RFC 7591 dynamic client registration and accepts a registration from
anyone. What keeps that from being useful to an attacker is the redirect-host allowlist
(`GARMIN_COACH_ALLOWED_REDIRECT_HOSTS`, default `claude.ai,claude.com` plus loopback):
an authorization code can only ever be delivered to a host on that list, so registering
a callback you control is not possible. **Do not set it to `*`** — that restores RFC
7591's open behaviour and with it a working phishing path against your own account.

If you do want the network restriction back, pass a real value from `infra/main.bicep`
and confirm the connector still works end to end:

```powershell
az containerapp ingress access-restriction set -n <app> -g $(azd env get-value AZURE_RESOURCE_GROUP) `
  --rule-name temp --ip-address "$(curl -s https://api.ipify.org)/32" --action Allow
az containerapp ingress access-restriction remove -n <app> -g $(azd env get-value AZURE_RESOURCE_GROUP) --rule-name temp
```

## 4b. Add it to Claude

In your **claude.ai connector settings**, add a custom connector pointing at the
`/<secret>/mcp` URL from step 3. Once it's connected there, the Claude mobile app
picks it up — there is no separate app to install.

The secret is the credential. Anyone with that URL can read your Garmin data and, unless
you set `GARMIN_COACH_READONLY`, change your workout calendar. Treat it like a password:
don't paste it into a shared document, and rotate it if it leaks.

## Rotating the secret

```powershell
azd env set MCP_SECRET (python -c "import secrets; print(secrets.token_urlsafe(32))")
azd provision
```

Then update the URL in the connector settings. The old URL stops working immediately.

## Operating it

**Read the logs**

```powershell
az containerapp logs show `
  --name (azd env get-value SERVICE_SERVER_NAME) `
  --resource-group (azd env get-value AZURE_RESOURCE_GROUP) --follow
```

**Ship a code change** — `azd deploy` (skips provisioning).

**Turn off the write tools**

```powershell
azd env set GARMIN_COACH_READONLY true
azd provision
```

The three workout-writing tools then disappear from the manifest entirely rather than
failing when called.

**Remove cold starts** — the app scales to zero, so the first request after an idle
period waits roughly 10–30 seconds. To keep one replica warm, set `minReplicas: 1` in
[infra/modules/container-app.bicep](../infra/modules/container-app.bicep) and re-run
`azd provision`. That costs roughly $10–15/month.

**Tear it all down** — `azd down --purge`.

## When the Garmin token expires

Garmin will eventually invalidate the refresh token. Every tool starts returning
`garmin_not_authenticated`. There is no interactive MFA path inside the container by
design, so the fix is to re-run the login locally and repeat step 2:

```powershell
.\.venv\Scripts\garmin-coach-login.exe
```

## Things that bit us, and why the fix is where it is

**Every request returned 421 Misdirected Request.** FastMCP enables DNS-rebinding
protection automatically and its default allowlist is localhost only. Behind Container
Apps ingress the `Host` header is the public FQDN, so the SDK rejected everything before
any of our code ran. It passed locally precisely *because* local testing goes through
`127.0.0.1`.

Fixed by naming the host rather than disabling the protection: the Bicep derives the
FQDN from the app name plus the environment's default domain and passes it as
`GARMIN_COACH_ALLOWED_HOSTS`. The SDK's matcher only understands exact hosts and a
trailing `:*` port wildcard — `*.example.com` does **not** work, so it has to be the
full FQDN.

**The first deploy failed with `UNAUTHORIZED` pulling from ACR.** The documented
two-phase pattern says to leave the `registries` block out of Bicep because `azd deploy`
configures the registry-identity link itself. On azd 1.28.1 it did not, and the
container app was left with an empty `registries` block while the AcrPull role
assignment was correctly in place. The template now declares the block explicitly. This
does not reintroduce the circular dependency the pattern warns about — that concerns the
*role assignment*, which still lives in its own module applied afterwards.

**Tools that default to "today" returned nothing after 5pm.** Containers run UTC. Asking
for today's recovery at 7pm Pacific queried tomorrow's date and came back empty, while
passing an explicit date worked fine. The container now sets `TZ` (default
`America/Los_Angeles`, a `timeZone` parameter on the container-app module) and the image
installs `tzdata`, which the slim base omits — without the package, setting `TZ` silently
does nothing.

## Design notes

- **`maxReplicas` is 1 on purpose.** Two replicas would each hold their own Garmin
  client and could interleave writes to the single shared token file and corrupt it.
- **Unauthenticated requests get 404, not 401.** A 401 confirms to a scanner that
  something real is listening and only a key is missing.
- **The storage account allows shared-key access**, which is normally worth disabling.
  Azure Files volume mounts on Container Apps authenticate with the account key and
  have no managed-identity path today; turning it off breaks the mount. The key is held
  as a Container Apps secret and never leaves the environment.
- **Ingress is public** because claude.ai reaches the connector from its own servers.
  Access control is the shared secret the app enforces, not the network boundary.
