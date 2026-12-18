#!/usr/bin/env python
"""Create and configure the Microsoft Entra application this server signs in against.

    python scripts/entra_app.py

This was the single biggest gap in the project: the hosted setup needs an app
registration with six specific properties, and none of it was written down anywhere —
not as portal steps, not as commands. All of it is scriptable, so it is scripted.

What the app ends up with, and why each part is needed:

  1. A **Web** platform redirect URI at `<public-url>/oauth/callback`. Web, not SPA:
     the broker exchanges the code from a confidential client using a client secret.
  2. `api://<app-id>` as the Application ID URI, and an `mcp.access` delegated scope.
     The broker does not use these — but `oauth.py`'s direct-token path does, and the
     RFC 9728 discovery document advertises the scope.
  3. `requestedAccessTokenVersion = 2`. A silent hard requirement: `oauth.py` pins the
     `/v2.0` issuer and expects a bare-GUID audience. Left at the v1 default, Entra
     issues tokens that fail issuer validation with no useful error.
  4. A client secret, captured once and written to the azd environment.
  5. `appRoleAssignmentRequired` on the service principal, plus your own assignment —
     so nobody else in the tenant can obtain a token at all.
  6. Your object id in `ALLOWED_USER_OIDS`, which the server checks on every request.

Find-or-create throughout, so re-running is safe. The one exception is the client
secret, which is only created when absent or when `--rotate-secret` is passed.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import (  # noqa: E402
    CommandError,
    azd_env_get,
    azd_env_set,
    azd_env_values,
    die,
    generate_secret,
    ok,
    repo_root,
    require_tools,
    run,
    run_json,
    skip,
    step,
    warn,
)

SCOPE_NAME = "mcp.access"
GRAPH = "https://graph.microsoft.com/v1.0"
# The well-known "default access" app role, used for user assignment.
DEFAULT_ACCESS_ROLE = "00000000-0000-0000-0000-000000000000"


def _graph(method: str, url: str, body: dict | None = None):
    cmd = ["az", "rest", "--method", method, "--url", url]
    if body is not None:
        cmd += ["--body", json.dumps(body), "--headers", "Content-Type=application/json"]
    return run_json(cmd)


def find_or_create_app(display_name: str, client_id: str = "") -> dict:
    # The azd environment's ENTRA_CLIENT_ID is the authority on which app this
    # deployment uses. Looking up by display name alone once created a second,
    # secret-less app because the existing one had been named differently, and then
    # pointed the server at it — breaking sign-in on a routine redeploy.
    if client_id:
        step(f"Application registration: {client_id} (from ENTRA_CLIENT_ID)")
        app = run_json(["az", "ad", "app", "show", "--id", client_id, "-o", "json"])
        if not app:
            die(
                f"ENTRA_CLIENT_ID names an app that could not be read ({client_id}). "
                "Check `az login` is on the right tenant. Refusing to create a new one, "
                "since that would silently change which app signs users in; clear "
                "ENTRA_CLIENT_ID in the azd environment if a new app is really wanted."
            )
        skip(f"reusing existing app {app['appId']}")
        return app

    step(f"Application registration: {display_name!r}")
    apps = run_json(
        ["az", "ad", "app", "list", "--display-name", display_name, "-o", "json"]
    ) or []
    if len(apps) > 1:
        die(
            f"{len(apps)} applications are named {display_name!r}. Delete the extras or "
            "pass --name with something unique; this script will not guess."
        )
    if apps:
        skip(f"reusing existing app {apps[0]['appId']}")
        return apps[0]

    app = run_json([
        "az", "ad", "app", "create",
        "--display-name", display_name,
        "--sign-in-audience", "AzureADMyOrg",
        "-o", "json",
    ])
    if not app:
        die("could not create the application (are you signed in with `az login`?)")
    ok(f"created app {app['appId']}")
    return app


def ensure_identifier_uri(app: dict) -> None:
    step("Application ID URI")
    wanted = f"api://{app['appId']}"
    if wanted in (app.get("identifierUris") or []):
        skip(wanted)
        return
    run(["az", "ad", "app", "update", "--id", app["appId"], "--identifier-uris", wanted])
    ok(wanted)


def ensure_scope(app: dict) -> None:
    step(f"Delegated scope: {SCOPE_NAME}")
    api = app.get("api") or {}
    existing = api.get("oauth2PermissionScopes") or []
    if any(s.get("value") == SCOPE_NAME for s in existing):
        skip("already exposed")
    else:
        # Derive the scope id from the app id so a re-run cannot mint a duplicate.
        scope_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{app['appId']}/{SCOPE_NAME}"))
        scope = {
            "id": scope_id,
            "value": SCOPE_NAME,
            "type": "User",
            "isEnabled": True,
            "adminConsentDisplayName": "Access the Garmin Coach MCP server",
            "adminConsentDescription": "Allows the signed-in user to call the MCP server.",
            "userConsentDisplayName": "Access your Garmin data through this server",
            "userConsentDescription": "Allows this app to read your Garmin data on your behalf.",
        }
        body = {"api": {**api, "oauth2PermissionScopes": existing + [scope]}}
        _graph("PATCH", f"{GRAPH}/applications(appId='{app['appId']}')", body)
        ok(f"exposed api://{app['appId']}/{SCOPE_NAME}")

    # Token version 2 — the requirement that produces no useful error when wrong.
    step("Access token version")
    current = (app.get("api") or {}).get("requestedAccessTokenVersion")
    if current == 2:
        skip("already v2")
        return
    fresh = _graph("GET", f"{GRAPH}/applications(appId='{app['appId']}')") or {}
    api_now = fresh.get("api") or {}
    _graph(
        "PATCH",
        f"{GRAPH}/applications(appId='{app['appId']}')",
        {"api": {**api_now, "requestedAccessTokenVersion": 2}},
    )
    ok("requestedAccessTokenVersion = 2")


def ensure_redirect_uri(app: dict, redirect_uri: str) -> None:
    step("Redirect URI")
    fresh = _graph("GET", f"{GRAPH}/applications(appId='{app['appId']}')") or {}
    web = fresh.get("web") or {}
    uris = list(web.get("redirectUris") or [])
    if redirect_uri in uris:
        skip(redirect_uri)
        return
    # Merge, never replace: the app may legitimately serve more than one deployment.
    uris.append(redirect_uri)
    _graph(
        "PATCH",
        f"{GRAPH}/applications(appId='{app['appId']}')",
        {"web": {**web, "redirectUris": uris}},
    )
    ok(f"added {redirect_uri}")


def ensure_service_principal(app: dict, assignment_required: bool) -> dict:
    step("Service principal")
    sps = run_json(
        ["az", "ad", "sp", "list", "--filter", f"appId eq '{app['appId']}'", "-o", "json"]
    ) or []
    if sps:
        sp = sps[0]
        skip(f"exists ({sp['id']})")
    else:
        sp = run_json(["az", "ad", "sp", "create", "--id", app["appId"], "-o", "json"])
        if not sp:
            die("could not create the service principal")
        ok(f"created {sp['id']}")

    step("Assignment required")
    if not assignment_required:
        warn("skipped — anyone in the tenant may request a token (allowlist still applies)")
        return sp
    if sp.get("appRoleAssignmentRequired"):
        skip("already required")
    else:
        _graph("PATCH", f"{GRAPH}/servicePrincipals/{sp['id']}",
               {"appRoleAssignmentRequired": True})
        ok("only assigned users may sign in")
    return sp


def assign_current_user(sp: dict) -> str:
    step("User assignment")
    me = run_json(["az", "ad", "signed-in-user", "show", "-o", "json"])
    if not me:
        die("could not read the signed-in user — run `az login` first")
    oid = me["id"]

    existing = _graph("GET", f"{GRAPH}/servicePrincipals/{sp['id']}/appRoleAssignedTo") or {}
    for assignment in existing.get("value", []):
        if assignment.get("principalId") == oid:
            skip(f"{me.get('userPrincipalName', oid)} is already assigned")
            return oid

    _graph(
        "POST",
        f"{GRAPH}/servicePrincipals/{sp['id']}/appRoleAssignedTo",
        {"principalId": oid, "resourceId": sp["id"], "appRoleId": DEFAULT_ACCESS_ROLE},
    )
    ok(f"assigned {me.get('userPrincipalName', oid)}")
    return oid


def ensure_client_secret(app: dict, rotate: bool, years: int, show: bool) -> str | None:
    step("Client secret")
    existing = azd_env_get("ENTRA_CLIENT_SECRET")
    if existing and not rotate:
        skip("one is already stored in the azd environment (--rotate-secret to replace)")
        return None

    result = run_json([
        "az", "ad", "app", "credential", "reset",
        "--id", app["appId"],
        "--append",
        "--years", str(years),
        "--display-name", "garmin-coach-mcp",
        "-o", "json",
    ])
    if not result or "password" not in result:
        die("could not create a client secret")
    secret = result["password"]
    ok(f"created, valid for {years} year(s)")
    if show:
        print(f"     {secret}")
    else:
        print(f"     ****{secret[-4:]}  (stored in the azd environment)")
    return secret


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--name", default="Garmin Coach MCP", help="app display name")
    parser.add_argument("--redirect-uri", help="defaults to <SERVICE_SERVER_URI>/oauth/callback")
    parser.add_argument("--no-assignment-required", action="store_true",
                        help="do not require app-role assignment (not recommended)")
    parser.add_argument("--rotate-secret", action="store_true")
    parser.add_argument("--secret-years", type=int, default=2)
    parser.add_argument("--show-secret", action="store_true", help="print the secret value")
    parser.add_argument("--no-write-azd-env", action="store_true")
    args = parser.parse_args(argv)

    require_tools("az")

    account = run_json(["az", "account", "show", "-o", "json"])
    if not account:
        die("not signed in — run `az login`", code=2)
    print(f"Tenant {account['tenantId']} / subscription {account['name']}")

    redirect_uri = args.redirect_uri
    if not redirect_uri:
        base = azd_env_get("SERVICE_SERVER_URI").rstrip("/")
        if not base:
            die(
                "no SERVICE_SERVER_URI in the azd environment, so the redirect URI is "
                "unknown. The FQDN only exists after the first provision — run "
                "`python scripts/deploy.py --phase 1` first, or pass --redirect-uri.",
                code=3,
            )
        redirect_uri = f"{base}/oauth/callback"

    app = find_or_create_app(args.name, azd_env_get("ENTRA_CLIENT_ID"))
    ensure_identifier_uri(app)
    ensure_scope(app)
    ensure_redirect_uri(app, redirect_uri)
    sp = ensure_service_principal(app, not args.no_assignment_required)
    oid = assign_current_user(sp)
    secret = ensure_client_secret(app, args.rotate_secret, args.secret_years, args.show_secret)

    if args.no_write_azd_env:
        step("azd environment")
        skip("not written (--no-write-azd-env)")
        return 0

    step("azd environment")
    azd_env_set("ENTRA_TENANT_ID", account["tenantId"])
    azd_env_set("ENTRA_CLIENT_ID", app["appId"])
    azd_env_set("ALLOWED_USER_OIDS", oid)
    if secret:
        azd_env_set("ENTRA_CLIENT_SECRET", secret)
    if not azd_env_get("BROKER_SECRET"):
        azd_env_set("BROKER_SECRET", generate_secret())
        ok("generated BROKER_SECRET (signs the tokens this server issues)")
    ok("ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ALLOWED_USER_OIDS written")

    step("Next")
    print("  python scripts/deploy.py --phase 2      # deploy with sign-in enabled")
    print("  python scripts/doctor.py --remote       # verify")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
