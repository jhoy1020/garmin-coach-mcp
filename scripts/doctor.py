#!/usr/bin/env python
"""Check that this install actually works, and say what to do when it doesn't.

    python scripts/doctor.py              # local checks
    python scripts/doctor.py --remote     # also check the Azure deployment
    python scripts/doctor.py --json       # machine-readable, for issue reports

Every failure carries its own one-line fix. Output is safe to paste into a bug report:
secrets are reported as set/unset and never printed. Use this instead of
`azd env get-values`, which prints three live credentials to the terminal.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import (  # noqa: E402
    CommandError,
    Secret,
    azd_env_values,
    have_tool,
    ok,
    repo_root,
    run,
    run_json,
    token_dir,
    venv_python,
    venv_script,
    warn,
)

PASS, FAIL, SKIP, WARN = "pass", "fail", "skip", "warn"


class Report:
    def __init__(self) -> None:
        self.rows: list[dict[str, str]] = []

    def add(self, status: str, name: str, detail: str = "", fix: str = "") -> None:
        self.rows.append({"status": status, "check": name, "detail": detail, "fix": fix})

    def emit(self, as_json: bool) -> int:
        if as_json:
            print(json.dumps({"checks": self.rows}, indent=2))
        else:
            width = max((len(r["check"]) for r in self.rows), default=10)
            for r in self.rows:
                mark = {PASS: "PASS", FAIL: "FAIL", SKIP: "SKIP", WARN: "WARN"}[r["status"]]
                line = f"  {mark}  {r['check']:<{width}}  {r['detail']}"
                print(line.rstrip())
                if r["fix"] and r["status"] in (FAIL, WARN):
                    print(f"        -> {r['fix']}")
        failures = sum(1 for r in self.rows if r["status"] == FAIL)
        if not as_json:
            print()
            print(f"  {len(self.rows)} checks, {failures} failed")
        return 1 if failures else 0


# --------------------------------------------------------------------------- local


def check_local(rep: Report) -> None:
    if sys.version_info >= (3, 10):
        rep.add(PASS, "python", f"{sys.version_info.major}.{sys.version_info.minor}")
    else:
        rep.add(FAIL, "python", f"{sys.version_info.major}.{sys.version_info.minor}",
                "install Python 3.10 or newer")

    py = venv_python()
    if py.exists():
        rep.add(PASS, "venv", str(py))
    else:
        rep.add(FAIL, "venv", "missing", "python scripts/setup_local.py")
        return

    try:
        version = run([str(py), "-c",
                       "import garmin_coach_mcp as m; print(getattr(m, '__version__', 'installed'))"])
        rep.add(PASS, "package", version)
    except CommandError:
        rep.add(FAIL, "package", "not importable from the venv",
                "python scripts/setup_local.py")
        return

    login = venv_script("garmin-coach-login")
    rep.add(PASS if login.exists() else FAIL, "login command",
            str(login) if login.exists() else "missing",
            "python scripts/setup_local.py")

    tokens = token_dir()
    if tokens.exists() and any(tokens.iterdir()):
        import datetime

        newest = max(f.stat().st_mtime for f in tokens.iterdir() if f.is_file())
        age = datetime.datetime.now() - datetime.datetime.fromtimestamp(newest)
        rep.add(PASS, "garmin token", f"{tokens} (updated {age.days}d ago)")
    else:
        rep.add(FAIL, "garmin token", f"none at {tokens}",
                "python scripts/setup_local.py --force-login")
        return

    # The only check that proves the token still works. Run in a subprocess so a hang or
    # crash in garminconnect cannot take the doctor down with it.
    probe = (
        "import sys, json;"
        "sys.path.insert(0, 'src');"
        "from garmin_coach_mcp.garmin_client import get_client;"
        "c = get_client();"
        "print(json.dumps({'name': c.full_name or c.display_name}))"
    )
    try:
        out = run([str(py), "-c", probe], cwd=repo_root())
        name = json.loads(out.splitlines()[-1]).get("name", "?")
        rep.add(PASS, "garmin connection", f"connected as {name}")
    except (CommandError, ValueError, IndexError):
        rep.add(FAIL, "garmin connection", "the stored token was rejected",
                "python scripts/setup_local.py --force-login")

    if have_tool("claude"):
        listed = run(["claude", "mcp", "list"], check=False)
        if "garmin-coach" not in listed:
            rep.add(FAIL, "mcp registration", "garmin-coach not registered",
                    "python scripts/setup_local.py")
        elif str(venv_python()) in listed:
            rep.add(PASS, "mcp registration", "points at this checkout")
        else:
            # The classic failure: the repo was moved or copied.
            rep.add(FAIL, "mcp registration", "registered, but points elsewhere",
                    "python scripts/setup_local.py --force")
    else:
        rep.add(SKIP, "mcp registration", "the `claude` CLI is not on PATH")

    hooks = run(["git", "config", "--get", "core.hooksPath"], check=False).strip()
    if hooks == ".githooks":
        rep.add(PASS, "commit scanner", "enabled")
    else:
        rep.add(WARN, "commit scanner", "not enabled",
                "python scripts/install_hooks.py")


# -------------------------------------------------------------------------- remote


def _http_status(url: str, headers: dict[str, str] | None = None, timeout: int = 30) -> int:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:  # noqa: BLE001 - network, DNS, TLS
        return 0


def _http_json(url: str, timeout: int = 30):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except Exception:  # noqa: BLE001
        return None


def check_remote(rep: Report) -> None:
    if not have_tool("azd"):
        rep.add(SKIP, "azure", "azd is not installed")
        return

    values = azd_env_values()
    if not values:
        rep.add(SKIP, "azure", "no azd environment in this checkout")
        return

    base = str(values.get("SERVICE_SERVER_URI", "")).rstrip("/")
    if not base:
        rep.add(FAIL, "azure endpoint", "SERVICE_SERVER_URI is not set",
                "python scripts/deploy.py")
        return
    rep.add(PASS, "azure endpoint", base)

    # Configuration completeness, with the three specific failure shapes named.
    entra_keys = ["ENTRA_TENANT_ID", "ENTRA_CLIENT_ID", "ALLOWED_USER_OIDS"]
    entra_set = [k for k in entra_keys if str(values.get(k, ""))]
    broker_ok = bool(values.get("BROKER_SECRET")) and bool(values.get("ENTRA_CLIENT_SECRET"))

    if not entra_set:
        rep.add(WARN, "sign-in", "not configured — the endpoint has no Entra gate",
                "python scripts/deploy.py --phase 1.5")
    elif len(entra_set) != len(entra_keys):
        missing = [k for k in entra_keys if k not in entra_set]
        rep.add(FAIL, "sign-in", f"partially configured, missing {', '.join(missing)}",
                "python scripts/entra_app.py")
    elif not broker_ok:
        rep.add(FAIL, "sign-in", "Entra set but BROKER_SECRET/ENTRA_CLIENT_SECRET missing "
                                 "— the container will refuse to start",
                "python scripts/entra_app.py")
    else:
        rep.add(PASS, "sign-in", "Entra + broker configured")

    if values.get("MCP_SECRET"):
        rep.add(WARN, "shared secret", "still set — it is accepted in addition to Entra",
                'azd env set MCP_SECRET "" && azd provision && azd deploy')
    else:
        rep.add(PASS, "shared secret", "unset (Entra only)")

    status = _http_status(f"{base}/mcp")
    if status in (401, 404):
        rep.add(PASS, "unauthenticated request", f"HTTP {status} as expected")
    elif status == 0:
        rep.add(FAIL, "unauthenticated request", "no response",
                "az containerapp revision list -n <app> -g <rg>")
    else:
        rep.add(FAIL, "unauthenticated request", f"HTTP {status}, expected 401/404",
                "check the container logs")

    meta = _http_json(f"{base}/.well-known/oauth-protected-resource")
    if meta is None:
        rep.add(WARN, "discovery", "not served", "python scripts/deploy.py")
    elif str(meta.get("resource", "")).rstrip("/") == base:
        rep.add(PASS, "discovery", "resource matches the endpoint")
    else:
        # Catches a stale GARMIN_COACH_PUBLIC_URL after the FQDN changed.
        rep.add(FAIL, "discovery", f"resource is {meta.get('resource')!r}, expected {base}",
                "azd provision  (GARMIN_COACH_PUBLIC_URL is stale)")

    _check_entra_app(rep, values, base)


def _check_entra_app(rep: Report, values: dict, base: str) -> None:
    client_id = str(values.get("ENTRA_CLIENT_ID", ""))
    if not client_id or not have_tool("az"):
        rep.add(SKIP, "entra redirect uri", "no client id, or az not installed")
        return

    app = run_json(["az", "ad", "app", "show", "--id", client_id, "-o", "json"])
    if not app:
        rep.add(FAIL, "entra app", f"{client_id} not found or not readable",
                "az login, then python scripts/entra_app.py")
        return

    expected = f"{base}/oauth/callback"
    uris = (app.get("web") or {}).get("redirectUris") or []
    if expected in uris:
        rep.add(PASS, "entra redirect uri", expected)
    else:
        # The single likeliest hosted failure, and invisible without this check.
        rep.add(FAIL, "entra redirect uri", f"{expected} is not registered",
                f"python scripts/entra_app.py --redirect-uri {expected}")

    creds = run_json(["az", "ad", "app", "credential", "list", "--id", client_id, "-o", "json"]) or []
    if not creds:
        rep.add(WARN, "entra client secret", "no credential on the app",
                "python scripts/rotate_secrets.py --entra")
        return
    import datetime

    latest = max(c.get("endDateTime", "") for c in creds)
    try:
        end = datetime.datetime.fromisoformat(latest.replace("Z", "+00:00"))
        days = (end - datetime.datetime.now(datetime.timezone.utc)).days
        if days < 0:
            rep.add(FAIL, "entra client secret", f"expired {-days}d ago",
                    "python scripts/rotate_secrets.py --entra")
        elif days < 60:
            rep.add(WARN, "entra client secret", f"expires in {days}d",
                    "python scripts/rotate_secrets.py --entra")
        else:
            rep.add(PASS, "entra client secret", f"expires in {days}d")
    except ValueError:
        rep.add(SKIP, "entra client secret", "could not parse the expiry")


def print_connector_url() -> int:
    values = azd_env_values()
    base = str(values.get("SERVICE_SERVER_URI", "")).rstrip("/")
    if not base:
        print("No deployment found in this azd environment.", file=sys.stderr)
        return 1
    secret = values.get("MCP_SECRET")
    if isinstance(secret, Secret) and secret:
        print(f"{base}/{secret.reveal()}/mcp")
        print("\nThat URL contains a credential. Treat it like a password.", file=sys.stderr)
    else:
        print(f"{base}/mcp")
        print("\nAdd this as a custom connector; you will sign in with Microsoft.",
              file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--local", action="store_true", help="local checks only (default)")
    parser.add_argument("--remote", action="store_true", help="include the Azure deployment")
    parser.add_argument("--all", action="store_true", help="local and remote")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.add_argument("--connector-url", action="store_true",
                        help="print the connector URL and exit")
    args = parser.parse_args(argv)

    if args.connector_url:
        return print_connector_url()

    do_local = args.local or args.all or not args.remote
    do_remote = args.remote or args.all

    rep = Report()
    if not args.json:
        print(f"garmin-coach-mcp doctor — {repo_root()}\n")
    if do_local:
        check_local(rep)
    if do_remote:
        check_remote(rep)
    return rep.emit(args.json)


if __name__ == "__main__":
    raise SystemExit(main())
