#!/usr/bin/env python
"""Rotate the deployment's secrets, and say plainly what each rotation breaks.

    python scripts/rotate_secrets.py --broker
    python scripts/rotate_secrets.py --entra
    python scripts/rotate_secrets.py --all

They are not equivalent:

  --broker   signs every access and refresh token this server issues. Rotating it
             signs out every session AND invalidates every RFC 7591 client
             registration. You will re-authorise the connector.
  --entra    the confidential-client secret used to exchange codes with Entra.
             Rotating it needs no client-side change at all — nobody is signed out.
  --mcp      the optional shared secret in the URL. Rotating it changes the connector
             URL. Prefer removing it entirely; with Entra working it adds no security,
             only a second thing that can leak.

Every rotation ends with a provision *and* a deploy, because `azd provision` alone
resets the container to a placeholder image and takes the endpoint down.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import entra_app  # noqa: E402
from _common import (  # noqa: E402
    azd_env_get,
    azd_env_set,
    confirm,
    die,
    generate_secret,
    ok,
    repo_root,
    require_tools,
    run,
    step,
    warn,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--broker", action="store_true", help="rotate BROKER_SECRET")
    parser.add_argument("--entra", action="store_true", help="rotate the Entra client secret")
    parser.add_argument("--mcp", action="store_true", help="rotate the shared URL secret")
    parser.add_argument("--remove-mcp", action="store_true",
                        help="remove the shared URL secret entirely (recommended)")
    parser.add_argument("--all", action="store_true")
    parser.add_argument("--yes", action="store_true")
    args = parser.parse_args(argv)

    if not any([args.broker, args.entra, args.mcp, args.remove_mcp, args.all]):
        parser.print_help()
        return 1

    require_tools("azd")
    do_broker = args.broker or args.all
    do_entra = args.entra or args.all
    do_mcp = args.mcp or args.all

    consequences = []
    if do_broker:
        consequences.append("BROKER_SECRET  -> every session ends; every client "
                            "registration is invalidated; you re-authorise the connector")
    if do_entra:
        consequences.append("Entra secret   -> no client-side change; nobody is signed out")
    if do_mcp:
        consequences.append("MCP_SECRET     -> the connector URL changes")
    if args.remove_mcp:
        consequences.append("MCP_SECRET     -> removed; Entra sign-in becomes the only way in")

    step("About to rotate")
    for line in consequences:
        print(f"  {line}")
    if not confirm("\n  Proceed?", args.yes):
        die("aborted")

    if do_broker:
        step("BROKER_SECRET")
        azd_env_set("BROKER_SECRET", generate_secret())
        ok("regenerated")

    if do_entra:
        step("Entra client secret")
        entra_app.main(["--rotate-secret"])

    if args.remove_mcp:
        step("MCP_SECRET")
        azd_env_set("MCP_SECRET", "")
        ok("removed — the URL-path route is now disabled")
    elif do_mcp:
        step("MCP_SECRET")
        azd_env_set("MCP_SECRET", generate_secret())
        ok("regenerated")

    step("Apply")
    run(["azd", "provision", "--no-prompt"], cwd=repo_root(), capture=False)
    run(["azd", "deploy", "--no-prompt"], cwd=repo_root(), capture=False)
    ok("deployed")

    step("What to do now")
    if do_broker:
        print("  Re-authorise the connector in your claude.ai connector settings.")
    if do_mcp and not args.remove_mcp:
        print("  Update the connector URL:  python scripts/doctor.py --connector-url")
    if do_entra and not do_broker:
        print("  Nothing — existing sessions keep working.")
    print("  Verify:  python scripts/doctor.py --remote")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
