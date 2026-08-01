#!/usr/bin/env python
"""Copy the local Garmin token onto the Azure file share the container mounts.

    python scripts/seed_token.py

The container starts with an empty token directory, so every tool returns
`garmin_not_authenticated` until this runs. There is no interactive MFA path inside a
container by design — you log in once locally, and the token is seeded here.

Uploads the **whole** token directory, not just `garmin_tokens.json`. Different
garminconnect versions also write `oauth1_token.json` / `oauth2_token.json`, and the
server only checks that the directory is non-empty — so seeding a single file can
produce a directory that passes the check and then fails at login, which is a
confusing way to spend an evening.

The storage account key is fetched for the upload and never printed.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import (  # noqa: E402
    CommandError,
    azd_env_values,
    die,
    ok,
    require_tools,
    run,
    step,
    token_dir,
    warn,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", help="token directory (default: $GARMINTOKENS or ~/.garminconnect)")
    parser.add_argument("--no-restart", action="store_true", help="don't restart the container")
    args = parser.parse_args(argv)

    require_tools("az", "azd")

    source = Path(args.source).expanduser() if args.source else token_dir()
    step("Local token")
    if not source.exists() or not any(source.iterdir()):
        die(
            f"no Garmin token at {source}. Run `python scripts/setup_local.py` first — "
            "the hosted server cannot log in to Garmin on its own."
        )
    files = sorted(f for f in source.iterdir() if f.is_file())
    ok(f"{len(files)} file(s) in {source}")

    values = azd_env_values()
    account = str(values.get("GARMIN_TOKEN_STORAGE_ACCOUNT", ""))
    share = str(values.get("GARMIN_TOKEN_FILE_SHARE", ""))
    app = str(values.get("SERVICE_SERVER_NAME", ""))
    group = str(values.get("AZURE_RESOURCE_GROUP", ""))
    if not account or not share:
        die("no storage account in the azd environment — run `python scripts/deploy.py` first")

    step("Storage account key")
    key = run([
        "az", "storage", "account", "keys", "list",
        "--account-name", account, "--query", "[0].value", "-o", "tsv",
    ])
    if not key:
        die(f"could not read a key for {account}")
    ok("retrieved (not printed)")

    step(f"Upload to //{account}/{share}")
    for f in files:
        run([
            "az", "storage", "file", "upload",
            "--account-name", account, "--account-key", key,
            "--share-name", share, "--source", str(f),
            "--only-show-errors",
        ])
        ok(f.name)

    if args.no_restart:
        warn("not restarting; the container keeps using the old token until it recycles")
        return 0

    if not app or not group:
        warn("no container app in the azd environment — restart it yourself to pick this up")
        return 0

    step("Restart the container")
    try:
        run(["az", "containerapp", "revision", "restart",
             "--name", app, "--resource-group", group, "--only-show-errors"], check=False)
        ok("restarted")
    except CommandError as exc:
        warn(f"could not restart automatically: {exc}")

    step("Next")
    print("  python scripts/doctor.py --remote")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
