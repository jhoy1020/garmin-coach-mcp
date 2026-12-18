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
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _common import (  # noqa: E402
    CommandError,
    azd_env_values,
    die,
    garmin_token_works,
    ok,
    skip,
    require_tools,
    run,
    run_json,
    step,
    token_dir,
    warn,
)


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(value.strip(), "%a, %d %b %Y %H:%M:%S %Z")
        except ValueError:
            return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def remote_token_times(account: str, key: str, share: str) -> dict[str, datetime | None]:
    """Last-modified time of each file already on the share (None if unreadable).

    The container's garminconnect refreshes the token and rewrites these files in
    place, so the copy on the share is usually *newer* than the one on the laptop that
    first seeded it. Raises CommandError when the share cannot be listed at all, so a
    caller can fail closed rather than read "unknown" as "empty".
    """
    listing = run([
        "az", "storage", "file", "list",
        "--account-name", account, "--account-key", key,
        "--share-name", share, "-o", "json", "--only-show-errors",
    ])

    entries = json.loads(listing) if listing else []
    times: dict[str, datetime | None] = {}
    for entry in entries:
        if entry.get("type") not in (None, "file"):
            continue
        name = entry.get("name")
        if not name:
            continue
        shown = run_json([
            "az", "storage", "file", "show",
            "--account-name", account, "--account-key", key,
            "--share-name", share, "--path", name, "-o", "json", "--only-show-errors",
        ]) or {}
        times[name] = _parse_time((shown.get("properties") or {}).get("lastModified"))
    return times


def stale_uploads(
    local: dict[str, datetime], remote: dict[str, datetime | None]
) -> list[str]:
    """Names of local files that would overwrite a remote copy that is newer or unknown.

    An unknown remote time counts as newer: overwriting a live token with an expired
    one is unrecoverable (the share has no snapshots), while refusing costs a --force.
    """
    stale = []
    for name, local_time in local.items():
        if name not in remote:
            continue
        remote_time = remote[name]
        if remote_time is None or remote_time >= local_time:
            stale.append(name)
    return sorted(stale)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", help="token directory (default: $GARMINTOKENS or ~/.garminconnect)")
    parser.add_argument("--no-restart", action="store_true", help="don't restart the container")
    parser.add_argument("--force", action="store_true",
                        help="upload even if the server's token is newer than yours")
    parser.add_argument("--only-if-empty", action="store_true",
                        help="do nothing if the share already holds a token (used by deploy.py)")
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
    # Uploading a dead token is worse than uploading nothing: it is what kept the server
    # logged out after a "successful" re-seed. Check it can actually reach Garmin.
    works = garmin_token_works(source)
    if works is False and not args.force:
        die(
            "this token no longer works with Garmin. Log in again with "
            "`python scripts/setup_local.py --force-login`, then re-run this."
        )
    if works is None:
        warn("couldn't test the token (no .venv); uploading it untested")
    elif works:
        ok("token works with Garmin")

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

    step("Token already on the server")
    try:
        remote = remote_token_times(account, key, share)
    except CommandError as exc:
        if not args.force:
            die(f"could not list the share, so can't tell whether this would overwrite a "
                f"newer token ({exc}). Re-run with --force to upload anyway.")
        remote = {}
    if args.only_if_empty and remote:
        skip(f"{len(remote)} file(s) already there; leaving the server's token alone")
        return 0
    local = {
        f.name: datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc) for f in files
    }
    stale = stale_uploads(local, remote)
    if stale and not args.force:
        die(
            "the server's copy of " + ", ".join(stale) + " is newer than yours (or its age "
            "is unknown). The container refreshes its own token, so uploading would "
            "replace a working token with an older one, and the share keeps no history. "
            "Log in again with `python scripts/setup_local.py` first, or pass --force."
        )
    ok("none, or older than yours" if not stale else "overwriting (--force)")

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
