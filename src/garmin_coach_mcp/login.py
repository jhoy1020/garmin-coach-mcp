"""One-time interactive Garmin login.

Run this once (``garmin-coach-login``). It prompts for your Garmin email, password,
and — if your account uses two-factor auth — an MFA code. On success it caches a
refreshable OAuth token under ~/.garminconnect so the MCP server can read your data
without ever seeing your password again.
"""

from __future__ import annotations

import getpass
import sys
from pathlib import Path

from garminconnect import Garmin

from .garmin_client import TOKENSTORE


def _prompt_mfa() -> str:
    return input("Garmin MFA / 2FA code (from email or authenticator app): ").strip()


def main() -> int:
    print("=== Garmin Coach MCP — one-time login ===")
    print(f"Token will be cached at: {TOKENSTORE}\n")

    email = input("Garmin email: ").strip()
    password = getpass.getpass("Garmin password (hidden): ")
    if not email or not password:
        print("Email and password are both required.", file=sys.stderr)
        return 1

    # Ensure the token directory exists so the post-login dump succeeds.
    store = Path(TOKENSTORE).expanduser()
    # mkdir's mode is masked by the umask and ignored entirely if the directory
    # already exists, so set it explicitly afterwards. garminconnect >=0.3.5 does
    # this too; doing it here means an older resolved version still lands private.
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        store.chmod(0o700)
    except OSError:
        pass  # no-op on Windows; POSIX is where the mode matters

    garmin = Garmin(email=email, password=password, prompt_mfa=_prompt_mfa)
    try:
        # Passing the tokenstore makes login() persist the token automatically.
        garmin.login(TOKENSTORE)
    except Exception as exc:  # noqa: BLE001
        print(f"\nLogin failed: {exc}", file=sys.stderr)
        return 1

    name = garmin.full_name or garmin.display_name or "your Garmin account"
    print(f"\n[OK] Logged in as {name}.")
    print("Token cached. You can now ask Claude about your Garmin data.")
    print("(If Claude Code was already running, reload it so the MCP server picks up the token.)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
