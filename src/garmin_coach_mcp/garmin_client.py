"""Shared Garmin Connect client.

Loads the OAuth token cached by the one-time `garmin-coach-login` step and returns
a ready-to-use `Garmin` client. No password ever lives here or in Claude's config —
only the refreshable token stored under ~/.garminconnect.
"""

from __future__ import annotations

import os
from pathlib import Path

from garminconnect import Garmin

# Where python-garminconnect caches OAuth tokens. Overridable via GARMINTOKENS.
TOKENSTORE = os.getenv("GARMINTOKENS") or str(Path("~/.garminconnect").expanduser())

_client: Garmin | None = None


class GarminAuthError(RuntimeError):
    """Raised when no usable Garmin token is available."""


def _login_hint() -> str:
    return (
        "Run the one-time login first (it prompts for your Garmin email/password/MFA):\n"
        "  garmin-coach-login\n"
        "or, if the console script isn't on PATH:\n"
        r"  <repo>\.venv\Scripts\garmin-coach-login.exe"
    )


def get_client() -> Garmin:
    """Return a cached, logged-in Garmin client, or raise GarminAuthError."""
    global _client
    if _client is not None:
        return _client

    token_dir = Path(TOKENSTORE).expanduser()
    if not token_dir.exists() or not any(token_dir.iterdir()):
        raise GarminAuthError(
            f"No Garmin token found at {token_dir}.\n" + _login_hint()
        )

    garmin = Garmin()
    try:
        garmin.login(TOKENSTORE)
    except Exception as exc:  # noqa: BLE001 - surface a clean, actionable message
        raise GarminAuthError(
            f"Stored Garmin token could not be used ({exc}). "
            "It may have expired.\n" + _login_hint()
        ) from exc

    _client = garmin
    return _client
