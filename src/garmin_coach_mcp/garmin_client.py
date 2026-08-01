"""Shared Garmin Connect client.

Loads the OAuth token cached by the one-time `garmin-coach-login` step and returns
a ready-to-use `Garmin` client. No password ever lives here or in Claude's config —
only the refreshable token stored under ~/.garminconnect.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

from garminconnect import Garmin

logger = logging.getLogger(__name__)

# Where python-garminconnect caches OAuth tokens. Overridable via GARMINTOKENS.
TOKENSTORE = os.getenv("GARMINTOKENS") or str(Path("~/.garminconnect").expanduser())

_client: Garmin | None = None


class GarminAuthError(RuntimeError):
    """Raised when no usable Garmin token is available."""


def login_command() -> str:
    """The console-script path for this interpreter, derived rather than hardcoded.

    Derived from ``sys.prefix`` so it is correct in any virtualenv on any machine —
    a hardcoded path is right on exactly one developer's box, and this string is also
    published to a public repository.
    """
    bindir = Path(sys.prefix) / ("Scripts" if os.name == "nt" else "bin")
    exe = "garmin-coach-login" + (".exe" if os.name == "nt" else "")
    return str(bindir / exe)


def _login_hint() -> str:
    """Advice safe to hand to a remote caller.

    Deliberately carries no filesystem path: in hosted mode this text is returned to
    whoever called the tool, and a server-side path is both useless to them and a small
    disclosure. The resolved path goes to the log instead, where the operator is.
    """
    return (
        "Run the one-time login first — it prompts for your Garmin email, password "
        "and MFA code:  garmin-coach-login"
    )


def get_client() -> Garmin:
    """Return a cached, logged-in Garmin client, or raise GarminAuthError."""
    global _client
    if _client is not None:
        return _client

    token_dir = Path(TOKENSTORE).expanduser()
    try:
        empty = not token_dir.exists() or not any(token_dir.iterdir())
    except NotADirectoryError:
        # GARMINTOKENS may legitimately name a file rather than a directory.
        empty = not token_dir.exists()
    if empty:
        logger.warning("no Garmin token at %s; run %s", token_dir, login_command())
        raise GarminAuthError("No Garmin token is available. " + _login_hint())

    garmin = Garmin()
    try:
        garmin.login(TOKENSTORE)
    except Exception as exc:  # noqa: BLE001 - surface a clean, actionable message
        # The upstream text can carry request URLs and response bodies; log it, don't
        # return it.
        logger.exception("stored Garmin token could not be used (%s)", token_dir)
        raise GarminAuthError(
            "The stored Garmin token could not be used; it may have expired. "
            + _login_hint()
        ) from exc

    _client = garmin
    return _client
