"""Runtime settings, read once from the environment.

The server runs in one of two modes:

* ``stdio``  — the original local mode. Claude Code launches the process on demand,
  nothing listens on a socket, and no secret is needed.
* ``http``   — the hosted mode used on Azure Container Apps. The server listens on a
  port and every request must prove it knows ``GARMIN_COACH_SECRET``.

Defaulting to stdio matters: an operator who forgets to set the transport gets the
safe, non-listening mode rather than an unauthenticated public endpoint.
"""

from __future__ import annotations

import logging
import os
import sys
import urllib.parse
from dataclasses import dataclass

from . import oauth as oauth_mod

logger = logging.getLogger(__name__)

STDIO = "stdio"
HTTP = "http"

# Long enough that guessing is hopeless even without rate limiting. `secrets.token_urlsafe(32)`
# produces 43 characters, which is what the Bicep template generates.
MIN_SECRET_LEN = 32


class ConfigError(RuntimeError):
    """Raised when the environment describes a configuration we refuse to run."""


def _flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    transport: str
    host: str
    port: int
    secret: str
    readonly: bool
    access_log: bool
    oauth: "oauth_mod.OAuthConfig | None"

    @property
    def is_http(self) -> bool:
        return self.transport == HTTP


def load_settings() -> Settings:
    """Build settings from the environment, refusing unsafe combinations."""
    transport = (os.getenv("GARMIN_COACH_TRANSPORT") or STDIO).strip().lower()
    if transport not in {STDIO, HTTP}:
        raise ConfigError(
            f"GARMIN_COACH_TRANSPORT must be {STDIO!r} or {HTTP!r}, got {transport!r}."
        )

    secret = (os.getenv("GARMIN_COACH_SECRET") or "").strip()
    access_log = _flag("GARMIN_COACH_ACCESS_LOG")
    oauth_cfg = _load_oauth()

    if transport == HTTP:
        if not secret and oauth_cfg is None:
            raise ConfigError(
                "Hosted mode needs at least one way to authenticate callers: set "
                "GARMIN_COACH_SECRET, or configure Entra sign-in via "
                "GARMIN_COACH_TENANT_ID / GARMIN_COACH_CLIENT_ID / "
                "GARMIN_COACH_ALLOWED_OIDS / GARMIN_COACH_PUBLIC_URL. Starting "
                "without either would publish your Garmin data to the internet."
            )
        if secret and len(secret) < MIN_SECRET_LEN:
            raise ConfigError(
                f"GARMIN_COACH_SECRET must be at least {MIN_SECRET_LEN} characters "
                f"(got {len(secret)}). Leave it unset to rely on Entra sign-in alone."
            )
        if access_log and secret:
            # These two are individually reasonable and jointly a credential leak, so
            # the refusal has to live here — the only place that sees both.
            raise ConfigError(
                "GARMIN_COACH_ACCESS_LOG and GARMIN_COACH_SECRET cannot both be set. "
                "The secret may travel in the request path (https://host/<secret>/mcp) "
                "and uvicorn's access log writes the full request line to stdout, from "
                "where Container Apps ships it to Log Analytics in plaintext — readable "
                "with far weaker permissions than the secret itself needs. Turn off "
                "access logging, or unset the secret and rely on Entra sign-in alone."
            )

    try:
        port = int(os.getenv("GARMIN_COACH_PORT") or "8080")
    except ValueError as exc:
        raise ConfigError(
            f"GARMIN_COACH_PORT must be an integer, got {os.getenv('GARMIN_COACH_PORT')!r}."
        ) from exc

    return Settings(
        transport=transport,
        host=os.getenv("GARMIN_COACH_HOST") or "0.0.0.0",
        port=port,
        secret=secret,
        # Read-only mode hides the three tools that change state on Garmin's side.
        # Off by default — editing workouts from the phone is a supported workflow.
        readonly=_flag("GARMIN_COACH_READONLY"),
        access_log=access_log,
        oauth=oauth_cfg,
    )


def _load_oauth() -> "oauth_mod.OAuthConfig | None":
    """Build the Entra config, or None if sign-in isn't configured.

    All four values are required together. A half-configured OAuth setup is worse than
    none — it would advertise an auth flow that cannot actually issue usable tokens —
    so a partial configuration is a hard error rather than a silent downgrade.
    """
    tenant = (os.getenv("GARMIN_COACH_TENANT_ID") or "").strip()
    client = (os.getenv("GARMIN_COACH_CLIENT_ID") or "").strip()
    oids_raw = (os.getenv("GARMIN_COACH_ALLOWED_OIDS") or "").strip()
    public_url = (os.getenv("GARMIN_COACH_PUBLIC_URL") or "").strip().rstrip("/")

    provided = [bool(tenant), bool(client), bool(oids_raw), bool(public_url)]
    if not any(provided):
        return None
    if not all(provided):
        raise ConfigError(
            "Entra sign-in is partially configured. GARMIN_COACH_TENANT_ID, "
            "GARMIN_COACH_CLIENT_ID, GARMIN_COACH_ALLOWED_OIDS and "
            "GARMIN_COACH_PUBLIC_URL must all be set, or all be empty."
        )

    oids = frozenset(o.strip() for o in oids_raw.split(",") if o.strip())
    if not oids:
        raise ConfigError(
            "GARMIN_COACH_ALLOWED_OIDS is set but contains no object IDs. An empty "
            "allowlist would accept any user your tenant issues a token to."
        )

    # This value becomes the issuer, the audience every token is bound to, and the URL
    # published in our discovery document. Getting it wrong is not a cosmetic error.
    parsed = urllib.parse.urlparse(public_url)
    loopback = (parsed.hostname or "").lower() in {"localhost", "127.0.0.1", "::1"}
    if not parsed.hostname:
        raise ConfigError(
            f"GARMIN_COACH_PUBLIC_URL must be an absolute URL, got {public_url!r}."
        )
    if parsed.scheme != "https" and not (parsed.scheme == "http" and loopback):
        raise ConfigError(
            "GARMIN_COACH_PUBLIC_URL must use https (http is accepted only for "
            f"localhost during development), got {public_url!r}. Tokens are bound to "
            "this origin and clients are sent here to sign in."
        )
    if parsed.query or parsed.fragment:
        raise ConfigError(
            "GARMIN_COACH_PUBLIC_URL must not carry a query string or fragment, got "
            f"{public_url!r}. Only the scheme, host and port are significant."
        )

    return oauth_mod.OAuthConfig(
        tenant_id=tenant,
        client_id=client,
        allowed_oids=oids,
        resource_url=public_url,
    )


def load_broker(settings: "Settings"):
    """Build the OAuth broker, or None if it isn't configured.

    The broker needs two secrets the plain Entra config doesn't: Entra's client secret
    (we act as a confidential client during the code exchange) and a signing key for
    the tokens we mint ourselves.
    """
    if settings.oauth is None:
        return None
    entra_secret = (os.getenv("GARMIN_COACH_ENTRA_CLIENT_SECRET") or "").strip()
    signing = (os.getenv("GARMIN_COACH_BROKER_SECRET") or "").strip()
    if not entra_secret or not signing:
        raise ConfigError(
            "Entra sign-in is configured but the broker secrets are missing. Set "
            "GARMIN_COACH_ENTRA_CLIENT_SECRET and GARMIN_COACH_BROKER_SECRET, or "
            "clear the Entra settings to fall back to the shared secret."
        )
    if len(signing) < MIN_SECRET_LEN:
        raise ConfigError(
            f"GARMIN_COACH_BROKER_SECRET must be at least {MIN_SECRET_LEN} characters; "
            "it signs every access token this server issues."
        )

    from .oauth_broker import Broker, load_allowed_redirect_hosts

    redirect_hosts = load_allowed_redirect_hosts()
    if "*" in redirect_hosts and not _flag("GARMIN_COACH_ALLOW_ANY_REDIRECT_HOST"):
        raise ConfigError(
            "GARMIN_COACH_ALLOWED_REDIRECT_HOSTS='*' accepts any redirect target, "
            "which restores RFC 7591's open registration behaviour: a stranger can "
            "register their own callback, send you a link to this server's /authorize, "
            "and collect an authorization code for your account. PKCE does not help — "
            "they generated the challenge. If you genuinely need this, set "
            "GARMIN_COACH_ALLOW_ANY_REDIRECT_HOST=1 as well."
        )
    if "*" in redirect_hosts:
        message = (
            "SECURITY: redirect-host allowlist disabled; any host may be handed an "
            "authorization code for your account."
        )
        logger.warning(message)
        # Also to stderr: logging may not be configured yet at startup, and this is the
        # one warning that must not be missable.
        print(f"WARNING: {message}", file=sys.stderr)

    return Broker(
        public_url=settings.oauth.resource_url,
        tenant_id=settings.oauth.tenant_id,
        entra_client_id=settings.oauth.client_id,
        entra_client_secret=entra_secret,
        allowed_oids=settings.oauth.allowed_oids,
        signing_secret=signing,
        allowed_redirect_hosts=load_allowed_redirect_hosts(),
    )
