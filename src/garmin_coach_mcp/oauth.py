"""Microsoft Entra ID token validation.

The shared secret answers "does the caller know a string". This answers "is the caller
the owner", which is a different and much stronger question — an attacker needs to pass
Entra sign-in, including MFA, rather than just hold a URL.

Note that answering the stronger question does not by itself retire the weaker one. As
long as a shared secret is also configured, the gate accepts either, so a leaked
secret still grants full access. Entra only *replaces* the secret once
``GARMIN_COACH_SECRET`` is unset.

Two independent gates, either of which alone would be sufficient:

1. **Entra side** — the enterprise app has ``appRoleAssignmentRequired``, with exactly
   one user assigned. Nobody else in the tenant can obtain a token at all.
2. **Here** — every token's ``oid`` claim is checked against an explicit allowlist. A
   validly-issued token for anyone else is still rejected.

Validation is deliberately strict: signature against Entra's published keys, plus
issuer, audience and expiry. Skipping audience validation is the classic mistake — it
would let a token minted for *any* other application be replayed against this one.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Any

# Tokens are minted with requestedAccessTokenVersion = 2, so the issuer carries the
# /v2.0 suffix and `aud` is the bare client-id GUID rather than the api:// URI.
_ISSUER_TEMPLATE = "https://login.microsoftonline.com/{tenant}/v2.0"
_JWKS_TEMPLATE = "https://login.microsoftonline.com/{tenant}/discovery/v2.0/keys"
_AUTHORITY_TEMPLATE = "https://login.microsoftonline.com/{tenant}/v2.0"

# Entra rotates signing keys. Cache the key set, but not for so long that a rotation
# locks us out for hours.
_JWKS_TTL_SECONDS = 3600

# Everything below exists to stop an unauthenticated caller turning token validation
# into a denial of service.
#
# The gate calls this before it knows anything about the caller, so `validate` runs on
# whatever bearer string a stranger sends. PyJWKClient's `get_signing_key` refetches the
# whole key set from Entra whenever a `kid` isn't in its cache — deliberately, so key
# rotation recovers — and its default socket timeout is 30 seconds. On a single replica
# with 0.25 vCPU that is a complete outage for the price of one HTTP request carrying a
# made-up `kid`.
#
# Three separate limits, because each one alone still leaves a hole:
_JWKS_TIMEOUT_SECONDS = 3.0     # a stall is bounded
_JWKS_REFRESH_MIN_INTERVAL = 60.0  # ...and N distinct unknown kids cost one fetch, not N
_UNKNOWN_KID_TTL = 300.0        # ...and a repeat of the same unknown kid costs nothing
_MAX_UNKNOWN_KIDS = 256         # the negative cache is itself attacker-fed, so bound it


class TokenError(Exception):
    """Raised when a presented token is missing, malformed, or not acceptable."""


@dataclass(frozen=True)
class OAuthConfig:
    tenant_id: str
    client_id: str
    allowed_oids: frozenset[str]
    resource_url: str

    @property
    def issuer(self) -> str:
        return _ISSUER_TEMPLATE.format(tenant=self.tenant_id)

    @property
    def jwks_uri(self) -> str:
        return _JWKS_TEMPLATE.format(tenant=self.tenant_id)

    @property
    def authorization_server(self) -> str:
        return _AUTHORITY_TEMPLATE.format(tenant=self.tenant_id)

    @property
    def scope(self) -> str:
        return f"api://{self.client_id}/mcp.access"


class TokenValidator:
    """Validates Entra-issued JWTs and enforces the user allowlist."""

    def __init__(self, config: OAuthConfig) -> None:
        self._config = config
        self._lock = threading.Lock()
        self._jwks_client: Any = None
        self._jwks_fetched_at = 0.0
        # kid -> when we first failed to find it. A stranger picks these values, so the
        # dict is attacker-fed and has to be bounded like any other such structure.
        self._unknown_kids: dict[str, float] = {}
        self._last_refetch = 0.0

    def _client(self) -> Any:
        # PyJWKClient does its own per-key caching; the outer TTL exists so a rotated
        # key set is picked up without a restart.
        from jwt import PyJWKClient

        with self._lock:
            expired = (time.monotonic() - self._jwks_fetched_at) > _JWKS_TTL_SECONDS
            if self._jwks_client is None or expired:
                self._jwks_client = PyJWKClient(
                    self._config.jwks_uri,
                    cache_keys=True,
                    # Without this pyjwt waits 30s on a hung endpoint, on the only replica.
                    timeout=_JWKS_TIMEOUT_SECONDS,
                    lifespan=_JWKS_TTL_SECONDS,
                )
                self._jwks_fetched_at = time.monotonic()
            return self._jwks_client

    @staticmethod
    def _kid_of(token: str) -> str | None:
        """The token's `kid`, or None if the header isn't usable.

        Pure local base64 parsing — no network. Doing this first is what lets a garbage
        bearer be rejected without ever opening a socket.
        """
        import jwt

        try:
            header = jwt.get_unverified_header(token)
        except Exception:  # noqa: BLE001 - malformed is the expected case here
            return None
        kid = header.get("kid")
        return kid if isinstance(kid, str) and kid else None

    def _refetch_allowed(self) -> bool:
        """Whether we may go back to Entra for a key set we've already fetched.

        Throttled globally rather than per-kid: the attack is a stream of *distinct*
        unknown kids, and a per-kid limit would let each new one buy its own fetch.
        """
        with self._lock:
            now = time.monotonic()
            if now - self._last_refetch < _JWKS_REFRESH_MIN_INTERVAL:
                return False
            self._last_refetch = now
            return True

    def _note_unknown_kid(self, kid: str) -> None:
        with self._lock:
            now = time.monotonic()
            for stale, seen_at in list(self._unknown_kids.items()):
                if now - seen_at > _UNKNOWN_KID_TTL:
                    self._unknown_kids.pop(stale, None)
            self._unknown_kids[kid] = now
            if len(self._unknown_kids) > _MAX_UNKNOWN_KIDS:
                oldest = sorted(self._unknown_kids.items(), key=lambda kv: kv[1])
                for stale, _ in oldest[: len(self._unknown_kids) - _MAX_UNKNOWN_KIDS]:
                    self._unknown_kids.pop(stale, None)

    def _is_known_bad_kid(self, kid: str) -> bool:
        with self._lock:
            seen_at = self._unknown_kids.get(kid)
            if seen_at is None:
                return False
            if time.monotonic() - seen_at > _UNKNOWN_KID_TTL:
                self._unknown_kids.pop(kid, None)
                return False
            return True

    def _resolve_signing_key(self, token: str) -> Any:
        """Find the key for this token, refetching at most once and only if allowed."""
        kid = self._kid_of(token)
        if kid is None:
            # Not a JWT we could act on. Cheapest possible rejection.
            raise TokenError("malformed token header")
        if self._is_known_bad_kid(kid):
            raise TokenError("unknown signing key")

        client = self._client()
        try:
            signing_key = client.match_kid(client.get_signing_keys(), kid)
        except Exception as exc:  # noqa: BLE001 - network or malformed key set
            raise TokenError(f"could not resolve signing key: {exc}") from exc
        if signing_key is not None:
            return signing_key

        # Cache miss. This is the branch a rotated key legitimately needs, and also the
        # branch an attacker is trying to reach — hence the throttle rather than a
        # refusal, so rotation still recovers on its own.
        if not self._refetch_allowed():
            self._note_unknown_kid(kid)
            raise TokenError("unknown signing key")
        try:
            signing_key = client.match_kid(client.get_signing_keys(refresh=True), kid)
        except Exception as exc:  # noqa: BLE001
            raise TokenError(f"could not resolve signing key: {exc}") from exc
        if signing_key is None:
            self._note_unknown_kid(kid)
            raise TokenError("unknown signing key")
        return signing_key

    def validate(self, token: str) -> dict[str, Any]:
        """Return the token's claims, or raise TokenError.

        Never returns partial success: a token that fails any check is indistinguishable
        from no token at all as far as callers are concerned.

        Blocking. Callers on an event loop must run this in a thread — see
        ``http_app.SecretGate._oauth_ok``.
        """
        import jwt

        if not token:
            raise TokenError("no token presented")

        signing_key = self._resolve_signing_key(token)

        try:
            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                # `aud` accepts both forms: Entra emits the bare GUID for v2 tokens, but
                # a client that requested the api:// URI may present that instead.
                audience=[self._config.client_id, f"api://{self._config.client_id}"],
                issuer=self._config.issuer,
                options={"require": ["exp", "iat", "aud", "iss"]},
            )
        except Exception as exc:  # noqa: BLE001 - signature, expiry, audience, issuer
            raise TokenError(f"token rejected: {exc}") from exc

        # `aud` alone doesn't separate an access token from an ID token: Entra puts the
        # bare client-id in both. ID tokens carry no `scp`/`roles`, so requiring the
        # delegated scope is what makes this an access-token check rather than a
        # "was this minted for our app at all" check.
        granted = set((claims.get("scp") or "").split()) | set(claims.get("roles") or [])
        if "mcp.access" not in granted:
            raise TokenError("token does not carry the mcp.access scope")

        oid = claims.get("oid") or claims.get("sub")
        if not oid:
            raise TokenError("token carries no oid claim")
        if oid not in self._config.allowed_oids:
            # The identity is real and the token is valid — it just isn't the owner.
            raise TokenError(f"user {oid} is not on the allowlist")

        return claims


def authorization_server_metadata(config: OAuthConfig) -> dict[str, Any]:
    """RFC 8414 metadata, served by us because Entra does not serve it.

    Entra returns 404 for ``/.well-known/oauth-authorization-server`` and only offers
    OpenID discovery. A client that can't find RFC 8414 metadata falls back to guessing
    endpoints from the issuer, and the guess is wrong: appending ``/authorize`` to the
    issuer gives ``/<tenant>/v2.0/authorize``, whereas Entra's real endpoint is
    ``/<tenant>/oauth2/v2.0/authorize``. Publishing this document removes the guesswork.

    Note ``code_challenge_methods_supported``: Entra supports PKCE with S256 but omits
    it from its own discovery document, so a strict client may refuse to start a flow
    it would actually have completed. Stating it here is accurate, not aspirational.
    """
    base = f"https://login.microsoftonline.com/{config.tenant_id}"
    return {
        # Identifies the server issuing tokens. Kept as Entra's issuer so it matches
        # the `iss` claim clients will see in the tokens they receive.
        "issuer": config.issuer,
        "authorization_endpoint": f"{base}/oauth2/v2.0/authorize",
        "token_endpoint": f"{base}/oauth2/v2.0/token",
        "jwks_uri": config.jwks_uri,
        "scopes_supported": [config.scope, "openid", "profile", "offline_access"],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_post",
            "client_secret_basic",
        ],
    }


def protected_resource_metadata(config: OAuthConfig) -> dict[str, Any]:
    """RFC 9728 metadata, served unauthenticated at /.well-known/oauth-protected-resource.

    This is how an MCP client discovers where to authenticate. It has to be readable
    without credentials — that is the whole point of the document — which is why the
    endpoint is deliberately exempt from the auth gate.
    """
    return {
        "resource": config.resource_url,
        # Our own base URL: we serve the RFC 8414 document at
        # /.well-known/oauth-authorization-server because Entra does not.
        "authorization_servers": [config.resource_url],
        "scopes_supported": [config.scope],
        "bearer_methods_supported": ["header"],
    }


def challenge_header(config: OAuthConfig) -> str:
    """The WWW-Authenticate value pointing a client at the metadata document."""
    metadata_url = f"{config.resource_url}/.well-known/oauth-protected-resource"
    return f'Bearer resource_metadata="{metadata_url}"'
