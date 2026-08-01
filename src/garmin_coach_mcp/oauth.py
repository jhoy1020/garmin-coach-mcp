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

    def _client(self) -> Any:
        # PyJWKClient does its own per-key caching; the outer TTL exists so a rotated
        # key set is picked up without a restart.
        from jwt import PyJWKClient

        with self._lock:
            expired = (time.monotonic() - self._jwks_fetched_at) > _JWKS_TTL_SECONDS
            if self._jwks_client is None or expired:
                self._jwks_client = PyJWKClient(self._config.jwks_uri, cache_keys=True)
                self._jwks_fetched_at = time.monotonic()
            return self._jwks_client

    def validate(self, token: str) -> dict[str, Any]:
        """Return the token's claims, or raise TokenError.

        Never returns partial success: a token that fails any check is indistinguishable
        from no token at all as far as callers are concerned.
        """
        import jwt

        if not token:
            raise TokenError("no token presented")

        try:
            signing_key = self._client().get_signing_key_from_jwt(token)
        except Exception as exc:  # noqa: BLE001 - includes network and key-not-found
            raise TokenError(f"could not resolve signing key: {exc}") from exc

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
