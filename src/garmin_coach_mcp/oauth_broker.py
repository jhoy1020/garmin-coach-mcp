"""An OAuth 2.1 authorization server that delegates sign-in to Microsoft Entra.

Why this exists
---------------
The MCP specification requires clients to send the RFC 8707 ``resource`` parameter on
every authorization and token request — "regardless of whether authorization servers
support it". Microsoft Entra's v2.0 endpoint rejects any request carrying both
``resource`` and a v2-style ``scope`` with ``AADSTS9010010`` / ``invalid_target``, and
tightened that validation in March 2026.

So a spec-compliant MCP client and Entra v2 cannot talk to each other directly. The
same collision currently breaks Microsoft's own Azure DevOps, Dataverse and Power BI
MCP servers. No configuration on either side resolves it.

This module resolves it by putting our own authorization server in the middle. We
speak full OAuth 2.1 to the MCP client — including accepting ``resource`` — and speak
plain OIDC to Entra, simply not forwarding the parameter that Entra objects to. Entra
still performs the actual authentication, so MFA and the single-user assignment are
unchanged; we only broker the protocol mismatch.

Design notes
------------
*Everything is stateless except authorization codes.* Client registrations, access
tokens and refresh tokens are all signed JWTs carrying their own state, so a container
restart doesn't sign you out or invalidate a registration. Only authorization codes are
held in memory, and they live for sixty seconds — losing those mid-flow costs a retry.

*Tokens are HS256.* We are both the issuer and the only verifier, so a shared signing
secret is simpler and has fewer failure modes than distributing a public key.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

import jwt
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

# Short enough that a stolen code is near-useless, long enough for a browser redirect.
AUTH_CODE_TTL_SECONDS = 60
ACCESS_TOKEN_TTL_SECONDS = 3600
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600

REGISTER_PATH = "/register"
AUTHORIZE_PATH = "/authorize"
TOKEN_PATH = "/token"
CALLBACK_PATH = "/oauth/callback"
AS_METADATA_PATH = "/.well-known/oauth-authorization-server"

BROKER_PATHS = frozenset(
    {REGISTER_PATH, AUTHORIZE_PATH, TOKEN_PATH, CALLBACK_PATH, AS_METADATA_PATH}
)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _pkce_matches(verifier: str, challenge: str, method: str) -> bool:
    if method == "S256":
        return _b64url(hashlib.sha256(verifier.encode()).digest()) == challenge
    # OAuth 2.1 removes "plain"; rejecting it here keeps us from silently downgrading.
    return False


@dataclass
class PendingAuth:
    """One in-flight authorization, from /authorize until the Entra callback returns."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    client_state: str
    resource: str
    scope: str
    created_at: float = field(default_factory=time.time)


@dataclass
class IssuedCode:
    """An authorization code we minted, awaiting exchange at /token."""

    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    user_oid: str
    resource: str
    scope: str
    created_at: float = field(default_factory=time.time)


class Broker:
    def __init__(
        self,
        *,
        public_url: str,
        tenant_id: str,
        entra_client_id: str,
        entra_client_secret: str,
        allowed_oids: frozenset[str],
        signing_secret: str,
    ) -> None:
        self.public_url = public_url.rstrip("/")
        self.tenant_id = tenant_id
        self.entra_client_id = entra_client_id
        self.entra_client_secret = entra_client_secret
        self.allowed_oids = allowed_oids
        self._signing_secret = signing_secret
        self._pending: dict[str, PendingAuth] = {}
        self._codes: dict[str, IssuedCode] = {}

    # ---------------------------------------------------------------- Entra URLs
    @property
    def _entra_base(self) -> str:
        return f"https://login.microsoftonline.com/{self.tenant_id}"

    @property
    def _entra_authorize(self) -> str:
        return f"{self._entra_base}/oauth2/v2.0/authorize"

    @property
    def _entra_token(self) -> str:
        return f"{self._entra_base}/oauth2/v2.0/token"

    @property
    def _entra_jwks(self) -> str:
        return f"{self._entra_base}/discovery/v2.0/keys"

    @property
    def _entra_issuer(self) -> str:
        return f"{self._entra_base}/v2.0"

    @property
    def callback_url(self) -> str:
        return f"{self.public_url}{CALLBACK_PATH}"

    # ------------------------------------------------------------------ metadata
    def metadata(self) -> dict[str, Any]:
        """RFC 8414 document describing *us* as the authorization server."""
        return {
            "issuer": self.public_url,
            "authorization_endpoint": f"{self.public_url}{AUTHORIZE_PATH}",
            "token_endpoint": f"{self.public_url}{TOKEN_PATH}",
            "registration_endpoint": f"{self.public_url}{REGISTER_PATH}",
            "scopes_supported": ["mcp.access"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            # Advertising this is what tells the client we genuinely accept the
            # parameter Entra would have rejected.
            "resource_indicators_supported": True,
        }

    # -------------------------------------------------------- client registration
    def register(self, body: dict[str, Any]) -> Response:
        """RFC 7591 dynamic client registration.

        The returned ``client_id`` is itself a signed token carrying the registered
        redirect URIs, so no server-side store is needed and a restart can't orphan a
        registration. It is not a bearer credential — possession grants nothing without
        completing the full flow, which still requires an Entra sign-in.
        """
        redirect_uris = body.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris is required"},
                status_code=400,
            )
        for uri in redirect_uris:
            if not isinstance(uri, str) or not uri.startswith(("https://", "http://localhost")):
                return JSONResponse(
                    {
                        "error": "invalid_redirect_uri",
                        "error_description": f"redirect URIs must be https or http://localhost: {uri}",
                    },
                    status_code=400,
                )

        client_id = jwt.encode(
            {"redirect_uris": redirect_uris, "iat": int(time.time()), "typ": "client"},
            self._signing_secret,
            algorithm="HS256",
        )
        return JSONResponse(
            {
                "client_id": client_id,
                "redirect_uris": redirect_uris,
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "client_id_issued_at": int(time.time()),
            },
            status_code=201,
        )

    def _client_redirect_uris(self, client_id: str) -> list[str] | None:
        try:
            claims = jwt.decode(client_id, self._signing_secret, algorithms=["HS256"])
        except Exception:  # noqa: BLE001 - any decode failure means "unknown client"
            return None
        if claims.get("typ") != "client":
            return None
        uris = claims.get("redirect_uris")
        return uris if isinstance(uris, list) else None

    # ------------------------------------------------------------------ authorize
    def authorize(self, request: Request) -> Response:
        """Start the flow: validate the client's request, then hand off to Entra."""
        q = request.query_params
        client_id = q.get("client_id", "")
        redirect_uri = q.get("redirect_uri", "")
        code_challenge = q.get("code_challenge", "")
        method = q.get("code_challenge_method", "")

        registered = self._client_redirect_uris(client_id)
        if registered is None:
            return JSONResponse(
                {"error": "invalid_client", "error_description": "unknown client_id"},
                status_code=400,
            )
        # Exact match only — never redirect to something we weren't told about.
        if redirect_uri not in registered:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "redirect_uri not registered"},
                status_code=400,
            )
        if q.get("response_type") != "code":
            return self._redirect_error(redirect_uri, "unsupported_response_type", q.get("state", ""))
        if not code_challenge or method != "S256":
            return self._redirect_error(
                redirect_uri, "invalid_request", q.get("state", ""),
                "PKCE with S256 is required",
            )

        handle = secrets.token_urlsafe(24)
        self._sweep()
        self._pending[handle] = PendingAuth(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=method,
            client_state=q.get("state", ""),
            # Recorded so the issued token can be audience-bound to what the client
            # actually asked for, which is the security property `resource` exists for.
            resource=q.get("resource", self.public_url),
            scope=q.get("scope", "mcp.access"),
        )

        # The whole point: `resource` stops here. Entra sees only OIDC scopes, so the
        # AADSTS9010010 resource/scope conflict never arises.
        entra_params = {
            "client_id": self.entra_client_id,
            "response_type": "code",
            "redirect_uri": self.callback_url,
            "response_mode": "query",
            "scope": "openid profile offline_access",
            "state": handle,
            "prompt": "select_account",
        }
        return RedirectResponse(
            f"{self._entra_authorize}?{urllib.parse.urlencode(entra_params)}",
            status_code=302,
        )

    @staticmethod
    def _redirect_error(redirect_uri: str, error: str, state: str, desc: str = "") -> Response:
        params = {"error": error}
        if desc:
            params["error_description"] = desc
        if state:
            params["state"] = state
        joiner = "&" if "?" in redirect_uri else "?"
        return RedirectResponse(f"{redirect_uri}{joiner}{urllib.parse.urlencode(params)}", status_code=302)

    # ------------------------------------------------------------------- callback
    async def callback(self, request: Request) -> Response:
        """Entra has authenticated the user; verify it's the owner and issue our code."""
        q = request.query_params
        handle = q.get("state", "")
        pending = self._pending.pop(handle, None)
        if pending is None:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "unknown or expired state"},
                status_code=400,
            )

        if q.get("error"):
            return self._redirect_error(
                pending.redirect_uri, q.get("error", "access_denied"),
                pending.client_state, q.get("error_description", ""),
            )

        code = q.get("code", "")
        if not code:
            return self._redirect_error(pending.redirect_uri, "invalid_request", pending.client_state)

        try:
            claims = await self._exchange_with_entra(code)
        except Exception as exc:  # noqa: BLE001 - surfaced to the client as access_denied
            return self._redirect_error(
                pending.redirect_uri, "access_denied", pending.client_state,
                f"Microsoft sign-in could not be completed: {exc}",
            )

        oid = claims.get("oid")
        if not oid or oid not in self.allowed_oids:
            # Authentication succeeded, authorization did not. Deliberately vague to
            # the client; the operator sees the detail in the logs.
            return self._redirect_error(
                pending.redirect_uri, "access_denied", pending.client_state,
                "This account is not permitted to use this server.",
            )

        auth_code = secrets.token_urlsafe(32)
        self._codes[auth_code] = IssuedCode(
            client_id=pending.client_id,
            redirect_uri=pending.redirect_uri,
            code_challenge=pending.code_challenge,
            code_challenge_method=pending.code_challenge_method,
            user_oid=oid,
            resource=pending.resource,
            scope=pending.scope,
        )
        params = {"code": auth_code}
        if pending.client_state:
            params["state"] = pending.client_state
        joiner = "&" if "?" in pending.redirect_uri else "?"
        return RedirectResponse(
            f"{pending.redirect_uri}{joiner}{urllib.parse.urlencode(params)}", status_code=302
        )

    async def _exchange_with_entra(self, code: str) -> dict[str, Any]:
        """Swap Entra's code for an id_token and return its verified claims."""
        import httpx
        from jwt import PyJWKClient

        data = {
            "client_id": self.entra_client_id,
            "client_secret": self.entra_client_secret,
            "code": code,
            "grant_type": "authorization_code",
            "redirect_uri": self.callback_url,
            "scope": "openid profile offline_access",
        }
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.post(self._entra_token, data=data)
        if resp.status_code != 200:
            raise RuntimeError(f"Entra token exchange failed ({resp.status_code}): {resp.text[:300]}")

        id_token = resp.json().get("id_token")
        if not id_token:
            raise RuntimeError("Entra returned no id_token")

        signing_key = PyJWKClient(self._entra_jwks, timeout=10).get_signing_key_from_jwt(id_token)
        return jwt.decode(
            id_token,
            signing_key.key,
            algorithms=["RS256"],
            audience=self.entra_client_id,
            issuer=self._entra_issuer,
            leeway=60,
        )

    # ---------------------------------------------------------------------- token
    async def token(self, request: Request) -> Response:
        form = await request.form()
        grant = form.get("grant_type")
        if grant == "authorization_code":
            return self._grant_authorization_code(form)
        if grant == "refresh_token":
            return self._grant_refresh(form)
        return JSONResponse(
            {"error": "unsupported_grant_type", "error_description": str(grant)}, status_code=400
        )

    def _grant_authorization_code(self, form: Any) -> Response:
        self._sweep()
        issued = self._codes.pop(str(form.get("code", "")), None)
        if issued is None:
            return JSONResponse(
                {"error": "invalid_grant", "error_description": "code unknown, used, or expired"},
                status_code=400,
            )
        if str(form.get("redirect_uri", "")) != issued.redirect_uri:
            return JSONResponse({"error": "invalid_grant", "error_description": "redirect_uri mismatch"}, status_code=400)
        verifier = str(form.get("code_verifier", ""))
        if not _pkce_matches(verifier, issued.code_challenge, issued.code_challenge_method):
            return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, status_code=400)

        return self._token_response(issued.user_oid, issued.resource, issued.scope)

    def _grant_refresh(self, form: Any) -> Response:
        try:
            claims = jwt.decode(
                str(form.get("refresh_token", "")),
                self._signing_secret,
                algorithms=["HS256"],
                audience=self.public_url,
                issuer=self.public_url,
            )
        except Exception:  # noqa: BLE001
            return JSONResponse({"error": "invalid_grant", "error_description": "refresh token rejected"}, status_code=400)
        if claims.get("typ") != "refresh":
            return JSONResponse({"error": "invalid_grant", "error_description": "not a refresh token"}, status_code=400)
        # Re-check the allowlist on refresh so revoking access doesn't wait an hour.
        oid = claims.get("sub", "")
        if oid not in self.allowed_oids:
            return JSONResponse({"error": "invalid_grant", "error_description": "user no longer permitted"}, status_code=400)
        return self._token_response(oid, claims.get("aud_resource", self.public_url), claims.get("scope", "mcp.access"))

    def _token_response(self, oid: str, resource: str, scope: str) -> Response:
        now = int(time.time())
        access = jwt.encode(
            {
                "iss": self.public_url,
                # Audience-bound to what the client asked for, which is the security
                # property RFC 8707 exists to provide.
                "aud": resource,
                "sub": oid,
                "scope": scope,
                "typ": "access",
                "iat": now,
                "exp": now + ACCESS_TOKEN_TTL_SECONDS,
            },
            self._signing_secret,
            algorithm="HS256",
        )
        refresh = jwt.encode(
            {
                "iss": self.public_url,
                "aud": self.public_url,
                "sub": oid,
                "scope": scope,
                "aud_resource": resource,
                "typ": "refresh",
                "iat": now,
                "exp": now + REFRESH_TOKEN_TTL_SECONDS,
            },
            self._signing_secret,
            algorithm="HS256",
        )
        return JSONResponse(
            {
                "access_token": access,
                "token_type": "Bearer",
                "expires_in": ACCESS_TOKEN_TTL_SECONDS,
                "refresh_token": refresh,
                "scope": scope,
            },
            headers={"Cache-Control": "no-store"},
        )

    # --------------------------------------------------------------- verification
    def validate_access_token(self, token: str) -> dict[str, Any] | None:
        """Verify one of our own access tokens. Returns claims, or None."""
        try:
            claims = jwt.decode(
                token,
                self._signing_secret,
                algorithms=["HS256"],
                issuer=self.public_url,
                leeway=60,
                # Audience is checked below rather than here: the same server is
                # reachable at more than one path, so the acceptable set isn't fixed.
                options={"verify_aud": False},
            )
        except Exception:  # noqa: BLE001
            return None
        # Still audience-bound — the token must have been issued for this server.
        aud = claims.get("aud", "")
        if not isinstance(aud, str) or not aud.startswith(self.public_url):
            return None
        if True:
            if claims.get("typ") != "access":
                return None
            if claims.get("sub") not in self.allowed_oids:
                return None
            return claims
        return None

    # -------------------------------------------------------------------- upkeep
    def _sweep(self) -> None:
        """Drop expired in-flight state. Cheap, and bounds memory without a task."""
        now = time.time()
        for handle, pending in list(self._pending.items()):
            if now - pending.created_at > 600:
                self._pending.pop(handle, None)
        for code, issued in list(self._codes.items()):
            if now - issued.created_at > AUTH_CODE_TTL_SECONDS:
                self._codes.pop(code, None)


async def dispatch(broker: Broker, path: str, scope: Any, receive: Any, send: Any) -> bool:
    """Handle a broker route. Returns False if the path isn't ours."""
    if path not in BROKER_PATHS:
        return False

    request = Request(scope, receive)
    if path == AS_METADATA_PATH:
        response: Response = JSONResponse(broker.metadata())
    elif path == REGISTER_PATH:
        try:
            body = json.loads(await request.body() or b"{}")
        except json.JSONDecodeError:
            body = {}
        response = broker.register(body if isinstance(body, dict) else {})
    elif path == AUTHORIZE_PATH:
        response = broker.authorize(request)
    elif path == CALLBACK_PATH:
        response = await broker.callback(request)
    else:
        response = await broker.token(request)

    await response(scope, receive, send)
    return True
