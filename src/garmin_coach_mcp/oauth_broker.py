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
*Almost everything is stateless.* Client registrations, access tokens and refresh
tokens are all signed JWTs carrying their own state, so a container restart doesn't
sign you out or invalidate a registration. What is held in memory is small and
short-lived: in-flight authorizations, sixty-second authorization codes, and the ids of
refresh tokens already redeemed. Losing any of it to a restart costs at most one retry
— with the caveat that a restart also forgets which refresh tokens were spent, so
rotation detects replay only within the lifetime of a single container.

*Tokens are HS256.* We are both the issuer and the only verifier, so a shared signing
secret is simpler and has fewer failure modes than distributing a public key.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

import anyio.to_thread
import jwt
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response

logger = logging.getLogger(__name__)

# Short enough that a stolen code is near-useless, long enough for a browser redirect.
AUTH_CODE_TTL_SECONDS = 60
ACCESS_TOKEN_TTL_SECONDS = 3600
# Refresh tokens rotate on every use and each new one gets a fresh expiry, so this is a
# sliding *idle* window, not a cap on the session: a client that refreshes at least
# once per window stays signed in indefinitely. It was a week, and a week away from the
# connector meant signing in again — the whole point of hosting this is that an AI
# workflow can call it without a person present. Sixty days covers a holiday. A stolen
# token is still bounded: the allowlist is re-checked on every refresh, rotating
# GARMIN_COACH_BROKER_SECRET revokes everything at once, and rotation means a thief and
# the real client race each other on the same chain, which the replay check notices.
REFRESH_TOKEN_TTL_SECONDS = 60 * 24 * 3600
# Rotation's weak spot is a client that sends the refresh, never receives the answer
# (network drop, container cold start timing it out, two tabs refreshing at once), and
# retries with the token it still has. Strict single-use turns that into a forced
# sign-in. Within this window we treat a re-presentation as a retry and replay the
# *same* answer instead of minting a second chain, so a retry can't fork the session
# and an attacker who got the old token gains nothing they couldn't get from the
# response itself. Short, because the honest case is seconds, not minutes.
REFRESH_REUSE_GRACE_SECONDS = 60
# A registration is a durable credential; expire it so an abandoned one can't be
# revived months later.
CLIENT_REGISTRATION_TTL_SECONDS = 90 * 24 * 3600

# In-flight authorizations are held in memory and both /register and /authorize are
# necessarily unauthenticated, so the dict needs a hard ceiling — not just a TTL — or
# a stranger can grow it until the container is OOM-killed.
MAX_PENDING_AUTHS = 256
PENDING_AUTH_TTL_SECONDS = 300

# Unlike _pending, neither of these can be grown without a credential: a code needs a
# completed Entra sign-in by an allowlisted user, and a spent-jti entry needs a validly
# signed refresh token. The ceilings are defence in depth, not a live exposure.
MAX_ISSUED_CODES = 64
MAX_SPENT_REFRESH_JTIS = 4096

# Both unauthenticated POST bodies are buffered before we can inspect them, so the cap
# has to come first. 16 KiB is far above any real registration or token request.
MAX_REQUEST_BODY_BYTES = 16 * 1024

# The only scope this server issues or accepts.
DEFAULT_SCOPE = "mcp.access"
SUPPORTED_SCOPES = frozenset({DEFAULT_SCOPE})


def _normalize_scope(requested: Any) -> str:
    """Narrow a requested scope to what we actually grant.

    Narrowing rather than rejecting, per RFC 6749 §3.3: a client that asks for
    `openid profile` alongside ours should get a working token carrying only what we
    issue, not an error. Rejecting would break real clients and gain nothing, since the
    grant is decided here either way.
    """
    if not isinstance(requested, str):
        return DEFAULT_SCOPE
    granted = [s for s in requested.split() if s in SUPPORTED_SCOPES]
    return " ".join(granted) if granted else DEFAULT_SCOPE

# Hosts we will hand an authorization code to. Registration is open by RFC 7591, so
# without this an attacker can register their own redirect target, send the owner a
# link to *our* /authorize, and collect a code for the owner's account. Restricting
# the destination is what makes that attack pointless: the code can only ever be
# delivered to a real MCP client the owner already uses.
DEFAULT_ALLOWED_REDIRECT_HOSTS = frozenset(
    {"claude.ai", "claude.com", "localhost", "127.0.0.1", "::1"}
)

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


def load_allowed_redirect_hosts() -> frozenset[str]:
    """Hosts permitted as registration redirect targets.

    Override with ``GARMIN_COACH_ALLOWED_REDIRECT_HOSTS`` (comma-separated) when using
    a client the default set doesn't cover. Set it to ``*`` to accept any host, which
    restores RFC 7591's open behaviour and the phishing exposure that comes with it.
    """
    raw = (os.getenv("GARMIN_COACH_ALLOWED_REDIRECT_HOSTS") or "").strip()
    if not raw:
        return DEFAULT_ALLOWED_REDIRECT_HOSTS
    hosts = {h.strip().lower() for h in raw.split(",") if h.strip()}
    return frozenset(hosts) if hosts else DEFAULT_ALLOWED_REDIRECT_HOSTS


def _same_origin(candidate: Any, base: str) -> bool:
    """Whether ``candidate`` names the same scheme/host/port as ``base``.

    An MCP client's RFC 8707 ``resource`` is the server's canonical endpoint URI, so it
    carries a path (``https://host/mcp``) that our configured public URL does not. The
    path therefore has to be allowed to differ — but only the path.

    A ``startswith`` test allows that too, and also allows ``https://host.attacker
    .example``, which is a different server entirely. Comparing parsed origins accepts
    the first and rejects the second.
    """
    if not isinstance(candidate, str):
        return False
    try:
        a, b = urllib.parse.urlparse(candidate), urllib.parse.urlparse(base)
    except ValueError:
        return False
    return (
        bool(a.hostname)
        and a.scheme == b.scheme
        and a.hostname.lower() == (b.hostname or "").lower()
        and a.port == b.port
    )


def _redirect_uri_ok(uri: Any, allowed_hosts: frozenset[str]) -> bool:
    """Whether a registration may nominate ``uri`` as a redirect target.

    Parses and compares the host rather than testing a string prefix. A prefix test
    accepts ``http://localhost.attacker.example`` — the host is ``localhost.attacker
    .example``, not localhost, and the code would be delivered to a stranger in
    cleartext.
    """
    if not isinstance(uri, str) or len(uri) > 2048:
        return False
    try:
        parsed = urllib.parse.urlparse(uri)
    except ValueError:
        return False
    if parsed.fragment:  # RFC 6749 §3.1.2 forbids a fragment on a redirect URI
        return False
    host = (parsed.hostname or "").lower()
    if not host:
        return False
    # Plaintext is tolerable only to a loopback address, where there is no network hop.
    if parsed.scheme == "http":
        if host not in {"localhost", "127.0.0.1", "::1"}:
            return False
    elif parsed.scheme != "https":
        return False
    if "*" in allowed_hosts:
        return True
    return host in allowed_hosts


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
        allowed_redirect_hosts: frozenset[str] | None = None,
    ) -> None:
        self.public_url = public_url.rstrip("/")
        self.tenant_id = tenant_id
        self.entra_client_id = entra_client_id
        self.entra_client_secret = entra_client_secret
        self.allowed_oids = allowed_oids
        self.allowed_redirect_hosts = (
            allowed_redirect_hosts
            if allowed_redirect_hosts is not None
            else DEFAULT_ALLOWED_REDIRECT_HOSTS
        )
        self._signing_secret = signing_secret
        self._pending: dict[str, PendingAuth] = {}
        self._codes: dict[str, IssuedCode] = {}
        # Refresh tokens rotate, so a jti presented twice means the token was replayed
        # — either by an attacker or by a client that kept a copy. Either way the
        # session is no longer trustworthy.
        self._spent_refresh_jtis: dict[str, float] = {}
        # The answer we gave for each recently redeemed refresh token, kept only for
        # REFRESH_REUSE_GRACE_SECONDS so a retried refresh gets the same token pair.
        # A subset of _spent_refresh_jtis, so it is bounded by the same ceiling.
        self._recent_refresh_grants: dict[str, tuple[float, bytes]] = {}
        # Built on first sign-in and reused; guarded because the verify runs in a thread.
        self._entra_jwks_client: Any = None
        self._jwks_lock = threading.Lock()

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

        Registration is open to anyone who can reach the endpoint, because that is what
        RFC 7591 is, so the redirect host allowlist is doing the real work here: it is
        the only thing stopping a stranger from registering their own callback and
        phishing the owner through our own /authorize.
        """
        redirect_uris = body.get("redirect_uris") or []
        if not isinstance(redirect_uris, list) or not redirect_uris:
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris is required"},
                status_code=400,
            )
        if len(redirect_uris) > 10:
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": "too many redirect_uris"},
                status_code=400,
            )
        for uri in redirect_uris:
            if not _redirect_uri_ok(uri, self.allowed_redirect_hosts):
                logger.warning("rejected client registration for redirect_uri %r", uri)
                return JSONResponse(
                    {
                        "error": "invalid_redirect_uri",
                        "error_description": (
                            "redirect_uri must be https (or http on loopback) and its host "
                            "must appear in GARMIN_COACH_ALLOWED_REDIRECT_HOSTS"
                        ),
                    },
                    status_code=400,
                )

        now = int(time.time())
        client_id = jwt.encode(
            {
                "redirect_uris": redirect_uris,
                "iat": now,
                "exp": now + CLIENT_REGISTRATION_TTL_SECONDS,
                "typ": "client",
            },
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
        if not isinstance(uris, list):
            return None
        # Re-check against the current allowlist rather than trusting what registration
        # accepted. A client_id signed before the allowlist existed — or before a host
        # was removed from it — must not keep working on the strength of its signature.
        return [u for u in uris if _redirect_uri_ok(u, self.allowed_redirect_hosts)] or None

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
        # RFC 8707: the only resource we can issue a token for is ourselves. The client
        # names an endpoint on this server, so the path may differ from our configured
        # public URL — but echoing an arbitrary caller-supplied value into `aud` would
        # make the audience binding decorative, so the origin must be ours.
        resource = (q.get("resource") or self.public_url).rstrip("/")
        if not _same_origin(resource, self.public_url):
            return self._redirect_error(
                redirect_uri, "invalid_target", q.get("state", ""),
                "resource must identify this server",
            )

        handle = secrets.token_urlsafe(24)
        self._sweep()
        self._pending[handle] = PendingAuth(
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=method,
            client_state=q.get("state", ""),
            resource=resource,
            scope=_normalize_scope(q.get("scope")),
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
        except Exception:  # noqa: BLE001 - surfaced to the client as access_denied
            # The detail goes to the log, not into the redirect. Entra's error bodies
            # carry correlation and tenant identifiers, and the redirect target is a
            # third party whose access log we do not control.
            logger.exception("Entra token exchange failed")
            return self._redirect_error(
                pending.redirect_uri, "access_denied", pending.client_state,
                "Microsoft sign-in could not be completed.",
            )

        oid = claims.get("oid")
        if not oid or oid not in self.allowed_oids:
            # Authentication succeeded, authorization did not. Deliberately vague to
            # the client; the operator sees the detail in the logs.
            logger.warning("rejected sign-in for non-allowlisted oid %r", oid)
            return self._redirect_error(
                pending.redirect_uri, "access_denied", pending.client_state,
                "This account is not permitted to use this server.",
            )

        auth_code = secrets.token_urlsafe(32)
        # Without this, _codes is only ever pruned by a later /authorize or /token, so an
        # abandoned sign-in leaves an entry for the lifetime of the container.
        self._sweep()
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

        # Reuse one client across sign-ins: constructing it per callback refetched
        # Entra's entire key set every time. Both the lookup and the decode block, so
        # they run in a thread rather than on the event loop.
        with self._jwks_lock:
            if self._entra_jwks_client is None:
                self._entra_jwks_client = PyJWKClient(self._entra_jwks, cache_keys=True, timeout=10)
            jwks_client = self._entra_jwks_client

        def _verify() -> dict[str, Any]:
            signing_key = jwks_client.get_signing_key_from_jwt(id_token)
            return jwt.decode(
                id_token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self.entra_client_id,
                issuer=self._entra_issuer,
                leeway=60,
            )

        return await anyio.to_thread.run_sync(_verify)

    # ---------------------------------------------------------------------- token
    def token(self, form: Any) -> Response:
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
        # RFC 6749 §4.1.3 requires client_id from a public client. The code is already
        # bound to a redirect_uri and a PKCE challenge, so this is belt-and-braces —
        # but the field was being stored and never read, which is how bindings rot.
        presented = str(form.get("client_id", ""))
        if not presented or not hmac.compare_digest(
            presented.encode("utf-8", "surrogatepass"),
            issued.client_id.encode("utf-8", "surrogatepass"),
        ):
            # Distinctive on purpose: if a real client ever omits client_id, this line
            # is what makes a failed sign-in diagnosable from the container log alone.
            logger.warning(
                "token request rejected: client_id %s",
                "mismatched" if presented else "absent",
            )
            return JSONResponse(
                {"error": "invalid_client", "error_description": "client_id mismatch"},
                status_code=400,
            )
        if str(form.get("redirect_uri", "")) != issued.redirect_uri:
            return JSONResponse({"error": "invalid_grant", "error_description": "redirect_uri mismatch"}, status_code=400)
        verifier = str(form.get("code_verifier", ""))
        if not _pkce_matches(verifier, issued.code_challenge, issued.code_challenge_method):
            return JSONResponse({"error": "invalid_grant", "error_description": "PKCE verification failed"}, status_code=400)

        return self._token_response(issued.user_oid, issued.resource, issued.scope)

    def _grant_refresh(self, form: Any) -> Response:
        self._sweep()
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
        # Rotation: each refresh token is redeemable once. A second presentation means
        # a copy is in circulation, so the honest response is to stop honouring the
        # chain rather than to keep serving both holders (OAuth 2.1 §4.14.2).
        jti = claims.get("jti")
        if not isinstance(jti, str) or not jti:
            return JSONResponse({"error": "invalid_grant", "error_description": "refresh token rejected"}, status_code=400)
        # Re-check the allowlist on refresh so revoking access doesn't wait an hour.
        # Before the replay branch, so a retry can't outlive a revocation either.
        oid = claims.get("sub", "")
        if oid not in self.allowed_oids:
            return JSONResponse({"error": "invalid_grant", "error_description": "user no longer permitted"}, status_code=400)
        if jti in self._spent_refresh_jtis:
            recent = self._recent_refresh_grants.get(jti)
            if recent is not None and time.time() - recent[0] <= REFRESH_REUSE_GRACE_SECONDS:
                # A retry of a refresh whose answer was lost. Same body, not a new
                # pair: a second chain would let one leaked token fork the session.
                logger.info("refresh token re-presented within grace; replaying prior response")
                return Response(
                    recent[1],
                    media_type="application/json",
                    headers={"Cache-Control": "no-store"},
                )
            logger.warning("refresh token replay detected for sub %r", claims.get("sub"))
            return JSONResponse({"error": "invalid_grant", "error_description": "refresh token already used"}, status_code=400)

        exp = claims.get("exp")
        self._spent_refresh_jtis[jti] = float(exp) if isinstance(exp, (int, float)) else time.time()
        # Carry the originally-requested resource forward so a refreshed token has the
        # same audience as the one it replaces — re-validated, not simply trusted,
        # because it has been outside our process since it was issued.
        resource = claims.get("aud_resource")
        if not _same_origin(resource, self.public_url):
            resource = self.public_url
        response = self._token_response(oid, resource, _normalize_scope(claims.get("scope")))
        self._recent_refresh_grants[jti] = (time.time(), bytes(response.body))
        return response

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
                # Identifies this token so redeeming it can retire it; without a jti a
                # stateless refresh token is replayable for its whole lifetime.
                "jti": secrets.token_urlsafe(16),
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
                # Audience is checked below rather than here: it names an endpoint on
                # this server, so its path isn't fixed and PyJWT's equality test would
                # reject a legitimate token.
                options={"verify_aud": False, "require": ["exp", "iat", "aud", "iss"]},
            )
        except Exception:  # noqa: BLE001
            return None
        # Origin comparison, not a prefix test: the path may vary, the server may not.
        # `startswith` would accept a token minted for `https://our-host.attacker
        # .example`, which is exactly the confusion `aud` exists to prevent.
        if not _same_origin(claims.get("aud"), self.public_url):
            return None
        if claims.get("typ") != "access":
            return None
        if claims.get("sub") not in self.allowed_oids:
            return None
        # Symmetry with the same check on the direct-Entra path in oauth.py. The empty
        # case is a deliberate allowance for tokens minted before scope was recorded;
        # since we now only ever issue `mcp.access`, it is inert going forward and can
        # be removed once no pre-existing token can still be valid (max 1 hour).
        granted = set((claims.get("scope") or "").split())
        if granted and DEFAULT_SCOPE not in granted:
            return None
        return claims

    # -------------------------------------------------------------------- upkeep
    def _sweep(self) -> None:
        """Drop expired in-flight state. Cheap, and bounds memory without a task."""
        now = time.time()
        for handle, pending in list(self._pending.items()):
            if now - pending.created_at > PENDING_AUTH_TTL_SECONDS:
                self._pending.pop(handle, None)
        # A TTL alone doesn't bound an unauthenticated endpoint: a caller can create
        # entries faster than they expire. Evict oldest-first once over the ceiling so
        # the worst an attacker achieves is knocking out their own in-flight sign-ins.
        if len(self._pending) > MAX_PENDING_AUTHS:
            oldest = sorted(self._pending.items(), key=lambda kv: kv[1].created_at)
            for handle, _ in oldest[: len(self._pending) - MAX_PENDING_AUTHS]:
                self._pending.pop(handle, None)
        for code, issued in list(self._codes.items()):
            if now - issued.created_at > AUTH_CODE_TTL_SECONDS:
                self._codes.pop(code, None)
        if len(self._codes) > MAX_ISSUED_CODES:
            oldest_codes = sorted(self._codes.items(), key=lambda kv: kv[1].created_at)
            for code, _ in oldest_codes[: len(self._codes) - MAX_ISSUED_CODES]:
                self._codes.pop(code, None)

        # A spent jti only needs remembering until the token it names would have
        # expired anyway; after that the signature check rejects it on its own.
        for jti, expires_at in list(self._spent_refresh_jtis.items()):
            if now > expires_at:
                self._spent_refresh_jtis.pop(jti, None)
        # These hold live tokens, so drop them the moment the grace window closes
        # rather than waiting for the spent entry itself to age out.
        for jti, (redeemed_at, _) in list(self._recent_refresh_grants.items()):
            if now - redeemed_at > REFRESH_REUSE_GRACE_SECONDS or jti not in self._spent_refresh_jtis:
                self._recent_refresh_grants.pop(jti, None)
        if len(self._spent_refresh_jtis) > MAX_SPENT_REFRESH_JTIS:
            # Evict by *soonest expiry*, not by insertion order. Dropping a jti re-enables
            # replay of that one refresh token until its own exp, so the only defensible
            # choice is to discard the entries whose tokens were closest to expiring
            # anyway — that keeps the residual replay window as small as eviction allows.
            by_expiry = sorted(self._spent_refresh_jtis.items(), key=lambda kv: kv[1])
            excess = len(self._spent_refresh_jtis) - MAX_SPENT_REFRESH_JTIS
            for jti, _ in by_expiry[:excess]:
                self._spent_refresh_jtis.pop(jti, None)
                self._recent_refresh_grants.pop(jti, None)


async def _read_capped_body(request: Request) -> bytes | None:
    """Read a request body, or None if it exceeds ``MAX_REQUEST_BODY_BYTES``.

    Checks Content-Length before reading anything, then still counts while streaming —
    the header is absent on a chunked request and is in any case just a claim.
    """
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > MAX_REQUEST_BODY_BYTES:
                return None
        except ValueError:
            return None

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > MAX_REQUEST_BODY_BYTES:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _too_large() -> Response:
    return JSONResponse(
        {"error": "invalid_request", "error_description": "request body too large"},
        status_code=413,
    )


async def dispatch(broker: Broker, path: str, scope: Any, receive: Any, send: Any) -> bool:
    """Handle a broker route. Returns False if the path isn't ours."""
    if path not in BROKER_PATHS:
        return False

    request = Request(scope, receive)
    if path == AS_METADATA_PATH:
        response: Response = JSONResponse(broker.metadata())
    elif path == REGISTER_PATH:
        raw = await _read_capped_body(request)
        if raw is None:
            response = _too_large()
        else:
            try:
                body = json.loads(raw or b"{}")
            except json.JSONDecodeError:
                body = {}
            response = broker.register(body if isinstance(body, dict) else {})
    elif path == AUTHORIZE_PATH:
        response = broker.authorize(request)
    elif path == CALLBACK_PATH:
        response = await broker.callback(request)
    else:
        raw = await _read_capped_body(request)
        if raw is None:
            response = _too_large()
        else:
            # Parsed here rather than via request.form(): form() buffers without a cap
            # and pulls in multipart handling this endpoint has no use for.
            form = dict(
                urllib.parse.parse_qsl(
                    raw.decode("utf-8", "replace"), keep_blank_values=True
                )
            )
            response = broker.token(form)

    await response(scope, receive, send)
    return True
