"""Hosted (streamable-HTTP) transport with a shared-secret gate.

The local stdio transport needs no authentication: the server is a subprocess Claude
Code owns, and nothing listens on a socket. The moment the same tools are reachable
over HTTPS, that assumption is gone — so every request here has to prove it knows the
secret before it reaches the MCP application.

Two ways to present the secret, both accepted:

* **In the path** — ``https://host/<secret>/mcp``. This is the form to paste into a
  client that only accepts a URL, which is most of them.
* **As a bearer token** — ``Authorization: Bearer <secret>`` against ``https://host/mcp``.

A request with neither gets a bare 404, not a 401. A 401 confirms "something is here,
you just need the right key", which is exactly the hint a scanner wants.
"""

from __future__ import annotations

import hmac
import os
from typing import Any, Awaitable, Callable

from starlette.responses import JSONResponse, PlainTextResponse

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]

HEALTH_PATH = "/healthz"
METADATA_PATH = "/.well-known/oauth-protected-resource"
AS_METADATA_PATH = "/.well-known/oauth-authorization-server"


def _bearer_token(scope: Scope) -> str | None:
    """Pull the token out of an Authorization header, if there is one."""
    for raw_name, raw_value in scope.get("headers") or []:
        if raw_name.lower() != b"authorization":
            continue
        try:
            value = raw_value.decode("latin-1")
        except UnicodeDecodeError:
            return None
        scheme, _, token = value.partition(" ")
        if scheme.lower() == "bearer":
            return token.strip()
    return None


# Applied to every HTTP response. HSTS matters because the broker's /authorize and
# /oauth/callback are opened in a real browser; nosniff and no-referrer keep tokens and
# codes in the URL from leaking sideways out of that browser.
_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
)


def _harden(send: Send) -> Send:
    """Wrap ``send`` so security headers are added to whatever the app responds with.

    Done at the outermost layer so it also covers responses from the wrapped MCP
    application, which we don't otherwise control.
    """

    async def wrapped(message: dict[str, Any]) -> None:
        if message.get("type") == "http.response.start":
            headers = list(message.get("headers") or [])
            present = {name.lower() for name, _ in headers}
            headers.extend((n, v) for n, v in _SECURITY_HEADERS if n not in present)
            message = {**message, "headers": headers}
        await send(message)

    return wrapped


def _split_first_segment(path: str) -> tuple[str, str]:
    """Split ``/first/rest`` into ``("first", "/rest")``.

    Splitting on the separator rather than testing a prefix means a path like
    ``/<secret>EXTRA/mcp`` yields the segment ``<secret>EXTRA``, which then fails the
    comparison — there is no way to match on a prefix of the real secret.
    """
    if not path.startswith("/"):
        return "", path
    rest = path[1:]
    cut = rest.find("/")
    if cut == -1:
        return rest, "/"
    return rest[:cut], "/" + rest[cut + 1 :]


class SecretGate:
    """ASGI middleware enforcing the shared secret, in the path or in a header.

    On a path-based match the secret is stripped from ``scope["path"]`` and moved to
    ``scope["root_path"]``, mirroring what Starlette's own ``Mount`` does, so the
    wrapped MCP application sees the plain ``/mcp`` route it registered.

    Everything, including the health check, sits behind the secret. An endpoint that
    answers before authentication turns a host that looks like nothing into a host
    that is demonstrably running this software — which is exactly what an internet-wide
    scan is looking for.
    """

    def __init__(
        self,
        app: Callable[..., Awaitable[None]],
        secret: str = "",
        oauth_config: Any = None,
        broker: Any = None,
    ) -> None:
        from . import ratelimit

        self.app = app
        self._secret = secret
        self._oauth = oauth_config
        self._broker = broker
        self._validator = None
        # Two separate budgets: the broker endpoints are advertised and expected to be
        # called, the Entra branch is neither and can reach out to the network.
        self._broker_limiter = ratelimit.broker_limiter()
        self._entra_limiter = ratelimit.entra_limiter()
        if oauth_config is not None:
            from .oauth import TokenValidator

            self._validator = TokenValidator(oauth_config)

    def _matches(self, candidate: str | None) -> bool:
        """Constant-time shared-secret check.

        Returns False when no secret is configured, so removing the secret genuinely
        disables that route rather than making every caller match an empty string.
        """
        if not candidate or not self._secret:
            return False
        # Constant-time on both routes. The path form is the one an attacker can
        # actually iterate against, so it gets the same treatment as the header.
        #
        # Compared as bytes, not str: compare_digest raises TypeError on a str holding
        # any codepoint above 127, and both inputs are attacker-controlled. A request
        # for /%C3%A9/mcp would otherwise return a 500 — which tells a scanner there is
        # a Python application here, the exact thing the 404 below exists to withhold.
        return hmac.compare_digest(
            candidate.encode("utf-8", "surrogatepass"),
            self._secret.encode("utf-8", "surrogatepass"),
        )

    def _entra_rate_ok(self, scope: Scope) -> bool:
        """Whether this caller may spend an Entra validation right now.

        Being over the limit deliberately produces the ordinary 404/401 from `_deny`
        rather than a 429. A 429 would confirm to a scanner that it had found a live
        endpoint worth probing — the same reasoning as the bare 404 documented at the
        top of this module. On the broker paths the opposite applies and 429 is correct,
        because those endpoints are published in our own discovery document.
        """
        from . import ratelimit

        return self._entra_limiter.allow(ratelimit.client_key(scope))

    async def _oauth_ok(self, token: str | None) -> bool:
        """Validate an Entra-issued token, off the event loop.

        ``TokenValidator.validate`` does blocking network I/O when it has to fetch
        Entra's key set. Calling it inline would let one request stall every other
        request on this replica, so it runs in a worker thread. The threadpool caps the
        damage; it doesn't remove it, which is why the validator also has its own
        timeout and refetch throttle.
        """
        if self._validator is None or not token:
            return False
        import anyio.to_thread

        from .oauth import TokenError

        try:
            await anyio.to_thread.run_sync(self._validator.validate, token)
            return True
        except TokenError:
            # Deliberately opaque to the caller: an invalid token and an unknown user
            # produce the same response, so probing can't distinguish them.
            return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Startup/shutdown events carry no request to authenticate; pass them through
        # or the wrapped app's session manager never starts.
        if scope["type"] == "lifespan":
            await self.app(scope, receive, send)
            return

        if scope["type"] != "http":
            await self._deny(scope, receive, send)
            return

        send = _harden(send)
        path: str = scope.get("path", "/")

        # The broker's own OAuth endpoints are necessarily unauthenticated — they are
        # how a caller becomes authenticated in the first place.
        if self._broker is not None:
            from . import oauth_broker, ratelimit

            if path in oauth_broker.BROKER_PATHS:
                if not self._broker_limiter.allow(ratelimit.client_key(scope)):
                    # 429 is right here, unlike below: these endpoints are advertised in
                    # our own discovery document, so there is no camouflage to protect.
                    await JSONResponse(
                        {"error": "slow_down", "error_description": "too many requests"},
                        status_code=429,
                        headers={"Retry-After": "1"},
                    )(scope, receive, send)
                    return

            if await oauth_broker.dispatch(self._broker, path, scope, receive, send):
                return

        # RFC 9728 discovery must be readable without credentials — it is how a client
        # learns where to sign in. It exposes only the tenant and scope, never a secret.
        if self._oauth is not None and path == METADATA_PATH:
            from .oauth import protected_resource_metadata

            await JSONResponse(protected_resource_metadata(self._oauth))(scope, receive, send)
            return

        segment, remainder = _split_first_segment(path)
        bearer = _bearer_token(scope)

        # Order here is load-bearing, not incidental. Every branch grants identical
        # access, so precedence between them is invisible to a client — but only the
        # last one can touch the network, and it is reachable by anyone who sends an
        # Authorization header. Checking it last means the cheap local comparisons
        # answer first and a stranger's bearer never displaces a real caller.
        if self._broker is not None and bearer and self._broker.validate_access_token(bearer):
            remainder = path                                    # local HMAC verify
        elif self._matches(segment):                            # constant-time compare
            scope = dict(scope)
            scope["path"] = remainder
            scope["raw_path"] = remainder.encode("utf-8")
            scope["root_path"] = scope.get("root_path", "") + "/" + segment
        elif self._matches(bearer):                             # constant-time compare
            remainder = path
        elif bearer and self._entra_rate_ok(scope) and await self._oauth_ok(bearer):
            remainder = path                                    # may hit Entra's JWKS
        else:
            await self._deny(scope, receive, send)
            return

        # Any path ending in /mcp reaches the MCP app. This exists so the endpoint can
        # be published under a fresh URL when a client has cached stale discovery data
        # about this server — clients key that cache on the URL, and re-adding the same
        # one replays the stale verdict rather than re-fetching our metadata.
        if remainder != "/mcp" and remainder.endswith("/mcp"):
            remainder = "/mcp"
            scope = dict(scope)
            scope["path"] = remainder
            scope["raw_path"] = remainder.encode("utf-8")

        if remainder == HEALTH_PATH:
            await JSONResponse({"status": "ok"})(scope, receive, send)
            return

        await self.app(scope, receive, send)

    async def _deny(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await send({"type": "websocket.close", "code": 1008})
            return

        if self._oauth is not None:
            # With sign-in configured the spec requires telling the client where to
            # authenticate, so the 404 camouflage is traded for a 401 challenge.
            #
            # Be clear about what that costs: ingress is open to the internet (the
            # allowedClientCidrs allowlist in the Bicep template is empty, because
            # restricting it broke the connector), so this 401 does advertise the
            # server to anything that probes it. What it advertises is only "an OAuth
            # resource lives here" — every path past this point still requires a token
            # signed by us for an allowlisted Entra user.
            from .oauth import challenge_header

            await PlainTextResponse(
                "Unauthorized",
                status_code=401,
                headers={"WWW-Authenticate": challenge_header(self._oauth)},
            )(scope, receive, send)
            return

        await PlainTextResponse("Not Found", status_code=404)(scope, receive, send)


def fastmcp_security_kwargs() -> dict[str, Any]:
    """Transport-security settings to construct FastMCP with.

    FastMCP turns on DNS-rebinding protection automatically and, by default, allows
    only localhost Host headers. Behind Container Apps ingress the Host header is the
    public FQDN, so every request is rejected with 421 Misdirected Request before it
    reaches any of our code.

    The fix is to name the hosts we actually serve, not to switch the protection off:
    set GARMIN_COACH_ALLOWED_HOSTS to a comma-separated list. Note the matcher only
    understands exact hosts and a trailing ``:*`` port wildcard — ``*.example.com``
    does not work, so the full FQDN is required.

    With the variable unset, FastMCP's localhost default applies and local development
    behaves exactly as before.
    """
    raw = (os.getenv("GARMIN_COACH_ALLOWED_HOSTS") or "").strip()
    if not raw:
        return {}

    hosts = [h.strip() for h in raw.split(",") if h.strip()]
    if not hosts:
        return {}

    from mcp.server.transport_security import TransportSecuritySettings

    # Keep localhost so a container can still be exercised locally with the same config.
    allowed = hosts + ["127.0.0.1:*", "localhost:*", "[::1]:*"]
    origins = [f"https://{h}" for h in hosts] + [
        "http://127.0.0.1:*",
        "http://localhost:*",
        "http://[::1]:*",
    ]
    return {
        "transport_security": TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=allowed,
            allowed_origins=origins,
        )
    }


def build_app(mcp: Any, secret: str = "", oauth_config: Any = None, broker: Any = None) -> SecretGate:
    """Wrap a FastMCP server's streamable-HTTP app in the secret gate.

    The inner app owns a lifespan that starts the MCP session manager. Wrapping rather
    than mounting keeps that lifespan on the outermost app, where the ASGI server will
    actually run it — a sub-app mounted with ``Mount`` would never have its lifespan
    invoked, and the session manager would silently never start.
    """
    return SecretGate(mcp.streamable_http_app(), secret, oauth_config, broker)


def serve(
    mcp: Any,
    *,
    host: str,
    port: int,
    secret: str = "",
    oauth_config: Any = None,
    broker: Any = None,
    access_log: bool = False,
) -> None:
    """Run the gated app under uvicorn until the process is stopped."""
    import uvicorn

    uvicorn.run(
        build_app(mcp, secret, oauth_config, broker),
        host=host,
        port=port,
        # Container Apps terminates TLS and proxies; trust its forwarding headers so
        # request logging shows the real client rather than the ingress address.
        proxy_headers=True,
        forwarded_allow_ips="*",
        # Decided in config.py, which is the only place that can see this setting
        # alongside the shared secret. uvicorn logs the full request line, so the two
        # together would write a path-form secret into Log Analytics — config refuses
        # that combination outright rather than leaving it to a comment.
        access_log=access_log,
        # Don't advertise the stack in a "server:" header on every response.
        server_header=False,
    )
