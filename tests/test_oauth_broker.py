"""Tests for the OAuth broker's unauthenticated endpoints.

These five routes — /register, /authorize, /token, /oauth/callback and the RFC 8414
metadata — are deliberately exempt from the shared-secret gate, because they are how a
caller becomes authenticated in the first place. That makes them the only part of this
server reachable by anyone on the internet, so what they refuse to do matters more than
what they do.

Run with pytest, or directly: `python tests/test_oauth_broker.py`
"""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import jwt  # noqa: E402

from garmin_coach_mcp import oauth_broker  # noqa: E402

PUBLIC_URL = "https://coach.example.com"
SIGNING_SECRET = "broker-signing-secret-long-enough-for-config"
OWNER_OID = "00000000-1111-2222-3333-444444444444"


def _broker(**kwargs) -> oauth_broker.Broker:
    return oauth_broker.Broker(
        public_url=PUBLIC_URL,
        tenant_id="tenant-id",
        entra_client_id="entra-client-id",
        entra_client_secret="entra-client-secret",
        allowed_oids=frozenset({OWNER_OID}),
        signing_secret=SIGNING_SECRET,
        **kwargs,
    )


def _register(broker: oauth_broker.Broker, uri: str):
    return broker.register({"redirect_uris": [uri]})


# --------------------------------------------------------------- redirect targets
def test_attacker_controlled_redirect_host_is_refused() -> None:
    """The core defence against authorization-code phishing.

    Registration is open to anyone by RFC 7591, so if any redirect host were accepted a
    stranger could register their own callback, send the owner a link to *our*
    /authorize, and collect a code for the owner's account. PKCE does not help: the
    attacker generated the challenge, so they hold the verifier.
    """
    broker = _broker()
    for uri in (
        "https://attacker.example/cb",
        "https://claude.ai.attacker.example/cb",
        "http://evil.example/cb",
    ):
        assert _register(broker, uri).status_code == 400, uri


def test_localhost_prefix_lookalikes_are_refused() -> None:
    """`startswith("http://localhost")` accepts all of these; host comparison doesn't.

    Each would deliver an authorization code to a stranger over plaintext HTTP.
    """
    broker = _broker()
    for uri in (
        "http://localhost.attacker.example/cb",
        "http://localhostattacker.example/cb",
        "http://localhost@attacker.example/cb",
    ):
        assert _register(broker, uri).status_code == 400, uri


def test_real_client_hosts_are_accepted() -> None:
    broker = _broker()
    for uri in (
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "http://localhost:33418/oauth/callback",
        "http://127.0.0.1:8080/cb",
    ):
        assert _register(broker, uri).status_code == 201, uri


def test_non_http_schemes_are_refused() -> None:
    broker = _broker()
    for uri in ("javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "//claude.ai/cb"):
        assert _register(broker, uri).status_code == 400, uri


def test_wildcard_host_allowlist_is_honoured_when_asked_for() -> None:
    """Explicit opt-out stays possible; it just isn't the default."""
    broker = _broker(allowed_redirect_hosts=frozenset({"*"}))
    assert _register(broker, "https://anything.example/cb").status_code == 201


def test_registration_signed_before_the_allowlist_stops_working() -> None:
    """A client_id is a signed token, so a stale one would otherwise stay valid.

    Re-checking the redirect URIs on use — not only at registration — is what stops a
    client_id minted under a looser allowlist from outliving it.
    """
    permissive = _broker(allowed_redirect_hosts=frozenset({"*"}))
    body = _register(permissive, "https://attacker.example/cb").body
    client_id = jwt.decode(
        __import__("json").loads(body)["client_id"], SIGNING_SECRET, algorithms=["HS256"]
    )
    assert client_id["redirect_uris"] == ["https://attacker.example/cb"]

    strict = _broker()
    raw_client_id = __import__("json").loads(body)["client_id"]
    assert strict._client_redirect_uris(raw_client_id) is None


def test_registration_expires() -> None:
    broker = _broker()
    stale = jwt.encode(
        {
            "redirect_uris": ["https://claude.ai/cb"],
            "typ": "client",
            "iat": int(time.time()) - 10_000,
            "exp": int(time.time()) - 10,
        },
        SIGNING_SECRET,
        algorithm="HS256",
    )
    assert broker._client_redirect_uris(stale) is None


# ------------------------------------------------------------------ access tokens
def _access_token(broker: oauth_broker.Broker, **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": PUBLIC_URL,
        "aud": PUBLIC_URL,
        "sub": OWNER_OID,
        "typ": "access",
        "scope": "mcp.access",
        "iat": now,
        "exp": now + 3600,
    }
    claims.update(overrides)
    return jwt.encode(claims, SIGNING_SECRET, algorithm="HS256")


def test_valid_access_token_is_accepted() -> None:
    broker = _broker()
    assert broker.validate_access_token(_access_token(broker)) is not None


def test_audience_from_another_origin_is_rejected() -> None:
    """A prefix check accepts a token minted for `<our-url>.attacker.example`."""
    broker = _broker()
    for aud in (
        f"{PUBLIC_URL}.attacker.example",
        f"{PUBLIC_URL}x",
        f"{PUBLIC_URL}.attacker.example/mcp",
        "https://elsewhere.example",
        "http://coach.example.com",  # right host, wrong scheme
        "https://coach.example.com:8443/mcp",  # right host, wrong port
    ):
        assert broker.validate_access_token(_access_token(broker, aud=aud)) is None, aud


def test_audience_may_name_any_path_on_this_server() -> None:
    """An MCP client's `resource` is the endpoint URI, so it carries a path.

    Requiring `aud` to equal the bare public URL would reject every real token the
    connector presents.
    """
    broker = _broker()
    for aud in (PUBLIC_URL, f"{PUBLIC_URL}/mcp", f"{PUBLIC_URL}/some-secret/mcp"):
        assert broker.validate_access_token(_access_token(broker, aud=aud)) is not None, aud


def test_refresh_token_is_not_usable_as_an_access_token() -> None:
    broker = _broker()
    assert broker.validate_access_token(_access_token(broker, typ="refresh")) is None


def test_token_for_another_user_is_rejected() -> None:
    broker = _broker()
    assert broker.validate_access_token(_access_token(broker, sub="somebody-else")) is None


def test_token_signed_with_another_key_is_rejected() -> None:
    broker = _broker()
    forged = jwt.encode(
        {"iss": PUBLIC_URL, "aud": PUBLIC_URL, "sub": OWNER_OID, "typ": "access",
         "iat": int(time.time()), "exp": int(time.time()) + 3600},
        "a-different-signing-secret-entirely",
        algorithm="HS256",
    )
    assert broker.validate_access_token(forged) is None


def test_expired_token_is_rejected() -> None:
    broker = _broker()
    now = int(time.time())
    assert broker.validate_access_token(
        _access_token(broker, iat=now - 7200, exp=now - 3600)
    ) is None


# ---------------------------------------------------------------- refresh rotation
class _Form(dict):
    """Stands in for a Starlette FormData, which is just a mapping here."""


def _issue_pair(broker: oauth_broker.Broker) -> dict:
    import json

    response = broker._token_response(OWNER_OID, PUBLIC_URL, "mcp.access")
    return json.loads(response.body)


def test_refresh_token_is_single_use() -> None:
    """Rotation. A refresh token presented twice means a copy is in circulation."""
    import json

    broker = _broker()
    refresh = _issue_pair(broker)["refresh_token"]

    first = broker._grant_refresh(_Form(refresh_token=refresh))
    assert first.status_code == 200
    rotated = json.loads(first.body)["refresh_token"]
    assert rotated != refresh, "each redemption must mint a new refresh token"

    # Past the retry grace, a second presentation is a replay.
    jti = jwt.decode(refresh, options={"verify_signature": False})["jti"]
    redeemed_at, body = broker._recent_refresh_grants[jti]
    broker._recent_refresh_grants[jti] = (
        redeemed_at - oauth_broker.REFRESH_REUSE_GRACE_SECONDS - 1, body
    )
    replay = broker._grant_refresh(_Form(refresh_token=refresh))
    assert replay.status_code == 400

    # The rotated token still works, so a legitimate client isn't locked out.
    assert broker._grant_refresh(_Form(refresh_token=rotated)).status_code == 200


def test_refresh_retried_within_grace_returns_the_same_pair() -> None:
    """A client whose refresh answer was lost retries with the token it still holds.

    Strict single-use turned that into a forced sign-in. Within the grace window the
    retry must get the *identical* answer — not a second, independent chain.
    """
    import json

    broker = _broker()
    refresh = _issue_pair(broker)["refresh_token"]

    first = broker._grant_refresh(_Form(refresh_token=refresh))
    retry = broker._grant_refresh(_Form(refresh_token=refresh))
    assert first.status_code == 200
    assert retry.status_code == 200
    assert json.loads(retry.body) == json.loads(first.body)
    assert retry.headers.get("cache-control") == "no-store"

    # The pair handed out on the retry is a working one.
    rotated = json.loads(retry.body)["refresh_token"]
    assert broker._grant_refresh(_Form(refresh_token=rotated)).status_code == 200


def test_refresh_reuse_after_grace_is_still_a_replay() -> None:
    broker = _broker()
    refresh = _issue_pair(broker)["refresh_token"]
    assert broker._grant_refresh(_Form(refresh_token=refresh)).status_code == 200

    jti = jwt.decode(refresh, options={"verify_signature": False})["jti"]
    redeemed_at, body = broker._recent_refresh_grants[jti]
    broker._recent_refresh_grants[jti] = (
        redeemed_at - oauth_broker.REFRESH_REUSE_GRACE_SECONDS - 1, body
    )
    assert broker._grant_refresh(_Form(refresh_token=refresh)).status_code == 400


def test_refresh_retry_does_not_outlive_a_revocation() -> None:
    broker = _broker()
    refresh = _issue_pair(broker)["refresh_token"]
    assert broker._grant_refresh(_Form(refresh_token=refresh)).status_code == 200
    broker.allowed_oids = frozenset()
    assert broker._grant_refresh(_Form(refresh_token=refresh)).status_code == 400


def test_recent_refresh_answers_are_swept_after_grace() -> None:
    """They hold live tokens; keeping them past the window would serve no retry."""
    broker = _broker()
    now = time.time()
    broker._spent_refresh_jtis["stale"] = now + 3600
    broker._spent_refresh_jtis["fresh"] = now + 3600
    broker._recent_refresh_grants["stale"] = (
        now - oauth_broker.REFRESH_REUSE_GRACE_SECONDS - 1, b"{}"
    )
    broker._recent_refresh_grants["fresh"] = (now, b"{}")
    broker._sweep()
    assert "stale" not in broker._recent_refresh_grants
    assert "fresh" in broker._recent_refresh_grants


def test_refresh_window_slides_and_outlasts_a_week() -> None:
    """Each refresh restarts the idle window; a week away must not force a sign-in."""
    broker = _broker()
    assert oauth_broker.REFRESH_TOKEN_TTL_SECONDS >= 30 * 24 * 3600
    refresh = _issue_pair(broker)["refresh_token"]
    claims = jwt.decode(refresh, options={"verify_signature": False})
    assert claims["exp"] - claims["iat"] == oauth_broker.REFRESH_TOKEN_TTL_SECONDS

    import json

    rotated = json.loads(broker._grant_refresh(_Form(refresh_token=refresh)).body)["refresh_token"]
    rotated_claims = jwt.decode(rotated, options={"verify_signature": False})
    assert rotated_claims["exp"] >= claims["exp"], "a refresh must not shorten the window"
    assert rotated_claims["exp"] - rotated_claims["iat"] == oauth_broker.REFRESH_TOKEN_TTL_SECONDS


def test_refresh_rejects_a_revoked_user() -> None:
    broker = _broker()
    refresh = _issue_pair(broker)["refresh_token"]
    broker.allowed_oids = frozenset()
    assert broker._grant_refresh(_Form(refresh_token=refresh)).status_code == 400


def test_access_token_is_not_usable_as_a_refresh_token() -> None:
    broker = _broker()
    access = _issue_pair(broker)["access_token"]
    assert broker._grant_refresh(_Form(refresh_token=access)).status_code == 400


# --------------------------------------------------------------------- memory use
def test_pending_authorizations_are_bounded() -> None:
    """/authorize is unauthenticated, so a TTL alone doesn't bound it.

    A caller can create entries faster than they expire; without a hard ceiling this is
    a free way to grow a 0.5 GiB single-replica container until it is OOM-killed.
    """
    broker = _broker()
    for i in range(oauth_broker.MAX_PENDING_AUTHS * 3):
        broker._pending[f"handle-{i}"] = oauth_broker.PendingAuth(
            client_id="c", redirect_uri="https://claude.ai/cb", code_challenge="x",
            code_challenge_method="S256", client_state="", resource=PUBLIC_URL,
            scope="mcp.access",
        )
        broker._sweep()
    assert len(broker._pending) <= oauth_broker.MAX_PENDING_AUTHS


def test_spent_refresh_ids_are_swept() -> None:
    broker = _broker()
    broker._spent_refresh_jtis["old"] = time.time() - 10
    broker._spent_refresh_jtis["current"] = time.time() + 3600
    broker._sweep()
    assert "old" not in broker._spent_refresh_jtis
    assert "current" in broker._spent_refresh_jtis


# ----------------------------------------------------------------- host allowlist
def test_allowlist_env_override() -> None:
    old = os.environ.get("GARMIN_COACH_ALLOWED_REDIRECT_HOSTS")
    try:
        os.environ["GARMIN_COACH_ALLOWED_REDIRECT_HOSTS"] = "example.test, Other.Test"
        assert oauth_broker.load_allowed_redirect_hosts() == frozenset(
            {"example.test", "other.test"}
        )
        os.environ.pop("GARMIN_COACH_ALLOWED_REDIRECT_HOSTS")
        assert (
            oauth_broker.load_allowed_redirect_hosts()
            == oauth_broker.DEFAULT_ALLOWED_REDIRECT_HOSTS
        )
    finally:
        if old is None:
            os.environ.pop("GARMIN_COACH_ALLOWED_REDIRECT_HOSTS", None)
        else:
            os.environ["GARMIN_COACH_ALLOWED_REDIRECT_HOSTS"] = old


# ------------------------------------------------------- authorization-code grant
def _complete_authorize(broker, *, scope_param=None, resource=None):
    """Drive /authorize then the Entra callback, returning the issued code + client_id."""
    import json as _json
    from urllib.parse import parse_qs, urlparse

    client_id = _json.loads(_register(broker, "https://claude.ai/cb").body)["client_id"]
    verifier = "verifier-abc123"
    challenge = oauth_broker._b64url(
        __import__("hashlib").sha256(verifier.encode()).digest()
    )
    params = {
        "client_id": client_id,
        "redirect_uri": "https://claude.ai/cb",
        "response_type": "code",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": "st",
    }
    if scope_param is not None:
        params["scope"] = scope_param
    if resource is not None:
        params["resource"] = resource

    resp = broker.authorize(_request(params))
    assert resp.status_code == 302, resp.body
    handle = parse_qs(urlparse(resp.headers["location"]).query)["state"][0]

    pending = broker._pending.pop(handle)
    code = __import__("secrets").token_urlsafe(32)
    broker._codes[code] = oauth_broker.IssuedCode(
        client_id=pending.client_id,
        redirect_uri=pending.redirect_uri,
        code_challenge=pending.code_challenge,
        code_challenge_method=pending.code_challenge_method,
        user_oid=OWNER_OID,
        resource=pending.resource,
        scope=pending.scope,
    )
    return code, client_id, verifier


def _request(params: dict):
    """A minimal Starlette Request carrying only a query string."""
    from urllib.parse import urlencode

    from starlette.requests import Request

    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/authorize",
            "headers": [],
            "query_string": urlencode(params).encode(),
        }
    )


def test_authorize_rejects_unknown_client_and_unregistered_redirect() -> None:
    broker = _broker()
    assert broker.authorize(_request({"client_id": "nope", "redirect_uri": "https://claude.ai/cb"})).status_code == 400
    import json as _json

    cid = _json.loads(_register(broker, "https://claude.ai/cb").body)["client_id"]
    resp = broker.authorize(_request({"client_id": cid, "redirect_uri": "https://claude.ai/other"}))
    assert resp.status_code == 400


def test_authorize_requires_s256_pkce() -> None:
    import json as _json

    broker = _broker()
    cid = _json.loads(_register(broker, "https://claude.ai/cb").body)["client_id"]
    for method, challenge in (("plain", "abc"), ("S256", "")):
        resp = broker.authorize(_request({
            "client_id": cid, "redirect_uri": "https://claude.ai/cb", "response_type": "code",
            "code_challenge": challenge, "code_challenge_method": method, "state": "s",
        }))
        assert resp.status_code == 302
        assert "invalid_request" in resp.headers["location"]


def test_authorize_accepts_the_endpoint_uri_as_resource() -> None:
    """The live-compat case: MCP clients send `resource` WITH a path.

    Tightening `_same_origin` into an equality check would reject every real sign-in,
    so this test exists to make that mistake fail loudly here rather than in production.
    """
    broker = _broker()
    code, _, _ = _complete_authorize(broker, resource=f"{PUBLIC_URL}/mcp")
    assert broker._codes[code].resource == f"{PUBLIC_URL}/mcp"


def test_authorize_rejects_a_foreign_resource() -> None:
    import json as _json

    broker = _broker()
    cid = _json.loads(_register(broker, "https://claude.ai/cb").body)["client_id"]
    resp = broker.authorize(_request({
        "client_id": cid, "redirect_uri": "https://claude.ai/cb", "response_type": "code",
        "code_challenge": "x" * 43, "code_challenge_method": "S256",
        "resource": "https://attacker.example/mcp",
    }))
    assert resp.status_code == 302
    assert "invalid_target" in resp.headers["location"]


def test_code_exchange_requires_the_matching_client_id() -> None:
    """RFC 6749 §4.1.3. The field was stored and never read before this."""
    broker = _broker()
    code, client_id, verifier = _complete_authorize(broker)

    missing = broker.token(_Form(
        grant_type="authorization_code", code=code,
        redirect_uri="https://claude.ai/cb", code_verifier=verifier,
    ))
    assert missing.status_code == 400

    code, client_id, verifier = _complete_authorize(broker)
    wrong = broker.token(_Form(
        grant_type="authorization_code", code=code, client_id="some-other-client",
        redirect_uri="https://claude.ai/cb", code_verifier=verifier,
    ))
    assert wrong.status_code == 400


def test_code_exchange_happy_path() -> None:
    import json as _json

    broker = _broker()
    code, client_id, verifier = _complete_authorize(broker, resource=f"{PUBLIC_URL}/mcp")
    resp = broker.token(_Form(
        grant_type="authorization_code", code=code, client_id=client_id,
        redirect_uri="https://claude.ai/cb", code_verifier=verifier,
    ))
    assert resp.status_code == 200
    body = _json.loads(resp.body)
    claims = jwt.decode(body["access_token"], SIGNING_SECRET, algorithms=["HS256"],
                        audience=f"{PUBLIC_URL}/mcp", issuer=PUBLIC_URL)
    assert claims["scope"] == "mcp.access"
    assert broker.validate_access_token(body["access_token"]) is not None


def test_code_is_single_use_and_pkce_is_enforced() -> None:
    broker = _broker()
    code, client_id, verifier = _complete_authorize(broker)
    args = dict(grant_type="authorization_code", code=code, client_id=client_id,
                redirect_uri="https://claude.ai/cb")
    assert broker.token(_Form(**args, code_verifier="wrong-verifier")).status_code == 400
    # A failed PKCE check still consumed the code — it is popped on lookup.
    assert broker.token(_Form(**args, code_verifier=verifier)).status_code == 400


def test_requested_scope_is_narrowed_not_honoured() -> None:
    import json as _json

    broker = _broker()
    code, client_id, verifier = _complete_authorize(broker, scope_param="admin openid mcp.access")
    resp = broker.token(_Form(
        grant_type="authorization_code", code=code, client_id=client_id,
        redirect_uri="https://claude.ai/cb", code_verifier=verifier,
    ))
    body = _json.loads(resp.body)
    assert body["scope"] == "mcp.access", "a caller must not be able to widen its own grant"


def test_access_token_with_an_unsupported_scope_is_rejected() -> None:
    broker = _broker()
    assert broker.validate_access_token(_access_token(broker, scope="admin")) is None
    # Empty scope is the documented legacy allowance.
    assert broker.validate_access_token(_access_token(broker, scope="")) is not None


# ------------------------------------------------------------------- body limits
def test_oversized_bodies_are_refused() -> None:
    import asyncio

    broker = _broker()
    big = b"x" * (oauth_broker.MAX_REQUEST_BODY_BYTES + 1)

    async def _post(path: str, body: bytes, declare: bool) -> int:
        sent: list[dict] = []
        headers = [(b"content-type", b"application/json")]
        if declare:
            headers.append((b"content-length", str(len(body)).encode()))
        scope = {"type": "http", "method": "POST", "path": path,
                 "headers": headers, "query_string": b""}
        state = {"done": False}

        async def receive():
            if state["done"]:
                return {"type": "http.disconnect"}
            state["done"] = True
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(msg):
            sent.append(msg)

        await oauth_broker.dispatch(broker, path, scope, receive, send)
        return sent[0]["status"]

    assert asyncio.run(_post("/register", big, declare=True)) == 413
    assert asyncio.run(_post("/register", big, declare=False)) == 413, "chunked must also be capped"
    assert asyncio.run(_post("/token", big, declare=True)) == 413


# ------------------------------------------------------------------- more limits
def test_issued_codes_are_bounded() -> None:
    broker = _broker()
    for i in range(oauth_broker.MAX_ISSUED_CODES * 3):
        broker._codes[f"code-{i}"] = oauth_broker.IssuedCode(
            client_id="c", redirect_uri="https://claude.ai/cb", code_challenge="x",
            code_challenge_method="S256", user_oid=OWNER_OID, resource=PUBLIC_URL,
            scope="mcp.access",
        )
        broker._sweep()
    assert len(broker._codes) <= oauth_broker.MAX_ISSUED_CODES


def test_spent_jtis_are_bounded_and_evict_soonest_expiry_first() -> None:
    """Eviction order is the security property: dropping a jti re-enables its replay."""
    broker = _broker()
    now = time.time()
    for i in range(oauth_broker.MAX_SPENT_REFRESH_JTIS + 500):
        # Later index == later expiry, all still in the future.
        broker._spent_refresh_jtis[f"jti-{i}"] = now + 1000 + i
    broker._sweep()
    assert len(broker._spent_refresh_jtis) <= oauth_broker.MAX_SPENT_REFRESH_JTIS
    # The survivors must be the longest-lived entries.
    assert "jti-0" not in broker._spent_refresh_jtis
    assert f"jti-{oauth_broker.MAX_SPENT_REFRESH_JTIS + 499}" in broker._spent_refresh_jtis


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL {name}: {exc!r}")
        else:
            print(f"ok   {name}")
    print("\n" + ("all passed" if not failures else f"{failures} failed"))
    raise SystemExit(1 if failures else 0)
