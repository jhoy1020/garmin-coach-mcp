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

    replay = broker._grant_refresh(_Form(refresh_token=refresh))
    assert replay.status_code == 400

    # The rotated token still works, so a legitimate client isn't locked out.
    assert broker._grant_refresh(_Form(refresh_token=rotated)).status_code == 200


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
