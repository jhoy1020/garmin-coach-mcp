"""Tests for Entra token validation (`oauth.py`).

This module had no tests at all, despite being one of the two authentication systems
and being reachable, pre-authentication, by anyone who sends an Authorization header.

The tests that matter most here are not the "does a good token pass" ones — they are the
ones counting *network fetches*. `TokenValidator.validate` runs on a stranger's input
before anything is known about the caller, so its cost per bad request is a denial of
service budget. PyJWKClient refetches Entra's whole key set whenever a `kid` misses, with
a 30-second default timeout, on a single 0.25-vCPU replica.

Run with pytest, or directly: `python tests/test_oauth_validator.py`
"""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import jwt  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402

from garmin_coach_mcp import oauth  # noqa: E402

# Repeating-digit fixtures, never valid in any tenant.
TENANT = "11111111-2222-3333-4444-555555555555"  # check-secrets: allow personal
CLIENT = "66666666-7777-8888-9999-000000000000"  # check-secrets: allow personal
OWNER_OID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"  # check-secrets: allow personal
KID = "test-key-1"

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _config() -> oauth.OAuthConfig:
    return oauth.OAuthConfig(
        tenant_id=TENANT,
        client_id=CLIENT,
        allowed_oids=frozenset({OWNER_OID}),
        resource_url="https://coach.example.com",
    )


class _StubJWKClient:
    """Stands in for PyJWKClient, counting only calls that would hit the network.

    Mirrors the real class: `get_signing_keys(refresh=False)` is served from the cached
    JWK set once populated, while `refresh=True` always goes out to Entra. Counting
    every call instead would make the cheap cached lookup look like an attack cost and
    the test would measure the stub rather than the code.
    """

    def __init__(self, kid: str = KID) -> None:
        self.fetch_count = 0
        self._kid = kid
        self._cached = False

    def get_signing_keys(self, refresh: bool = False):
        if refresh or not self._cached:
            self.fetch_count += 1
            self._cached = True
        return [_Key(self._kid)]

    @staticmethod
    def match_kid(signing_keys, kid):
        for key in signing_keys:
            if key.key_id == kid:
                return key
        return None


class _Key:
    def __init__(self, kid: str) -> None:
        self.key_id = kid
        self.key = _KEY.public_key()


def _validator(stub: _StubJWKClient | None = None) -> tuple[oauth.TokenValidator, _StubJWKClient]:
    stub = stub or _StubJWKClient()
    v = oauth.TokenValidator(_config())
    v._jwks_client = stub
    v._jwks_fetched_at = time.monotonic()
    return v, stub


def _token(*, kid: str = KID, **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": f"https://login.microsoftonline.com/{TENANT}/v2.0",
        "aud": CLIENT,
        "oid": OWNER_OID,
        "scp": "mcp.access",
        "iat": now,
        "exp": now + 3600,
    }
    claims.update(overrides)
    return jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": kid})


def _raises(v, token) -> bool:
    try:
        v.validate(token)
    except oauth.TokenError:
        return True
    return False


# ------------------------------------------------------------------ config shapes
def test_config_urls() -> None:
    c = _config()
    assert c.issuer == f"https://login.microsoftonline.com/{TENANT}/v2.0"
    assert c.jwks_uri.endswith("/discovery/v2.0/keys")
    assert c.scope == f"api://{CLIENT}/mcp.access"


def test_authorization_server_metadata_points_at_the_real_endpoints() -> None:
    """Appending /authorize to the issuer gives the wrong URL — that's why we publish."""
    md = oauth.authorization_server_metadata(_config())
    assert md["authorization_endpoint"].endswith("/oauth2/v2.0/authorize")
    assert md["token_endpoint"].endswith("/oauth2/v2.0/token")
    assert md["code_challenge_methods_supported"] == ["S256"]


def test_protected_resource_metadata_and_challenge() -> None:
    c = _config()
    md = oauth.protected_resource_metadata(c)
    assert md["resource"] == c.resource_url
    assert md["scopes_supported"] == [c.scope]
    assert c.resource_url in oauth.challenge_header(c)


# ------------------------------------------------------------- the DoS properties
def test_garbage_bearer_costs_zero_network_calls() -> None:
    """The whole point. An unauthenticated stranger must not be able to buy a fetch.

    `kid` is parsed locally from the JWT header, so anything that isn't a JWT is
    rejected before a socket is opened.
    """
    v, stub = _validator()
    for junk in ("not-a-jwt", "", "aaa.bbb.ccc", "Bearer x", "." * 50, "e30.e30.sig"):
        try:
            v.validate(junk)
        except oauth.TokenError:
            pass
    assert stub.fetch_count == 0, "a malformed bearer must never reach the network"


def test_repeated_unknown_kid_is_cached_negatively() -> None:
    v, stub = _validator()
    token = _token(kid="attacker-kid")
    for _ in range(50):
        assert _raises(v, token)
    assert stub.fetch_count <= 2, f"expected the negative cache to hold, got {stub.fetch_count}"


def test_many_distinct_unknown_kids_share_one_refetch() -> None:
    """The attack is a stream of *distinct* kids, so the throttle must be global.

    A per-kid limit would let every new kid buy its own fetch, which is the bug.
    """
    v, stub = _validator()
    for i in range(50):
        assert _raises(v, _token(kid=f"kid-{i}"))
    assert stub.fetch_count <= 2, f"expected one global refetch, got {stub.fetch_count}"


def test_unknown_kid_cache_is_bounded() -> None:
    v, _ = _validator()
    for i in range(oauth._MAX_UNKNOWN_KIDS * 3):
        v._note_unknown_kid(f"kid-{i}")
    assert len(v._unknown_kids) <= oauth._MAX_UNKNOWN_KIDS


def test_jwks_client_is_built_with_a_timeout() -> None:
    """Regression guard: without an explicit timeout pyjwt waits 30s on one replica."""
    seen: dict[str, object] = {}

    class _Recorder:
        def __init__(self, uri, **kwargs):
            seen.update(kwargs)
            seen["uri"] = uri

    import jwt as jwt_mod

    original = jwt_mod.PyJWKClient
    jwt_mod.PyJWKClient = _Recorder  # type: ignore[assignment]
    try:
        oauth.TokenValidator(_config())._client()
    finally:
        jwt_mod.PyJWKClient = original  # type: ignore[assignment]

    assert "timeout" in seen, "PyJWKClient must be constructed with an explicit timeout"
    assert 0 < float(seen["timeout"]) <= 10


# --------------------------------------------------------------- claim validation
def test_valid_token_is_accepted() -> None:
    v, _ = _validator()
    claims = v.validate(_token())
    assert claims["oid"] == OWNER_OID


def test_wrong_audience_issuer_and_expiry_are_rejected() -> None:
    v, _ = _validator()
    now = int(time.time())
    assert _raises(v, _token(aud="some-other-app"))
    assert _raises(v, _token(iss="https://login.microsoftonline.com/other/v2.0"))
    assert _raises(v, _token(iat=now - 7200, exp=now - 3600))


def test_id_token_shape_is_rejected() -> None:
    """Entra puts the bare client-id in `aud` on ID tokens too.

    Requiring the delegated scope is what makes this an access-token check rather than
    a "was this minted for our app at all" check.
    """
    v, _ = _validator()
    token = _token()
    payload = jwt.decode(token, options={"verify_signature": False})
    payload.pop("scp")
    id_token = jwt.encode(payload, _KEY, algorithm="RS256", headers={"kid": KID})
    assert _raises(v, id_token)


def test_scope_accepted_via_scp_or_roles() -> None:
    v, _ = _validator()
    assert v.validate(_token(scp="mcp.access other.thing"))
    payload_roles = _token(roles=["mcp.access"])
    payload = jwt.decode(payload_roles, options={"verify_signature": False})
    payload.pop("scp")
    tok = jwt.encode(payload, _KEY, algorithm="RS256", headers={"kid": KID})
    assert v.validate(tok)


def test_user_not_on_the_allowlist_is_rejected() -> None:
    v, _ = _validator()
    assert _raises(v, _token(oid="somebody-else"))


def test_api_uri_audience_is_also_accepted() -> None:
    v, _ = _validator()
    assert v.validate(_token(aud=f"api://{CLIENT}"))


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
