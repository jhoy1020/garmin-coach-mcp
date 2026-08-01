"""Tests for the shared-secret gate in front of the hosted transport.

This is the only thing between the public internet and a Garmin account, so the
behaviour worth pinning down is the negative case: an unauthenticated request must
get a bare 404, and must not reach the MCP application at all.

Run with pytest, or directly: `python tests/test_http_gate.py`
"""

from __future__ import annotations

import os
import sys

# Import the package before it can read a stray GARMIN_COACH_* from the shell.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from starlette.testclient import TestClient  # noqa: E402

from garmin_coach_mcp import config, http_app  # noqa: E402

SECRET = "test-secret-that-is-long-enough-to-pass-validation"


class _StubMCP:
    """Stands in for FastMCP so the gate can be tested without a Garmin token.

    The real streamable-HTTP app needs a running session manager; what matters here
    is only whether a request is handed through, so the stub records that fact.
    """

    def __init__(self) -> None:
        self.reached: list[str] = []

    def streamable_http_app(self):
        async def app(scope, receive, send):
            if scope["type"] == "lifespan":
                message = await receive()
                assert message["type"] == "lifespan.startup"
                await send({"type": "lifespan.startup.complete"})
                message = await receive()
                await send({"type": "lifespan.shutdown.complete"})
                return
            self.reached.append(scope["path"])
            await send({
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"text/plain")],
            })
            await send({"type": "http.response.body", "body": b"inner"})

        return app


def _client() -> tuple[TestClient, _StubMCP]:
    stub = _StubMCP()
    return TestClient(http_app.build_app(stub, SECRET)), stub


def test_health_requires_the_secret() -> None:
    """An endpoint answering before auth turns an anonymous host into an identifiable
    one — exactly what an internet-wide scan for this software would look for."""
    client, stub = _client()
    with client:
        assert client.get("/healthz").status_code == 404
        authed = client.get(f"/{SECRET}/healthz")
        assert authed.status_code == 200
        assert authed.json() == {"status": "ok"}
        bearer = client.get("/healthz", headers={"Authorization": f"Bearer {SECRET}"})
        assert bearer.status_code == 200
    assert stub.reached == [], "health check must not reach the MCP app"


def test_secret_in_path_is_stripped_before_the_app_sees_it() -> None:
    client, stub = _client()
    with client:
        response = client.get(f"/{SECRET}/mcp")
    assert response.status_code == 200
    # The wrapped app registered '/mcp' and must see exactly that.
    assert stub.reached == ["/mcp"]


def test_bearer_token_is_accepted() -> None:
    client, stub = _client()
    with client:
        response = client.get("/mcp", headers={"Authorization": f"Bearer {SECRET}"})
    assert response.status_code == 200
    assert stub.reached == ["/mcp"]


def test_no_credential_is_a_404_not_a_401() -> None:
    client, stub = _client()
    with client:
        response = client.get("/mcp")
    # 401 would confirm to a scanner that the endpoint exists and just needs a key.
    assert response.status_code == 404
    assert stub.reached == []


def test_wrong_secret_is_rejected() -> None:
    client, stub = _client()
    with client:
        assert client.get("/wrong-secret-entirely/mcp").status_code == 404
        assert client.get("/mcp", headers={"Authorization": "Bearer nope"}).status_code == 404
    assert stub.reached == []


def test_partial_secret_prefix_is_rejected() -> None:
    """A path starting with the first half of the secret must not slip through."""
    client, stub = _client()
    with client:
        assert client.get(f"/{SECRET[: len(SECRET) // 2]}/mcp").status_code == 404
    assert stub.reached == []


def test_secret_with_appended_characters_is_rejected() -> None:
    """Matching on the whole path segment, not a prefix, is what stops this."""
    client, stub = _client()
    with client:
        assert client.get(f"/{SECRET}EXTRA/mcp").status_code == 404
    assert stub.reached == []


def test_non_ascii_path_is_a_404_not_a_500() -> None:
    """hmac.compare_digest raises TypeError on non-ASCII str.

    Comparing str rather than bytes turned any request for a path with an accented
    character into an unhandled 500 — which tells a scanner a Python app is here, the
    one thing the 404 above is for.
    """
    client, stub = _client()
    with client:
        assert client.get("/é/mcp").status_code == 404
        # Sent as raw bytes: a real client can put any byte in a header, and the gate
        # decodes it as latin-1, so this is the header equivalent of the path above.
        assert client.get(
            "/mcp", headers={"Authorization": "Bearer é".encode("latin-1")}
        ).status_code == 404
    assert stub.reached == []


def test_security_headers_are_present() -> None:
    client, _ = _client()
    with client:
        for response in (client.get("/mcp"), client.get(f"/{SECRET}/mcp")):
            assert response.headers["strict-transport-security"].startswith("max-age=")
            assert response.headers["x-content-type-options"] == "nosniff"
            assert response.headers["referrer-policy"] == "no-referrer"


class _ExplodingValidator:
    """A validator that must never be reached."""

    def __init__(self) -> None:
        self.calls = 0

    def validate(self, token):
        self.calls += 1
        raise AssertionError("Entra validation must not run for a locally-verifiable credential")


def test_local_credentials_are_checked_before_entra() -> None:
    """Ordering in the auth ladder is a security property, not a style choice.

    The Entra branch is the only one that can touch the network, and it is reachable by
    anyone who sends an Authorization header. If it ran first, a stranger's bearer would
    buy a JWKS lookup on every request while a legitimate caller waited behind it.
    """
    stub = _StubMCP()
    gate = http_app.build_app(stub, SECRET)
    exploding = _ExplodingValidator()
    gate._validator = exploding
    gate._oauth = object()  # enough to mark oauth "configured" for the deny path

    client = TestClient(gate)
    with client:
        assert client.get(f"/{SECRET}/mcp").status_code == 200
        assert client.get("/mcp", headers={"Authorization": f"Bearer {SECRET}"}).status_code == 200
    assert exploding.calls == 0
    assert stub.reached == ["/mcp", "/mcp"]


def test_entra_validation_does_not_block_the_event_loop() -> None:
    """A slow token check must not stall unrelated requests.

    `TokenValidator.validate` does blocking network I/O; run inline it would serialise
    every request on the single replica, which is the whole denial-of-service concern.
    """
    import asyncio
    import time as _time

    import httpx

    stub = _StubMCP()
    gate = http_app.build_app(stub, SECRET)

    # Four concurrent slow validations. Off the loop they overlap and the batch costs
    # about one sleep; on the loop they serialise and it costs four.
    #
    # Measuring one slow request against one fast one does NOT work here: the stall
    # happens while the test is still setting up, so the clock starts after it is over
    # and a blocking implementation looks identical to a threadpooled one.
    concurrent = 4
    delay = 0.25

    async def _exercise() -> float:
        transport = httpx.ASGITransport(app=gate)
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as ac:
            started = _time.monotonic()
            await asyncio.gather(*(
                ac.get("/mcp", headers={"Authorization": f"Bearer unknown-{i}"})
                for i in range(concurrent)
            ))
            return _time.monotonic() - started

    class _SlowN:
        def validate(self, token):
            _time.sleep(delay)
            from garmin_coach_mcp.oauth import TokenError

            raise TokenError("nope")

    gate._validator = _SlowN()
    elapsed = asyncio.run(_exercise())
    assert elapsed < delay * (concurrent - 1), (
        f"validations serialised on the event loop ({elapsed:.2f}s for {concurrent} "
        f"x {delay}s; concurrent should be ~{delay:.2f}s)"
    )


def test_rate_limited_broker_paths_return_429() -> None:
    """Broker endpoints are advertised in our own discovery document.

    There is no camouflage to protect there, so a plain 429 with Retry-After is the
    honest and useful answer.
    """
    from garmin_coach_mcp import oauth_broker

    broker = oauth_broker.Broker(
        public_url="https://coach.example.com",
        tenant_id="t",
        entra_client_id="c",
        entra_client_secret="s",
        allowed_oids=frozenset({"oid"}),
        signing_secret="x" * 40,
    )
    gate = http_app.build_app(_StubMCP(), SECRET, broker=broker)
    client = TestClient(gate)
    with client:
        codes = {
            client.get("/.well-known/oauth-authorization-server").status_code
            for _ in range(400)
        }
    assert 429 in codes, "the broker paths must eventually rate-limit"
    assert 200 in codes, "and must serve normally before the limit"


def test_rate_limited_entra_branch_still_returns_404_not_429() -> None:
    """Being over the limit must not become an oracle.

    A 429 on the gated paths would confirm to a scanner that something is listening —
    the exact signal the bare 404 exists to withhold.
    """
    gate = http_app.build_app(_StubMCP(), SECRET)

    class _AlwaysInvalid:
        def validate(self, token):
            from garmin_coach_mcp.oauth import TokenError

            raise TokenError("no")

    gate._validator = _AlwaysInvalid()
    client = TestClient(gate)
    with client:
        codes = {
            client.get("/mcp", headers={"Authorization": f"Bearer junk-{i}"}).status_code
            for i in range(120)
        }
    assert codes == {404}, f"expected only 404s, got {sorted(codes)}"


def test_security_headers_survive_a_429() -> None:
    from garmin_coach_mcp import oauth_broker

    broker = oauth_broker.Broker(
        public_url="https://coach.example.com",
        tenant_id="t",
        entra_client_id="c",
        entra_client_secret="s",
        allowed_oids=frozenset({"oid"}),
        signing_secret="x" * 40,
    )
    gate = http_app.build_app(_StubMCP(), SECRET, broker=broker)
    client = TestClient(gate)
    with client:
        last = None
        for _ in range(400):
            last = client.get("/.well-known/oauth-authorization-server")
            if last.status_code == 429:
                break
    assert last is not None and last.status_code == 429
    assert last.headers["x-content-type-options"] == "nosniff"
    assert last.headers["referrer-policy"] == "no-referrer"
    assert last.headers["retry-after"] == "1"


def test_http_transport_requires_a_secret() -> None:
    env = {"GARMIN_COACH_TRANSPORT": "http"}
    old = {k: os.environ.get(k) for k in ("GARMIN_COACH_TRANSPORT", "GARMIN_COACH_SECRET")}
    os.environ.pop("GARMIN_COACH_SECRET", None)
    os.environ.update(env)
    try:
        raised = False
        try:
            config.load_settings()
        except config.ConfigError:
            raised = True
        assert raised, "http transport without a secret must refuse to start"

        os.environ["GARMIN_COACH_SECRET"] = "too-short"
        raised = False
        try:
            config.load_settings()
        except config.ConfigError:
            raised = True
        assert raised, "a short secret must be refused"
    finally:
        for key, value in old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def test_stdio_is_the_default() -> None:
    old = os.environ.pop("GARMIN_COACH_TRANSPORT", None)
    try:
        assert config.load_settings().transport == config.STDIO
    finally:
        if old is not None:
            os.environ["GARMIN_COACH_TRANSPORT"] = old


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
